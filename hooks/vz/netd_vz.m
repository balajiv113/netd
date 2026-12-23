// See netd_vz.h. Everything here runs on the device's own serial queue. If netd
// is in this program its thread enters that queue to do the work (`pump`).
#import <Virtualization/Virtualization.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <servers/bootstrap.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "netd_vz.h"

enum { RXQ = 0, TXQ = 1, NEXT = 1, WRITE = 2, INDIRECT = 4, HEADER = 12 };
// Features: merged receive buffers, and in the second word, packed queues.
enum { MERGE = 1 << 15, PACKED = 1 << 2 };
// How long to look for more work before sleeping: long enough for the next
// request, but only briefly for BULK_NS after a large packet, as it takes a
// fast core that the guest then needs. And how long to keep the framework from
// calling us at most.
static const uint64_t SPIN_NS = 50 * 1000, BULK_SPIN_NS = 5 * 1000, BULK_NS = 1000 * 1000, TURN_NS = 5 * 1000 * 1000;
static const size_t BATCH = 8, LARGE = 16 << 10;

struct desc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags, next;
};

// The guest's side of a split virtqueue in the memory shared with netd.
struct ring {
    struct desc *desc;
    _Atomic uint16_t *avail, *used;
    uint16_t next, published, seen;
    int kick;
};

static uint64_t now(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }

static void ring_offer(struct ring *r, uint16_t id) {
    atomic_store_explicit(&r->avail[2 + r->next % NETD_VZ_QUEUE], id, memory_order_relaxed);
    r->next++;
}

static void ring_publish(struct ring *r) {
    if (r->published == r->next) return;
    atomic_store_explicit(&r->avail[1], r->next, memory_order_release);
    atomic_thread_fence(memory_order_seq_cst);
    uint16_t event = atomic_load_explicit(&r->used[2 + 4 * NETD_VZ_QUEUE], memory_order_relaxed);
    uint16_t old = r->published;
    r->published = r->next;
    if ((uint16_t)(r->next - event - 1) < (uint16_t)(r->next - old)) {
        uint64_t one = 1;
        (void)write(r->kick, &one, sizeof one); // full: notified already
    }
}

// The oldest buffer that netd is done with; stays until ring_done.
static bool ring_used(struct ring *r, uint32_t *id, uint32_t *len) {
    if (atomic_load_explicit(&r->used[1], memory_order_acquire) == r->seen) return false;
    const uint32_t *e = (const uint32_t *)(const void *)&r->used[2] + 2 * (r->seen % NETD_VZ_QUEUE);
    *id = e[0], *len = e[1];
    return true;
}

static void ring_done(struct ring *r) { r->seen++; }

// Asks to be notified of the next one; true if there is one already.
static bool ring_ask(struct ring *r) {
    atomic_store_explicit(&r->avail[2 + NETD_VZ_QUEUE], r->seen, memory_order_relaxed);
    atomic_thread_fence(memory_order_seq_cst);
    return atomic_load_explicit(&r->used[1], memory_order_acquire) != r->seen;
}

// As the guest's packed virtqueues have it.
struct packed {
    uint64_t addr;
    uint32_t len;
    uint16_t id, flags;
};
enum { AVAIL = 1 << 7, USED = 1 << 15, CANDIDATES = 8, STUCK = 64 };

static bool offered(uint16_t flags, bool wrap) { return !!(flags & AVAIL) == wrap && !!(flags & USED) != wrap; }

static uint16_t flagsOf(const struct packed *d) {
    return atomic_load_explicit((_Atomic uint16_t *)(uintptr_t)&d->flags, memory_order_acquire);
}

// A packet from the guest that netd works on: its place in the queue, and what
// the framework calls it once asked.
struct packet {
    uint16_t slot, n, id;
    bool wrap, done;
    VZVirtioQueueElement *element;
};

// Whether we know where a queue of the guest is in its memory.
enum search { NEW, CHECKING, FOUND, NOT_FOUND };

API_AVAILABLE(macos(27.0))
@interface NetdVzCard : NSObject <VZCustomVirtioDeviceConfigurationDelegate, VZCustomVirtioDeviceDelegate>
@end

static bool pump(void *card, bool sleep);

@implementation NetdVzCard {
    @public
    NSString *_path;
    dispatch_queue_t _queue;
    __weak VZCustomVirtioDevice *_device;
    VZVirtioQueue *_guest[2];
    bool _up; // the guest's driver is ready

    int _sock; // -1 without netd
    enum { HELLO, GO, READY } _state; // what netd is to send next
    bool _pumped; // by netd's thread
    uint32_t _session;
    dispatch_source_t _sockEvents, _callEvents;
    uint8_t *_shared;
    size_t _size;
    uint32_t _rxSlots;
    struct ring _ring[2];
    VZGuestMemoryMapping *_ram;
    bool _ramShared; // with netd
    VZVirtioQueueElement *_held[NETD_VZ_QUEUE]; // packets that netd works on
    uint16_t _free[NETD_VZ_QUEUE];
    size_t _nfree;
    // The guest's receive buffers. It offers up to 16 MB, so in their order
    // each would have left the caches when its turn comes: 2 to 3 times slower
    // here and for the guest. Its latest are those it has just worked with.
    VZVirtioQueueElement *_buffers[NETD_VZ_QUEUE];
    size_t _nbuffers;
    uint64_t _bulk; // when the last large packet came by
    bool _turning, _large; // there was a large packet in this round

    // MARK: only with _local; see "The guest's own queues"
    bool _local, _broken;
    const struct packed *_candidates[CANDIDATES];
    size_t _ncandidates;

    enum search _rx;
    struct packed *_rxRing;
    // The guest's buffers from _rxAt to _rxPeek are lent to netd.
    uint16_t _rxAt, _rxPeek, _nlent;
    bool _rxWrap, _rxPeekWrap, _timer;
    uint64_t _delay;
    struct packed _lent[NETD_VZ_QUEUE];

    enum search _tx;
    struct packed *_txRing;
    uint16_t _txPeek;
    bool _txWrap, _txArmed; // the guest notifies of the next packet
    // Packets from _head to _tail are with netd; those before _named have an
    // element of their own.
    struct packet _packets[NETD_VZ_QUEUE];
    uint32_t _head, _named, _tail;
}

static void warn(const char *what) { fprintf(stderr, "netd_vz: %s\n", what); }

// MARK: Life cycle

- (void)customVirtioConfiguration:(VZCustomVirtioDeviceConfiguration *)c didCreateDevice:(VZCustomVirtioDevice *)device {
    _device = device;
    device.delegate = self;
}

- (void)customVirtioDeviceDidAcceptDriverOk:(VZCustomVirtioDevice *)device {
    _guest[RXQ] = [device queueAtIndex:RXQ];
    _guest[TXQ] = [device queueAtIndex:TXQ];
    _up = _guest[RXQ] && _guest[TXQ];
    [self connect];
}

- (void)stop {
    _up = false;
    [self disconnect];
    // The guest's memory moves when it restarts.
    _guest[RXQ] = _guest[TXQ] = nil;
    _ram = nil;
    _rx = _tx = NEW;
    _rxRing = _txRing = NULL;
    _broken = false;
}

- (void)customVirtioDeviceWillReset:(VZCustomVirtioDevice *)device { [self stop]; }
- (void)customVirtioDeviceWillStop:(VZCustomVirtioDevice *)device { [self stop]; }
- (void)customVirtioDevice:(VZCustomVirtioDevice *)device didReceiveNotificationForQueue:(VZVirtioQueue *)queue { [self turn]; }
- (void)customVirtioDeviceWillResume:(VZCustomVirtioDevice *)device {
    dispatch_async(_queue, ^{ [self turn]; });
}

// MARK: Connection to netd

- (void)retry {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 200 * NSEC_PER_MSEC), _queue, ^{
        if (self->_up && self->_sock < 0) [self connect];
    });
}

// The largest piece of memory from `start` on.
- (VZGuestMemoryMapping *)ramFrom:(uint64_t)start API_AVAILABLE(macos(27.0)) {
    VZGuestMemoryMapping *best = nil;
    uint64_t page = (uint64_t)getpagesize(), good = 0, bad = (1ull << 42) / page;
    while (bad - good > 1) {
        uint64_t mid = good + (bad - good) / 2;
        VZGuestMemoryMapping *m = [_device guestMemoryMappingAtPhysicalAddress:start length:mid * page];
        if (m) best = m, good = mid;
        else bad = mid;
    }
    return best;
}

// Gives netd access to the guest's memory; it copies packets otherwise.
- (bool)shareRam:(const char *)service {
    // Where the framework puts it: arm64, and Intel below 3 GiB.
    for (NSNumber *start in @[ @0x70000000ull, @0x40000000ull, @0x80000000ull, @0ull ]) {
        if (_ram) break;
        _ram = [self ramFrom:start.unsignedLongLongValue];
    }
    if (!_ram) return false;
    memory_object_size_t size = _ram.length;
    mach_port_t entry = MACH_PORT_NULL, netd = MACH_PORT_NULL;
    kern_return_t e = mach_make_memory_entry_64(mach_task_self(), &size, (mach_vm_address_t)_ram.mutableBytes,
                                                VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_VM_SHARE, &entry, MACH_PORT_NULL);
    if (e == KERN_SUCCESS && size >= _ram.length) e = bootstrap_look_up(bootstrap_port, service, &netd);
    else if (e == KERN_SUCCESS) e = KERN_FAILURE;
    if (e == KERN_SUCCESS) {
        struct {
            mach_msg_header_t head;
            mach_msg_body_t body;
            mach_msg_port_descriptor_t port;
        } m = {
            .head = {.msgh_bits = MACH_MSGH_BITS_SET(MACH_MSG_TYPE_COPY_SEND, 0, 0, MACH_MSGH_BITS_COMPLEX), .msgh_size = sizeof m, .msgh_remote_port = netd},
            .body = {.msgh_descriptor_count = 1},
            .port = {.name = entry, .disposition = MACH_MSG_TYPE_COPY_SEND, .type = MACH_MSG_PORT_DESCRIPTOR},
        };
        e = mach_msg(&m.head, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof m, 0, MACH_PORT_NULL, 1000, MACH_PORT_NULL);
    }
    if (entry) mach_port_deallocate(mach_task_self(), entry);
    if (netd) mach_port_deallocate(mach_task_self(), netd);
    if (e == KERN_SUCCESS) return true;
    fprintf(stderr, "netd_vz: cannot share the guest's memory: %s\n", mach_error_string(e));
    return false;
}

static bool receive(int s, struct netd_vz_hello *h, int fds[4]) {
    union {
        struct cmsghdr align;
        char bytes[CMSG_SPACE(4 * sizeof(int))];
    } control;
    struct iovec iov = {h, sizeof *h};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control};
    ssize_t n = recvmsg(s, &m, MSG_WAITALL);
    struct cmsghdr *c = n > 0 ? CMSG_FIRSTHDR(&m) : NULL;
    if (!c || c->cmsg_type != SCM_RIGHTS) return false;
    size_t got = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    memcpy(fds, CMSG_DATA(c), MIN(got, 4) * sizeof(int));
    return got == 4 && n == sizeof *h;
}

- (void)connect {
    if (!_up || _sock >= 0) return;
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (strlcpy(a.sun_path, _path.fileSystemRepresentation, sizeof a.sun_path) >= sizeof a.sun_path) return warn("socket path too long");
    int s = socket(AF_UNIX, SOCK_STREAM, 0), one = 1;
    struct timeval limit = {.tv_sec = 2};
    if (s < 0) return [self retry];
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    fcntl(s, F_SETFD, FD_CLOEXEC);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        close(s);
        return [self retry];
    }
    _sock = s, _state = HELLO;
    uint32_t session = ++_session;
    // Never waits for netd: its thread may be waiting for this queue.
    _sockEvents = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)s, 0, _queue);
    dispatch_source_set_event_handler(_sockEvents, ^{
        if (session == self->_session && self->_sock >= 0) [self hear];
    });
    dispatch_source_set_cancel_handler(_sockEvents, ^{ close(s); });
    dispatch_resume(_sockEvents);
}

- (void)hear {
    char go;
    if (_state == HELLO) {
        if ([self greet]) _state = GO;
        else [self disconnect], [self retry];
        return;
    }
    ssize_t n = recv(_sock, &go, 1, MSG_DONTWAIT);
    if (n < 0 && errno == EAGAIN) return;
    if (n <= 0) {
        if (_state == READY) warn("netd has left; waiting for it to come back");
        [self disconnect];
        [self retry];
    } else if (_state == GO) {
        _state = READY;
        [self turn];
    }
}

// Takes netd's memory, and gives it the guest's.
- (bool)greet {
    int fds[4] = {-1, -1, -1, -1}; // memory, kicks for TX and RX, call
    struct netd_vz_hello h;
    VZNegotiatedVirtioFeatureSet *f = _device.negotiatedFeatures;
    uint64_t net = 1ull << 0 | 1ull << 1 | 1ull << 7 | 1ull << 11 | MERGE | 1ull << 32; // offloads, and VERSION_1
    uint64_t features = ((uint64_t)f.subset1 << 32 | f.subset0) & net;
    bool ok = receive(_sock, &h, fds) && !memcmp(h.magic, NETD_VZ_MAGIC, 8) && h.rx_slots > 0 && h.rx_slots <= NETD_VZ_QUEUE &&
              h.size >= NETD_VZ_SLOTS + (uint64_t)(h.rx_slots + NETD_VZ_QUEUE) * NETD_VZ_SLOT && memchr(h.service, 0, sizeof h.service);
    if (!ok) warn("netd did not answer as expected");
    if (ok && features & ~h.features) warn("this netd cannot handle the guest's features"), ok = false;
    if (ok) {
        _size = h.size;
        void *p = mmap(NULL, _size, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
        ok = p != MAP_FAILED;
        _shared = ok ? p : NULL;
    }
    if (fds[0] >= 0) close(fds[0]);
    if (!ok) {
        for (int i = 1; i < 4; i++) if (fds[i] >= 0) close(fds[i]);
        return false;
    }
    // Netd may leave at any time, which must not end this program.
    for (int i = 1; i < 4; i++) fcntl(fds[i], F_SETFD, FD_CLOEXEC), fcntl(fds[i], F_SETNOSIGPIPE, 1);
    for (int q = 0; q < 2; q++) {
        uint8_t *r = _shared + (q == RXQ ? NETD_VZ_RX : NETD_VZ_TX);
        _ring[q] = (struct ring){.desc = (void *)r, .avail = (void *)(r + NETD_VZ_AVAIL), .used = (void *)(r + NETD_VZ_USED), .kick = fds[q == TXQ ? 1 : 2]};
    }
    int call = fds[3];
    uint32_t session = _session;
    _callEvents = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)call, 0, _queue);
    dispatch_source_set_event_handler(_callEvents, ^{
        char b[512];
        while (read(call, b, sizeof b) == sizeof b) {}
        if (session == self->_session) [self turn];
    });
    dispatch_source_set_cancel_handler(_callEvents, ^{ close(call); });
    dispatch_resume(_callEvents);

    _rxSlots = h.rx_slots;
    for (_nfree = 0; _nfree < NETD_VZ_QUEUE; _nfree++) _free[_nfree] = (uint16_t)(NETD_VZ_QUEUE - 1 - _nfree);
    struct netd_vz_ready r = {.features = features};
    memcpy(r.magic, NETD_VZ_MAGIC, 8);
    _ramShared = [self shareRam:h.service];
    if (_ramShared) r.ram_start = _ram.physicalAddress, r.ram_size = _ram.length;
    if (!_local || _rx != NEW) [self offerBuffers];
    pid_t pid = 0;
    socklen_t len = sizeof pid;
    _pumped = _local && getsockopt(_sock, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0 && pid == getpid();
    if (_pumped) r.pump = (uint64_t)(uintptr_t)pump, r.card = (uint64_t)(uintptr_t)(__bridge void *)self;
    return send(_sock, &r, sizeof r, 0) == sizeof r;
}

- (void)unmap {
    if (_shared) munmap(_shared, _size);
    _shared = NULL;
    _ramShared = false;
}

- (void)disconnect {
    if (_sock < 0) return;
    _sock = -1;
    dispatch_source_cancel(_sockEvents);
    if (_callEvents) dispatch_source_cancel(_callEvents), close(_ring[RXQ].kick), close(_ring[TXQ].kick);
    _sockEvents = _callEvents = nil;
    for (int i = 0; i < NETD_VZ_QUEUE; i++) {
        // Lost, as on a real network.
        if (_up) [_held[i] returnToQueue];
        _held[i] = nil;
    }
    while (!_up && _nbuffers > 0) _buffers[--_nbuffers] = nil;
    [self takeBack];
    [self unmap];
}

// MARK: Packets

// Names the parts of a packet from the guest, or copies it if that fails.
- (bool)describe:(VZVirtioQueueElement *)e as:(uint16_t)id {
    struct desc *table = (struct desc *)(void *)(_shared + NETD_VZ_TABLES) + (size_t)id * NETD_VZ_PARTS;
    size_t total = e.readBuffersByteCount, n = 0;
    if (total <= HEADER || total > NETD_VZ_SLOT) return false;
    _large |= total >= LARGE;
    NSArray<NSData *> *parts = [e readBuffers];
    const uint8_t *ram = _ram.mutableBytes;
    bool named = _ramShared && parts.count <= NETD_VZ_PARTS;
    for (NSData *d in parts) {
        if (!named) break;
        const uint8_t *p = d.bytes;
        size_t len = d.length;
        named = p >= ram && len <= _ram.length && (size_t)(p - ram) <= _ram.length - len;
        if (named) table[n] = (struct desc){_ram.physicalAddress + (uint64_t)(p - ram), (uint32_t)len, NEXT, (uint16_t)(n + 1)}, n++;
    }
    if (named) {
        if (n == 0) return false;
        table[n - 1].flags = 0;
        _ring[TXQ].desc[id] = (struct desc){NETD_VZ_SHARED + NETD_VZ_TABLES + (uint64_t)id * NETD_VZ_PARTS * sizeof(struct desc),
                                            (uint32_t)(n * sizeof(struct desc)), INDIRECT, 0};
        return true;
    }
    uint64_t at = NETD_VZ_SLOTS + (uint64_t)(_rxSlots + id) * NETD_VZ_SLOT;
    size_t len = 0;
    for (NSData *d in parts) {
        if (d.length > NETD_VZ_SLOT - len) return false;
        memcpy(_shared + at + len, d.bytes, d.length);
        len += d.length;
    }
    _ring[TXQ].desc[id] = (struct desc){NETD_VZ_SHARED + at, (uint32_t)len, 0, 0};
    return true;
}

// Gives back what netd is done with.
- (bool)returnHeld {
    struct ring *r = &_ring[TXQ];
    uint32_t id, len;
    bool any = false;
    while (ring_used(r, &id, &len)) {
        ring_done(r);
        if (id >= NETD_VZ_QUEUE || !_held[id]) continue;
        [_held[id] returnToQueue];
        _held[id] = nil;
        _free[_nfree++] = (uint16_t)id;
        any = true;
    }
    return any;
}

- (void)pass:(VZVirtioQueueElement *)e {
    uint16_t slot = _free[_nfree - 1];
    if (![self describe:e as:slot]) {
        [e returnToQueue];
        return;
    }
    _nfree--;
    _held[slot] = e;
    ring_offer(&_ring[TXQ], slot);
}

- (bool)fromGuest {
    bool any = [self returnHeld];
    for (size_t n = 1; _nfree > 0; n++) {
        VZVirtioQueueElement *e = [_guest[TXQ] nextElement];
        if (!e) break;
        any = true;
        [self pass:e];
        if (n % BATCH == 0) ring_publish(&_ring[TXQ]);
    }
    ring_publish(&_ring[TXQ]);
    return any;
}

- (void)takeBuffers {
    while (_nbuffers < NETD_VZ_QUEUE) {
        VZVirtioQueueElement *e = [_guest[RXQ] nextElement];
        if (!e) break;
        _buffers[_nbuffers++] = e;
    }
}

// Sets `full` if the guest has no buffers left.
- (bool)toGuest:(bool *)full {
    struct ring *r = &_ring[RXQ];
    uint32_t id, len;
    bool any = false;
    *full = false;
    for (size_t n = 1; ring_used(r, &id, &len); n++) {
        [self takeBuffers];
        // With merged buffers a packet may take several.
        bool merge = _device.negotiatedFeatures.subset0 & MERGE;
        size_t k = 0, room = 0;
        while (room < len && k < _nbuffers && (k == 0 || merge)) room += _buffers[_nbuffers - ++k].writeBuffersByteCount;
        if (_nbuffers == 0 || (merge && room < len && _nbuffers < NETD_VZ_QUEUE)) {
            *full = true;
            break;
        }
        ring_done(r);
        any = true;
        if (id >= _rxSlots) continue;
        if (len > HEADER && len <= NETD_VZ_SLOT && len <= room) {
            _large |= len >= LARGE;
            uint8_t *from = _shared + NETD_VZ_SLOTS + (size_t)id * NETD_VZ_SLOT;
            uint16_t bufs = (uint16_t)k;
            memcpy(from + 10, &bufs, sizeof bufs);
            for (size_t i = 1, left = len; i <= k; i++) {
                size_t part = MIN(left, _buffers[_nbuffers - i].writeBuffersByteCount);
                [_buffers[_nbuffers - i] writeBuffer:from exactLength:part error:nil];
                from += part, left -= part;
            }
            for (; k > 0; k--) {
                [_buffers[--_nbuffers] returnToQueue];
                _buffers[_nbuffers] = nil;
            }
        }
        ring_offer(r, (uint16_t)id);
        if (n % BATCH == 0) ring_publish(r);
    }
    ring_publish(r);
    return any;
}

// MARK: The guest's own queues

// The framework names packets and buffers one by one, at 1.5 microseconds or
// more for each, and keeps to itself where the guest's buffers are. But the
// queues are in the guest's memory, as the virtio standard has them. So here
// netd is told of packets straight from there, and fills the guest's buffers
// itself.
//
// The framework still has to know what was used, as it keeps count and
// interrupts the guest. A run of packets is made to look like one that has all
// their descriptors: we link them, take that one from the framework, mark what
// is behind its first descriptor as used, and return it. The guest waits for
// the first one and so sees all of them at once.

// This guest did something unexpected, and gets no network until it restarts.
- (bool)broken:(const char *)what {
    if (!_broken) fprintf(stderr, "netd_vz: %s; the guest's network stops\n", what);
    _broken = true;
    return false;
}

- (bool)holds:(uint64_t)addr length:(uint64_t)len {
    uint64_t start = _ram.physicalAddress, size = _ram.length;
    return addr >= start && len <= size && addr - start <= size - len;
}

- (uint8_t *)at:(uint64_t)addr { return (uint8_t *)_ram.mutableBytes + (addr - _ram.physicalAddress); }

- (bool)canSearch:(int)queue {
    static int off = -1; // for tests
    if (off < 0) off = getenv("NETD_VZ_SEARCH") && !atoi(getenv("NETD_VZ_SEARCH"));
    return !off && _ramShared && _device.negotiatedFeatures.subset1 & PACKED && _guest[queue].queueSize <= NETD_VZ_QUEUE;
}

// Looks for a queue that nothing was used of yet by its first descriptor.
- (void)search:(int)queue where:(bool (^)(const struct packed *))matches {
    size_t page = (size_t)getpagesize(), size = _ram.length, length = _guest[queue].queueSize * sizeof(struct packed);
    uint8_t *ram = _ram.mutableBytes;
    char there[256];
    _ncandidates = 0;
    for (size_t at = 0; at < size; at += sizeof there * page) {
        size_t n = MIN(sizeof there, (size - at) / page);
        // Do not make the host allocate what the guest has never used.
        if (mincore(ram + at, n * page, there) != 0) memset(there, 1, sizeof there);
        for (size_t i = 0; i < n; i++) {
            for (size_t p = at + i * page; there[i] && p < at + (i + 1) * page; p += 4096) {
                const struct packed *d = (const void *)(ram + p);
                if (p + length > size || (d->flags & (AVAIL | USED)) != AVAIL || !matches(d)) continue;
                if (_ncandidates < CANDIDATES) _candidates[_ncandidates++] = d;
            }
        }
    }
}

// The one that the framework has marked, after its first entry was returned.
// Others are what an earlier system has left behind.
- (struct packed *)marked:(int)queue {
    struct packed *found = NULL;
    for (size_t i = 0; i < _ncandidates && !found; i++) {
        if ((flagsOf(_candidates[i]) & (AVAIL | USED)) == (AVAIL | USED)) found = (struct packed *)(uintptr_t)_candidates[i];
    }
    if (!found) fprintf(stderr, "netd_vz: %s queue not found (%zu candidates); it will be slower\n", queue == RXQ ? "receive" : "transmit", _ncandidates);
    _ncandidates = 0;
    return found;
}

// MARK: Transmit

- (void)findTransmitQueue:(VZVirtioQueueElement *)e {
    const uint8_t *first = [e readBuffers].firstObject.bytes;
    uint64_t want = _ram.physicalAddress + (uint64_t)(first - (const uint8_t *)_ram.mutableBytes);
    [self search:TXQ where:^bool(const struct packed *d) {
        if (d->flags & WRITE || d->len == 0) return false;
        if (!(d->flags & INDIRECT)) return d->addr == want;
        return d->addr % 8 == 0 && [self holds:d->addr length:sizeof *d] && ((const struct packed *)(const void *)[self at:d->addr])->addr == want;
    }];
    // Where the second packet will be.
    _txPeek = 1;
    if (_ncandidates > 0) while (_txPeek < _guest[TXQ].queueSize && _candidates[0][_txPeek - 1].flags & NEXT) _txPeek++;
    _tx = CHECKING;
}

// Names what the guest has queued to netd.
- (bool)takePackets {
    struct ring *r = &_ring[TXQ];
    uint16_t size = _guest[TXQ].queueSize;
    uint32_t had = _tail;
    while (_tail - _head < size && offered(flagsOf(&_txRing[_txPeek]), _txWrap)) {
        uint16_t id = _tail % NETD_VZ_QUEUE;
        struct packet *p = &_packets[id];
        *p = (struct packet){.slot = _txPeek, .wrap = _txWrap};
        struct desc *table = (struct desc *)(void *)(_shared + NETD_VZ_TABLES) + (size_t)id * NETD_VZ_PARTS;
        size_t n = 0, total = 0;
        bool good = true, more = true;
        while (more) {
            struct packed d = _txRing[_txPeek]; // once: the guest may change it
            more = d.flags & NEXT;
            if (more && p->n == size) return [self broken:"endless packet"];
            p->id = d.id, p->n++;
            if (++_txPeek == size) _txPeek = 0, _txWrap = !_txWrap;
            const struct packed *list = &d;
            size_t k = 1;
            if (d.flags & INDIRECT) {
                if (d.addr % 8 || ![self holds:d.addr length:d.len]) {
                    good = false;
                    continue;
                }
                list = (const void *)[self at:d.addr], k = d.len / sizeof d;
            }
            for (size_t i = 0; i < k && good; i++) {
                struct packed s = list[i];
                good = n < NETD_VZ_PARTS && !(s.flags & WRITE) && [self holds:s.addr length:s.len];
                if (good) table[n] = (struct desc){s.addr, s.len, NEXT, (uint16_t)(n + 1)}, n++, total += s.len;
            }
        }
        _tail++;
        if (!good || n == 0 || total <= HEADER || total > NETD_VZ_SLOT) {
            p->done = true;
            continue;
        }
        _large |= total >= LARGE;
        table[n - 1].flags = 0;
        r->desc[id] = (struct desc){NETD_VZ_SHARED + NETD_VZ_TABLES + (uint64_t)id * NETD_VZ_PARTS * sizeof(struct desc),
                                    (uint32_t)(n * sizeof(struct desc)), INDIRECT, 0};
        ring_offer(r, id);
    }
    if (_tail == had) return false;
    ring_publish(r);
    // Has the framework stop the guest's notifications.
    if (_txArmed && _named == had) _txArmed = false, [self nameUpTo:had + 1];
    return true;
}

// Has the framework name each packet before `end` by itself.
- (bool)nameUpTo:(uint32_t)end {
    for (; _named != end; _named++) {
        VZVirtioQueueElement *e = [_guest[TXQ] nextElement];
        if (!e) return [self broken:"a packet vanished"];
        _packets[_named % NETD_VZ_QUEUE].element = e;
    }
    return true;
}

// Gives back all packets from _head to `end`, none of which has a name.
- (void)returnUpTo:(uint32_t)end {
    uint16_t size = _guest[TXQ].queueSize;
    struct packet *first = &_packets[_head % NETD_VZ_QUEUE], *last = &_packets[(end - 1) % NETD_VZ_QUEUE];
    uint16_t tail = (uint16_t)((last->slot + last->n - 1) % size), at = first->slot;
    for (; at != tail; at = (uint16_t)((at + 1) % size)) _txRing[at].flags = (uint16_t)((_txRing[at].flags & ~INDIRECT) | NEXT);
    _txRing[tail].flags &= (uint16_t)~(INDIRECT | NEXT);
    _txRing[tail].id = first->id;
    atomic_thread_fence(memory_order_seq_cst);
    VZVirtioQueueElement *e = [_guest[TXQ] nextElement];
    if (!e) {
        [self broken:"packets vanished"];
        return;
    }
    for (uint32_t i = _head + 1; i != end; i++) {
        struct packet *p = &_packets[i % NETD_VZ_QUEUE];
        _txRing[p->slot].id = p->id, _txRing[p->slot].len = 0;
        _txRing[p->slot].flags = p->wrap ? AVAIL | USED : 0;
    }
    atomic_thread_fence(memory_order_seq_cst);
    [e returnToQueue];
    _head = _named = end;
    _txArmed = false;
}

// Gives back what netd is done with: together if that is possible.
- (bool)returnPackets:(bool)sleep {
    struct ring *r = &_ring[TXQ];
    uint32_t id, len;
    bool any = false;
    for (; ring_used(r, &id, &len); any = true) {
        ring_done(r);
        if (id < NETD_VZ_QUEUE) _packets[id].done = true;
    }
    if (_head == _named) {
        uint32_t end = _head;
        while (end != _tail && _packets[end % NETD_VZ_QUEUE].done) end++;
        if (end != _head) [self returnUpTo:end], any = true;
    }
    if (_head == _tail || _broken) return any;
    if (_named == _head && !sleep && _tail - _head <= STUCK) return any;
    // The first one takes longer than others, so all get names, and go back
    // one by one. Before sleeping, too: only a queue that the framework finds
    // empty makes the guest notify.
    uint32_t last = _tail;
    while (!sleep && last != _head && !_packets[(last - 1) % NETD_VZ_QUEUE].done) last--;
    if ((int32_t)(last - _named) > 0 && ![self nameUpTo:last]) return any;
    for (uint32_t i = _head; i != _named; i++) {
        struct packet *p = &_packets[i % NETD_VZ_QUEUE];
        if (p->done && p->element) [p->element returnToQueue], p->element = nil;
    }
    while (_head != _named && !_packets[_head % NETD_VZ_QUEUE].element) _head++;
    return any;
}

- (bool)fromGuestLocal:(bool)sleep {
    if (_tx == NEW) {
        if (![self canSearch:TXQ]) {
            _tx = NOT_FOUND;
        } else {
            // Nothing else is taken until this one is back.
            VZVirtioQueueElement *e = [_guest[TXQ] nextElement];
            if (!e) return false;
            [self findTransmitQueue:e];
            [self pass:e];
            ring_publish(&_ring[TXQ]);
            return true;
        }
    }
    if (_tx == CHECKING) {
        bool any = [self returnHeld];
        if (_nfree < NETD_VZ_QUEUE) return any;
        _txRing = [self marked:TXQ];
        _tx = _txRing ? FOUND : NOT_FOUND;
        _head = _named = _tail = 0;
        _txWrap = true, _txArmed = false;
        if (_txPeek == _guest[TXQ].queueSize) _txPeek = 0, _txWrap = false;
    }
    if (_tx == NOT_FOUND) return [self fromGuest];

    bool any = [self returnPackets:sleep];
    if (!_broken) any |= [self takePackets];
    while (sleep && !_txArmed && !_broken) {
        if (![self nameUpTo:_tail]) break;
        VZVirtioQueueElement *e = [_guest[TXQ] nextElement];
        if (!e) {
            _txArmed = true;
            break;
        }
        // Came just now.
        uint32_t at = _tail;
        if (![self takePackets] || _named != at) return [self broken:"unexpected packet"];
        _packets[at % NETD_VZ_QUEUE].element = e, _named++;
        any = true;
    }
    return any;
}

// MARK: Receive

- (bool)findReceiveQueue {
    if (![self canSearch:RXQ] || !(_device.negotiatedFeatures.subset0 & MERGE)) {
        _rx = NOT_FOUND;
        return true;
    }
    VZVirtioQueueElement *e = [_guest[RXQ] nextElement];
    if (!e) return false;
    // Given back at once: too short to be a packet.
    struct { uint8_t bytes[HEADER]; } mark;
    arc4random_buf(&mark, sizeof mark);
    if (e.writeBuffersByteCount >= sizeof mark && [e writeBuffer:&mark exactLength:sizeof mark error:nil]) {
        [self search:RXQ where:^bool(const struct packed *d) {
            return (d->flags & (WRITE | NEXT | INDIRECT)) == WRITE && d->len >= sizeof mark && [self holds:d->addr length:d->len] &&
                   !memcmp([self at:d->addr], &mark, sizeof mark);
        }];
    }
    [e returnToQueue];
    _rxRing = [self marked:RXQ];
    _rx = _rxRing ? FOUND : NOT_FOUND;
    _rxAt = 1, _rxWrap = true;
    return true;
}

// Netd's queue of buffers is empty so far.
- (void)offerBuffers {
    if (_rx == FOUND) {
        _rxPeek = _rxAt, _rxPeekWrap = _rxWrap, _nlent = 0;
        [self lend:false];
        return;
    }
    for (uint32_t i = 0; i < _rxSlots; i++) {
        _ring[RXQ].desc[i] = (struct desc){NETD_VZ_SHARED + NETD_VZ_SLOTS + (uint64_t)i * NETD_VZ_SLOT, NETD_VZ_SLOT, WRITE, 0};
        ring_offer(&_ring[RXQ], (uint16_t)i);
    }
    ring_publish(&_ring[RXQ]);
}

// Lends netd what the guest offers; true if that was something.
- (bool)lend:(bool)sleep {
    struct ring *r = &_ring[RXQ];
    uint16_t size = _guest[RXQ].queueSize, had = _nlent;
    while (_nlent < size) {
        uint16_t flags = flagsOf(&_rxRing[_rxPeek]);
        if (!offered(flags, _rxPeekWrap)) break;
        struct packed d = _rxRing[_rxPeek];
        d.flags = flags;
        if ((flags & (WRITE | NEXT | INDIRECT)) != WRITE || ![self holds:d.addr length:d.len]) return [self broken:"unexpected receive buffer"];
        _lent[_rxPeek] = d;
        r->desc[_rxPeek] = (struct desc){d.addr, d.len, WRITE, 0};
        ring_offer(r, _rxPeek);
        _nlent++;
        if (++_rxPeek == size) _rxPeek = 0, _rxPeekWrap = !_rxPeekWrap;
    }
    ring_publish(r);
    // The framework would tell of new buffers only when all are used, and one
    // is not enough for a packet from another guest. So look now and then.
    if (_nlent > had) _delay = 0;
    if (sleep && _nlent < size / 4 && !_timer) {
        _timer = true;
        _delay = MIN(MAX(2 * _delay, 100), 10000);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(_delay * NSEC_PER_USEC)), _queue, ^{
            self->_timer = false;
            [self turn];
        });
    }
    return _nlent > had;
}

// Netd has filled buffers in their order, and publishes whole packets.
- (bool)toGuestLocal {
    if (_rx == NEW) {
        if (![self findReceiveQueue]) return false;
        [self offerBuffers];
    }
    if (_rx == NOT_FOUND) {
        bool full;
        return [self toGuest:&full];
    }
    struct ring *r = &_ring[RXQ];
    uint16_t size = _guest[RXQ].queueSize;
    uint16_t n = (uint16_t)(atomic_load_explicit(&r->used[1], memory_order_acquire) - r->seen);
    if (n == 0) return [self lend:false];
    if (n > _nlent) return [self broken:"netd used more than it had"];
    uint32_t lens[NETD_VZ_QUEUE], id;
    size_t total = 0;
    uint16_t first = _rxAt, at = first;
    for (uint16_t i = 0; i < n; i++, at = (uint16_t)((at + 1) % size)) {
        ring_used(r, &id, &lens[i]);
        ring_done(r);
        if (id != at || lens[i] > _lent[at].len) return [self broken:"netd used the wrong buffer"];
        total += lens[i];
        if (i + 1 < n) _rxRing[at].flags = _lent[at].flags | NEXT;
        else _rxRing[at].id = _lent[first].id;
    }
    _large |= total >= LARGE;
    atomic_thread_fence(memory_order_seq_cst);
    VZVirtioQueueElement *e = [_guest[RXQ] nextElement];
    if (!e) return [self broken:"buffers vanished"];
    // Copies the data onto itself, which costs nothing and records the length.
    if (lens[0] > 0 && ![e writeBuffer:[self at:_lent[first].addr] exactLength:lens[0] error:nil]) return [self broken:"cannot fill a buffer"];
    for (uint16_t i = 0; i < n; i++) {
        if (i > 0) {
            struct packed *d = &_rxRing[_rxAt];
            d->id = _lent[_rxAt].id, d->len = lens[i], d->flags = _rxWrap ? AVAIL | USED : 0;
        }
        if (++_rxAt == size) _rxAt = 0, _rxWrap = !_rxWrap;
    }
    atomic_thread_fence(memory_order_seq_cst);
    [e returnToQueue];
    _nlent -= n;
    [self lend:false];
    return true;
}

// Netd has left; what it had goes back, or is lent to the next one.
- (void)takeBack {
    if (_up && _tx == FOUND && !_broken && [self nameUpTo:_tail]) {
        for (uint32_t i = _head; i != _tail; i++) [_packets[i % NETD_VZ_QUEUE].element returnToQueue];
        _head = _tail, _txArmed = false;
    }
    for (size_t i = 0; i < NETD_VZ_QUEUE; i++) _packets[i].element = nil;
}

// Everything there is to do now; true if there was something.
- (bool)pump:(bool)sleep {
    if (!_up || _sock < 0 || _state != READY) return false;
    bool any = [self fromGuestLocal:sleep];
    if (!_broken) any |= [self toGuestLocal];
    if (sleep && !_broken) {
        if (_rx == FOUND) any |= [self lend:true];
        // Other guests' threads fill buffers too.
        any |= ring_ask(&_ring[RXQ]);
    }
    if (_broken) {
        _up = false;
        [self disconnect];
        return false;
    }
    return any;
}

// MARK: Without netd's thread

// Nobody to send them to.
- (void)discard {
    if (_local && (_tx == NEW || _tx == CHECKING)) return; // the search needs them
    for (VZVirtioQueueElement *e; (e = [_guest[TXQ] nextElement]);) {
        for (bool more = _tx == FOUND; more;) {
            more = _txRing[_txPeek].flags & NEXT;
            if (++_txPeek == _guest[TXQ].queueSize) _txPeek = 0, _txWrap = !_txWrap;
        }
        [e returnToQueue];
    }
}

- (void)turn {
    if (_turning || !_up) return;
    if (_sock < 0 || _state != READY) return [self discard];
    if (_pumped) {
        uint64_t one = 1;
        (void)write(_ring[TXQ].kick, &one, sizeof one);
        return;
    }
    _turning = true;
    uint64_t start = now(), last = start, t = start;
    for (bool more = true; more;) {
        @autoreleasepool {
            bool full = false, any;
            if (_local) {
                any = [self pump:false];
            } else {
                any = [self fromGuest];
                any |= [self toGuest:&full];
            }
            if (_sock < 0) break;
            t = now();
            if (any) last = t;
            if (_large) _bulk = t, _large = false;
            if (t - start > TURN_NS) {
                // Lets the framework have its say.
                dispatch_async(_queue, ^{ [self turn]; });
                break;
            }
            if (t - last > (t - _bulk < BULK_NS ? BULK_SPIN_NS : SPIN_NS)) {
                // The guest notifies of new buffers and packets by itself.
                more = _local && [self pump:true];
                if (_sock < 0) break;
                more |= ring_ask(&_ring[TXQ]);
                more |= ring_ask(&_ring[RXQ]) && !full;
                last = more ? t : last;
            }
        }
    }
    _turning = false;
}

@end

static bool pump(void *card, bool sleep) {
    __block bool any = false;
    if (@available(macOS 27.0, *)) {
        NetdVzCard *c = (__bridge NetdVzCard *)card;
        dispatch_sync(c->_queue, ^{
            @autoreleasepool { any = [c pump:sleep]; }
        });
    }
    return any;
}

static void *create(const char *path, const uint8_t mac[6], bool local) {
    if (@available(macOS 27.0, *)) {
        NetdVzCard *card = [NetdVzCard new];
        card->_local = local;
        card->_path = @(path);
        card->_sock = -1;
        // Any higher, and the guest's processors are moved to the slow cores.
        card->_queue = dispatch_queue_create("netd_vz", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_DEFAULT, 0));
        // The framework does not keep its delegates.
        static NSMutableArray *cards;
        static dispatch_once_t once;
        dispatch_once(&once, ^{ cards = [NSMutableArray new]; });
        @synchronized(cards) { [cards addObject:card]; }

        VZCustomVirtioDeviceConfiguration *c = [VZCustomVirtioDeviceConfiguration new];
        c.deviceID = 1;
        c.PCIClassID = 2; // network, Ethernet
        c.PCISubclassID = 0;
        c.virtioQueueCount = 2;
        // CSUM, GUEST_CSUM, MTU, MAC, GUEST_TSO4, HOST_TSO4, STATUS
        c.optionalFeatures.subset0 |= 1u << 0 | 1u << 1 | 1u << 3 | 1u << 5 | 1u << 7 | 1u << 11 | 1u << 16;
        if (local) c.optionalFeatures.subset0 |= MERGE;
        uint8_t config[12] = {0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0xf0, 0xff}; // link up, one pair, MTU 65520
        memcpy(config, mac, 6);
        c.deviceSpecificConfiguration = [[VZVirtioDeviceSpecificConfiguration alloc] initWithConfigurationData:[NSData dataWithBytes:config length:sizeof config]];
        c.provider = [[VZCustomVirtioDeviceDelegateProvider alloc] initWithDeviceQueue:card->_queue delegate:card];
        return (void *)CFBridgingRetain(c);
    }
    return NULL;
}

void *netd_vz_device_create(const char *path, const uint8_t mac[6]) { return create(path, mac, false); }
void *netd_vz_device_create_local(const char *path, const uint8_t mac[6]) { return create(path, mac, true); }
