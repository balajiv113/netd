// See netd_vz.h. Everything here runs on the device's own serial queue.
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

API_AVAILABLE(macos(27.0))
@interface NetdVzCard : NSObject <VZCustomVirtioDeviceConfigurationDelegate, VZCustomVirtioDeviceDelegate>
@end

@implementation NetdVzCard {
    @public
    NSString *_path;
    dispatch_queue_t _queue;
    __weak VZCustomVirtioDevice *_device;
    VZVirtioQueue *_guest[2];
    bool _up; // the guest's driver is ready

    int _sock; // -1 without netd
    uint32_t _session;
    dispatch_source_t _sockEvents, _callEvents;
    uint8_t *_shared;
    size_t _size;
    uint32_t _rxSlots;
    struct ring _ring[2];
    VZGuestMemoryMapping *_ram;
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
        VZGuestMemoryMapping *m = [self ramFrom:start.unsignedLongLongValue];
        if (m.length > _ram.length) _ram = m;
        if (_ram) break;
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
    int fds[4] = {-1, -1, -1, -1}; // memory, kicks for TX and RX, call
    struct netd_vz_hello h;
    struct timeval limit = {.tv_sec = 2};
    bool ok = false;
    if (s < 0) return [self retry];
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    fcntl(s, F_SETFD, FD_CLOEXEC);
    if (connect(s, (struct sockaddr *)&a, sizeof a) == 0) {
        ok = receive(s, &h, fds) && !memcmp(h.magic, NETD_VZ_MAGIC, 8) && h.rx_slots > 0 && h.rx_slots <= NETD_VZ_QUEUE &&
             h.size >= NETD_VZ_SLOTS + (uint64_t)(h.rx_slots + NETD_VZ_QUEUE) * NETD_VZ_SLOT && memchr(h.service, 0, sizeof h.service);
        if (!ok) warn("netd did not answer as expected");
    }
    VZNegotiatedVirtioFeatureSet *f = _device.negotiatedFeatures;
    uint64_t net = 1ull << 0 | 1ull << 1 | 1ull << 7 | 1ull << 11 | 1ull << 32; // offloads, and VERSION_1
    uint64_t features = ((uint64_t)f.subset1 << 32 | f.subset0) & net;
    if (ok && features & ~h.features) warn("this netd cannot handle the guest's features"), ok = false;
    if (ok) {
        _size = h.size;
        void *p = mmap(NULL, _size, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
        ok = p != MAP_FAILED;
        _shared = ok ? p : NULL;
    }
    if (ok) {
        for (int q = 0; q < 2; q++) {
            uint8_t *r = _shared + (q == RXQ ? NETD_VZ_RX : NETD_VZ_TX);
            _ring[q] = (struct ring){.desc = (void *)r, .avail = (void *)(r + NETD_VZ_AVAIL), .used = (void *)(r + NETD_VZ_USED), .kick = fds[q == TXQ ? 1 : 2]};
        }
        _rxSlots = h.rx_slots;
        for (uint32_t i = 0; i < _rxSlots; i++) {
            _ring[RXQ].desc[i] = (struct desc){NETD_VZ_SHARED + NETD_VZ_SLOTS + (uint64_t)i * NETD_VZ_SLOT, NETD_VZ_SLOT, WRITE, 0};
            ring_offer(&_ring[RXQ], (uint16_t)i);
        }
        for (_nfree = 0; _nfree < NETD_VZ_QUEUE; _nfree++) _free[_nfree] = (uint16_t)(NETD_VZ_QUEUE - 1 - _nfree);
        struct netd_vz_ready r = {.features = features};
        memcpy(r.magic, NETD_VZ_MAGIC, 8);
        if ([self shareRam:h.service]) r.ram_start = _ram.physicalAddress, r.ram_size = _ram.length;
        else _ram = nil;
        char go;
        ok = send(s, &r, sizeof r, 0) == sizeof r && recv(s, &go, 1, 0) == 1;
    }
    if (fds[0] >= 0) close(fds[0]);
    if (!ok) {
        for (int i = 1; i < 4; i++) if (fds[i] >= 0) close(fds[i]);
        close(s);
        [self unmap];
        return [self retry];
    }
    // Netd may leave at any time, which must not end this program.
    for (int i = 1; i < 4; i++) fcntl(fds[i], F_SETFD, FD_CLOEXEC), fcntl(fds[i], F_SETNOSIGPIPE, 1);
    _sock = s;
    int kickTx = fds[1], kickRx = fds[2], call = fds[3];
    uint32_t session = ++_session;
    _sockEvents = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)s, 0, _queue);
    dispatch_source_set_event_handler(_sockEvents, ^{
        char b[16];
        // Nothing is sent, so this is the end.
        if (session == self->_session && self->_sock >= 0 && recv(s, b, sizeof b, MSG_DONTWAIT) <= 0) {
            warn("netd has left; waiting for it to come back");
            [self disconnect];
            [self retry];
        }
    });
    dispatch_source_set_cancel_handler(_sockEvents, ^{ close(s), close(kickTx), close(kickRx); });
    _callEvents = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)call, 0, _queue);
    dispatch_source_set_event_handler(_callEvents, ^{
        char b[512];
        while (read(call, b, sizeof b) == sizeof b) {}
        if (session == self->_session) [self turn];
    });
    dispatch_source_set_cancel_handler(_callEvents, ^{ close(call); });
    dispatch_resume(_sockEvents);
    dispatch_resume(_callEvents);
    [self turn];
}

- (void)unmap {
    if (_shared) munmap(_shared, _size);
    _shared = NULL;
    _ram = nil;
}

- (void)disconnect {
    if (_sock < 0) return;
    _sock = -1;
    dispatch_source_cancel(_sockEvents);
    dispatch_source_cancel(_callEvents);
    _sockEvents = _callEvents = nil;
    for (int i = 0; i < NETD_VZ_QUEUE; i++) {
        // Lost, as on a real network.
        if (_up) [_held[i] returnToQueue];
        _held[i] = nil;
    }
    while (!_up && _nbuffers > 0) _buffers[--_nbuffers] = nil;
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
    bool named = ram && parts.count <= NETD_VZ_PARTS;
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

- (bool)fromGuest {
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
    for (size_t n = 1; _nfree > 0; n++) {
        VZVirtioQueueElement *e = [_guest[TXQ] nextElement];
        if (!e) break;
        any = true;
        uint16_t slot = _free[_nfree - 1];
        if ([self describe:e as:slot]) {
            _nfree--;
            _held[slot] = e;
            ring_offer(r, slot);
            if (n % BATCH == 0) ring_publish(r);
        } else {
            [e returnToQueue];
        }
    }
    ring_publish(r);
    return any;
}

// Sets `full` if the guest has no buffers left.
- (bool)toGuest:(bool *)full {
    struct ring *r = &_ring[RXQ];
    uint32_t id, len;
    bool any = false;
    *full = false;
    for (size_t n = 1; ring_used(r, &id, &len); n++) {
        while (_nbuffers < NETD_VZ_QUEUE) {
            VZVirtioQueueElement *e = [_guest[RXQ] nextElement];
            if (!e) break;
            _buffers[_nbuffers++] = e;
        }
        if (_nbuffers == 0) {
            *full = true;
            break;
        }
        ring_done(r);
        any = true;
        if (id >= _rxSlots) continue;
        VZVirtioQueueElement *e = _buffers[_nbuffers - 1];
        if (len > 0 && len <= NETD_VZ_SLOT && len <= e.writeBuffersByteCount) {
            _large |= len >= LARGE;
            [e writeBuffer:_shared + NETD_VZ_SLOTS + (size_t)id * NETD_VZ_SLOT exactLength:len error:nil];
            [e returnToQueue];
            _buffers[--_nbuffers] = nil;
        }
        ring_offer(r, (uint16_t)id);
        if (n % BATCH == 0) ring_publish(r);
    }
    ring_publish(r);
    return any;
}

- (void)turn {
    if (_turning || !_up) return;
    if (_sock < 0) {
        // Nobody to send them to.
        for (VZVirtioQueueElement *e; (e = [_guest[TXQ] nextElement]);) [e returnToQueue];
        return;
    }
    _turning = true;
    uint64_t start = now(), last = start, t = start;
    for (bool more = true; more;) {
        @autoreleasepool {
            bool full, any = [self fromGuest];
            any |= [self toGuest:&full];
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
                more = ring_ask(&_ring[TXQ]);
                more |= ring_ask(&_ring[RXQ]) && !full;
                last = more ? t : last;
            }
        }
    }
    _turning = false;
}

@end

void *netd_vz_device_create(const char *path, const uint8_t mac[6]) {
    if (@available(macOS 27.0, *)) {
        NetdVzCard *card = [NetdVzCard new];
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
        uint8_t config[12] = {0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0xf0, 0xff}; // link up, one pair, MTU 65520
        memcpy(config, mac, 6);
        c.deviceSpecificConfiguration = [[VZVirtioDeviceSpecificConfiguration alloc] initWithConfigurationData:[NSData dataWithBytes:config length:sizeof config]];
        c.provider = [[VZCustomVirtioDeviceDelegateProvider alloc] initWithDeviceQueue:card->_queue delegate:card];
        return (void *)CFBridgingRetain(c);
    }
    return NULL;
}
