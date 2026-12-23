// See netd_vz_core.h. Everything here runs on the device's own serial queue. If
// netd is in this program its thread enters that queue to do the work.
#include "netd_vz_core.h"

#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <os/lock.h>
#include <servers/bootstrap.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

// What both processes have to agree on; see crates/netd/src/vunet/vz.rs.
#define NETD_VZ_MAGIC "netdvz02"
#define NETD_VZ_QUEUE 256   // descriptors per queue
#define NETD_VZ_PARTS 64    // per packet
#define NETD_VZ_SLOT 0x10100 // packet header and the largest frame
// Offsets in the shared memory: each queue's rings, the lists of parts of the
// packets from the guest, and buffers for packets in either direction.
#define NETD_VZ_RX 0x0000
#define NETD_VZ_TX 0x4000
#define NETD_VZ_AVAIL 0x1000
#define NETD_VZ_USED 0x2000
#define NETD_VZ_TABLES 0x8000
#define NETD_VZ_SLOTS 0x50000
// Address of the shared memory in descriptors; others are the guest's.
#define NETD_VZ_SHARED (1ull << 56)

// From netd, with descriptors: shared memory, one to notify it of packets
// from the guest, one for new buffers, and one that it notifies.
struct netd_vz_hello {
    char magic[8];
    uint64_t features; // that it can handle
    uint64_t size;     // of the shared memory
    uint32_t rx_slots;
    uint32_t reserved;
    char service[64]; // takes the guest's memory in a Mach message
};

struct netd_vz_ready {
    char magic[8];
    uint64_t features; // that the guest has accepted
    uint64_t ram_start; // guest-physical
    uint64_t ram_size;  // 0 if it could not be shared
    // If netd is in this program: bool pump(card, sleep), for its thread to call.
    uint64_t pump, card;
};

enum { RXQ = 0, TXQ = 1, NEXT = 1, WRITE = 2, INDIRECT = 4, HEADER = 12 };
// Features: merged receive buffers, packed queues.
static const uint64_t MERGE = 1 << 15, PACKED = 1ull << 34;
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
    void *element;
};

// Whether we know where a queue of the guest is in its memory.
enum search { NEW, CHECKING, FOUND, NOT_FOUND };

struct netd_vz_card {
    char *path;
    struct netd_vz_ops ops;
    void *ctx;
    dispatch_queue_t queue; // the device's, or if that is out of reach, one for events
    bool direct;            // it is the device's
    uint64_t features;      // agreed with the guest
    uint16_t sizes[2];      // of the guest's queues
    bool up; // the guest's driver is ready

    int sock; // -1 without netd
    enum { HELLO, GO, READY } state; // what netd is to send next
    bool pumped; // by netd's thread
    uint32_t session;
    dispatch_source_t sockEvents, callEvents;
    uint8_t *shared;
    size_t size;
    uint32_t rxSlots;
    struct ring ring[2];
    uint8_t *ram; // the guest's memory, at ramStart for the guest
    uint64_t ramStart, ramSize;
    os_unfair_lock life; // whoever holds it can use shared memory and the guest's
    bool ramShared; // with netd
    void *held[NETD_VZ_QUEUE]; // packets that netd works on
    uint16_t free[NETD_VZ_QUEUE];
    size_t nfree;
    // The guest's receive buffers. It offers up to 16 MB, so in their order
    // each would have left the caches when its turn comes: 2 to 3 times slower
    // here and for the guest. Its latest are those it has just worked with.
    void *buffers[NETD_VZ_QUEUE];
    size_t nbuffers;
    uint64_t bulk; // when the last large packet came by
    bool turning, large; // there was a large packet in this round

    // MARK: only with `rings`; see "The guest's own queues"
    bool rings, broken;
    const struct packed *candidates[CANDIDATES];
    size_t ncandidates;

    enum search rx;
    struct packed *rxRing;
    // The guest's buffers from rxAt to rxPeek are lent to netd.
    uint16_t rxAt, rxPeek, nlent;
    bool rxWrap, rxPeekWrap, timer;
    uint64_t delay;
    struct packed lent[NETD_VZ_QUEUE];

    enum search tx;
    struct packed *txRing;
    uint16_t txPeek;
    bool txWrap, txArmed; // the guest notifies of the next packet
    // Packets that netd has, by its names for them, which come from `free`. Those
    // without an element are in `waiting` too, in the guest's order.
    struct packet packets[NETD_VZ_QUEUE];
    uint16_t waiting[NETD_VZ_QUEUE];
    uint32_t first, last; // of `waiting`
    size_t named;         // packets with an element
};

static void warn(const char *what) { fprintf(stderr, "netd_vz: %s\n", what); }

static void turn(struct netd_vz_card *c);
static void dial(struct netd_vz_card *c);
static void hear(struct netd_vz_card *c);
static bool greet(struct netd_vz_card *c);
static void disconnect(struct netd_vz_card *c);
static void offerBuffers(struct netd_vz_card *c);
static bool name(struct netd_vz_card *c, uint32_t n);
static void takeBack(struct netd_vz_card *c);
static bool lend(struct netd_vz_card *c, bool sleep);
static bool pump(void *card, bool sleep);

// MARK: The framework

static void *next(struct netd_vz_card *c, int queue) { return c->ops.next(c->ctx, queue); }
static void giveBack(struct netd_vz_card *c, void *e) { c->ops.give_back(c->ctx, e); }

// After the guest is gone.
static void forget(struct netd_vz_card *c, void **e) {
    if (*e) c->ops.forget(c->ctx, *e);
    *e = NULL;
}

static void call(void *block) { ((dispatch_block_t)block)(); }

// Enters the device's queue, from the one for events.
static void enter(struct netd_vz_card *c, dispatch_block_t f) {
    if (c->direct) f();
    else c->ops.run(c->ctx, call, (void *)f);
}

// MARK: Life cycle

struct netd_vz_card *netd_vz_card_new(const char *path, bool rings, const struct netd_vz_ops *ops, void *ctx, void *queue) {
    struct netd_vz_card *c = calloc(1, sizeof *c);
    c->path = strdup(path);
    c->rings = rings;
    c->ops = *ops, c->ctx = ctx;
    c->direct = queue != NULL;
    c->queue = queue ?: dispatch_queue_create("netd_vz", DISPATCH_QUEUE_SERIAL);
    if (queue) dispatch_retain(c->queue);
    c->life = OS_UNFAIR_LOCK_INIT;
    c->sock = -1;
    return c;
}

uint64_t netd_vz_card_features(bool rings) {
    // CSUM, GUEST_CSUM, MTU, MAC, GUEST_TSO4, HOST_TSO4, STATUS
    return 1 << 0 | 1 << 1 | 1 << 3 | 1 << 5 | 1 << 7 | 1 << 11 | 1 << 16 | (rings ? MERGE : 0);
}

void netd_vz_card_config(const uint8_t mac[6], uint8_t config[NETD_VZ_CONFIG]) {
    static const uint8_t rest[] = {1, 0, 1, 0, 0xf0, 0xff}; // link up, one pair, MTU 65520
    memcpy(config, mac, 6);
    memcpy(config + 6, rest, sizeof rest);
}

void netd_vz_card_start(struct netd_vz_card *c, uint64_t features, uint16_t rx, uint16_t tx) {
    c->features = features;
    c->sizes[RXQ] = rx, c->sizes[TXQ] = tx;
    c->up = rx > 0 && tx > 0;
    dial(c);
}

void netd_vz_card_stop(struct netd_vz_card *c) {
    c->up = false;
    disconnect(c);
    // The guest's memory moves when it restarts.
    os_unfair_lock_lock(&c->life);
    c->ram = NULL;
    c->rx = c->tx = NEW;
    c->rxRing = c->txRing = NULL;
    os_unfair_lock_unlock(&c->life);
    c->broken = false;
}

void netd_vz_card_notified(struct netd_vz_card *c) { turn(c); }

void netd_vz_card_resumed(struct netd_vz_card *c) {
    dispatch_async(c->queue, ^{ enter(c, ^{ turn(c); }); });
}

// MARK: Connection to netd

static void retry(struct netd_vz_card *c) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 200 * NSEC_PER_MSEC), c->queue, ^{
        enter(c, ^{
            if (c->up && c->sock < 0) dial(c);
        });
    });
}

// The largest piece of memory from `start` on.
static bool ramFrom(struct netd_vz_card *c, uint64_t start) {
    uint64_t page = (uint64_t)getpagesize(), good = 0, bad = (1ull << 42) / page;
    void *found = NULL;
    while (bad - good > 1) {
        uint64_t mid = good + (bad - good) / 2;
        void *p = c->ops.map(c->ctx, start, mid * page);
        if (p) found = p, good = mid;
        else bad = mid;
    }
    if (!found) return false;
    c->ramStart = start, c->ramSize = good * page;
    c->ram = found;
    return true;
}

// Gives netd access to the guest's memory; it copies packets otherwise.
static bool shareRam(struct netd_vz_card *c, const char *service) {
    // Where the framework puts it: arm64, and Intel below 3 GiB.
    static const uint64_t starts[] = {0x70000000, 0x40000000, 0x80000000, 0};
    for (size_t i = 0; i < sizeof starts / sizeof *starts && !c->ram; i++) ramFrom(c, starts[i]);
    if (!c->ram) return false;
    memory_object_size_t size = c->ramSize;
    mach_port_t entry = MACH_PORT_NULL, netd = MACH_PORT_NULL;
    kern_return_t e = mach_make_memory_entry_64(mach_task_self(), &size, (mach_vm_address_t)c->ram,
                                                VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_VM_SHARE, &entry, MACH_PORT_NULL);
    if (e == KERN_SUCCESS && size >= c->ramSize) e = bootstrap_look_up(bootstrap_port, service, &netd);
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

static void dial(struct netd_vz_card *c) {
    if (!c->up || c->sock >= 0) return;
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    if (strlcpy(a.sun_path, c->path, sizeof a.sun_path) >= sizeof a.sun_path) return warn("socket path too long");
    int s = socket(AF_UNIX, SOCK_STREAM, 0), one = 1;
    struct timeval limit = {.tv_sec = 2};
    if (s < 0) return retry(c);
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    fcntl(s, F_SETFD, FD_CLOEXEC);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        close(s);
        return retry(c);
    }
    c->sock = s, c->state = HELLO;
    uint32_t session = ++c->session;
    // Never waits for netd: its thread may be waiting for this queue.
    c->sockEvents = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)s, 0, c->queue);
    dispatch_source_set_event_handler(c->sockEvents, ^{
        enter(c, ^{
            if (session == c->session && c->sock >= 0) hear(c);
        });
    });
    dispatch_source_set_cancel_handler(c->sockEvents, ^{ close(s); });
    dispatch_resume(c->sockEvents);
}

static void hear(struct netd_vz_card *c) {
    char go;
    if (c->state == HELLO) {
        if (greet(c)) c->state = GO;
        else disconnect(c), retry(c);
        return;
    }
    ssize_t n = recv(c->sock, &go, 1, MSG_DONTWAIT);
    if (n < 0 && errno == EAGAIN) return;
    if (n <= 0) {
        if (c->state == READY) warn("netd has left; waiting for it to come back");
        disconnect(c);
        retry(c);
    } else if (c->state == GO) {
        os_unfair_lock_lock(&c->life);
        c->state = READY;
        os_unfair_lock_unlock(&c->life);
        turn(c);
    }
}

// Takes netd's memory, and gives it the guest's.
static bool greet(struct netd_vz_card *c) {
    int fds[4] = {-1, -1, -1, -1}; // memory, kicks for TX and RX, call
    struct netd_vz_hello h;
    uint64_t net = 1ull << 0 | 1ull << 1 | 1ull << 7 | 1ull << 11 | MERGE | 1ull << 32; // offloads, and VERSION_1
    uint64_t features = c->features & net;
    bool ok = receive(c->sock, &h, fds) && !memcmp(h.magic, NETD_VZ_MAGIC, 8) && h.rx_slots > 0 && h.rx_slots <= NETD_VZ_QUEUE &&
              h.size >= NETD_VZ_SLOTS + (uint64_t)(h.rx_slots + NETD_VZ_QUEUE) * NETD_VZ_SLOT && memchr(h.service, 0, sizeof h.service);
    if (!ok) warn("netd did not answer as expected");
    if (ok && features & ~h.features) warn("this netd cannot handle the guest's features"), ok = false;
    if (ok) {
        c->size = h.size;
        void *p = mmap(NULL, c->size, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
        ok = p != MAP_FAILED;
        c->shared = ok ? p : NULL;
    }
    if (fds[0] >= 0) close(fds[0]);
    if (!ok) {
        for (int i = 1; i < 4; i++) if (fds[i] >= 0) close(fds[i]);
        return false;
    }
    // Netd may leave at any time, which must not end this program.
    for (int i = 1; i < 4; i++) fcntl(fds[i], F_SETFD, FD_CLOEXEC), fcntl(fds[i], F_SETNOSIGPIPE, 1);
    for (int q = 0; q < 2; q++) {
        uint8_t *r = c->shared + (q == RXQ ? NETD_VZ_RX : NETD_VZ_TX);
        c->ring[q] = (struct ring){.desc = (void *)r, .avail = (void *)(r + NETD_VZ_AVAIL), .used = (void *)(r + NETD_VZ_USED), .kick = fds[q == TXQ ? 1 : 2]};
    }
    int call = fds[3];
    uint32_t session = c->session;
    c->callEvents = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)call, 0, c->queue);
    dispatch_source_set_event_handler(c->callEvents, ^{
        char b[512];
        while (read(call, b, sizeof b) == sizeof b) {}
        enter(c, ^{
            if (session == c->session) turn(c);
        });
    });
    dispatch_source_set_cancel_handler(c->callEvents, ^{ close(call); });
    dispatch_resume(c->callEvents);

    c->rxSlots = h.rx_slots;
    for (c->nfree = 0; c->nfree < NETD_VZ_QUEUE; c->nfree++) c->free[c->nfree] = (uint16_t)(NETD_VZ_QUEUE - 1 - c->nfree);
    struct netd_vz_ready r = {.features = features};
    memcpy(r.magic, NETD_VZ_MAGIC, 8);
    c->ramShared = shareRam(c, h.service);
    if (c->ramShared) r.ram_start = c->ramStart, r.ram_size = c->ramSize;
    if (!c->rings || c->rx != NEW) offerBuffers(c);
    pid_t pid = 0;
    socklen_t len = sizeof pid;
    c->pumped = c->rings && getsockopt(c->sock, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0 && pid == getpid();
    if (c->pumped) r.pump = (uint64_t)(uintptr_t)pump, r.card = (uint64_t)(uintptr_t)c;
    return send(c->sock, &r, sizeof r, 0) == sizeof r;
}

static void unmap(struct netd_vz_card *c) {
    os_unfair_lock_lock(&c->life);
    if (c->shared) munmap(c->shared, c->size);
    c->shared = NULL;
    os_unfair_lock_unlock(&c->life);
    c->ramShared = false;
}

static void disconnect(struct netd_vz_card *c) {
    if (c->sock < 0) return;
    c->sock = -1;
    os_unfair_lock_lock(&c->life);
    c->state = HELLO;
    os_unfair_lock_unlock(&c->life);
    dispatch_source_cancel(c->sockEvents);
    if (c->callEvents) dispatch_source_cancel(c->callEvents), close(c->ring[RXQ].kick), close(c->ring[TXQ].kick);
    dispatch_release(c->sockEvents);
    if (c->callEvents) dispatch_release(c->callEvents);
    c->sockEvents = c->callEvents = NULL;
    for (int i = 0; i < NETD_VZ_QUEUE; i++) {
        // Lost, as on a real network.
        if (c->up && c->held[i]) giveBack(c, c->held[i]), c->held[i] = NULL;
        forget(c, &c->held[i]);
    }
    while (!c->up && c->nbuffers > 0) forget(c, &c->buffers[--c->nbuffers]);
    takeBack(c);
    unmap(c);
}

// MARK: Packets

// Names the parts of a packet from the guest, or copies it if that fails.
static bool describe(struct netd_vz_card *c, void *e, uint16_t id) {
    struct desc *table = (struct desc *)(void *)(c->shared + NETD_VZ_TABLES) + (size_t)id * NETD_VZ_PARTS;
    struct netd_vz_part parts[NETD_VZ_PARTS];
    size_t total = c->ops.readable(c->ctx, e);
    if (total <= HEADER || total > NETD_VZ_SLOT) return false;
    c->large |= total >= LARGE;
    size_t n = c->ramShared && c->ops.parts ? c->ops.parts(c->ctx, e, parts, NETD_VZ_PARTS) : 0;
    for (size_t i = 0; i < n; i++) {
        const uint8_t *p = parts[i].at;
        if (p < c->ram || parts[i].len > c->ramSize || (size_t)(p - c->ram) > c->ramSize - parts[i].len) n = 0;
        else table[i] = (struct desc){c->ramStart + (uint64_t)(p - c->ram), (uint32_t)parts[i].len, NEXT, (uint16_t)(i + 1)};
    }
    if (n > 0) {
        table[n - 1].flags = 0;
        c->ring[TXQ].desc[id] = (struct desc){NETD_VZ_SHARED + NETD_VZ_TABLES + (uint64_t)id * NETD_VZ_PARTS * sizeof(struct desc),
                                              (uint32_t)(n * sizeof(struct desc)), INDIRECT, 0};
        return true;
    }
    uint64_t at = NETD_VZ_SLOTS + (uint64_t)(c->rxSlots + id) * NETD_VZ_SLOT;
    if (!c->ops.read(c->ctx, e, c->shared + at, total)) return false;
    c->ring[TXQ].desc[id] = (struct desc){NETD_VZ_SHARED + at, (uint32_t)total, 0, 0};
    return true;
}

// Gives back what netd is done with.
static bool returnHeld(struct netd_vz_card *c) {
    struct ring *r = &c->ring[TXQ];
    uint32_t id, len;
    bool any = false;
    while (ring_used(r, &id, &len)) {
        ring_done(r);
        if (id >= NETD_VZ_QUEUE || !c->held[id]) continue;
        giveBack(c, c->held[id]);
        c->held[id] = NULL;
        c->free[c->nfree++] = (uint16_t)id;
        any = true;
    }
    return any;
}

static void pass(struct netd_vz_card *c, void *e) {
    uint16_t slot = c->free[c->nfree - 1];
    if (!describe(c, e, slot)) {
        giveBack(c, e);
        return;
    }
    c->nfree--;
    c->held[slot] = e;
    ring_offer(&c->ring[TXQ], slot);
}

static bool fromGuest(struct netd_vz_card *c) {
    bool any = returnHeld(c);
    for (size_t n = 1; c->nfree > 0; n++) {
        void *e = next(c, TXQ);
        if (!e) break;
        any = true;
        pass(c, e);
        if (n % BATCH == 0) ring_publish(&c->ring[TXQ]);
    }
    ring_publish(&c->ring[TXQ]);
    return any;
}

static void takeBuffers(struct netd_vz_card *c) {
    while (c->nbuffers < NETD_VZ_QUEUE) {
        void *e = next(c, RXQ);
        if (!e) break;
        c->buffers[c->nbuffers++] = e;
    }
}

// Sets `full` if the guest has no buffers left.
static bool toGuest(struct netd_vz_card *c, bool *full) {
    struct ring *r = &c->ring[RXQ];
    uint32_t id, len;
    bool any = false;
    *full = false;
    for (size_t n = 1; ring_used(r, &id, &len); n++) {
        takeBuffers(c);
        // With merged buffers a packet may take several.
        bool merge = c->features & MERGE;
        size_t k = 0, room = 0;
        while (room < len && k < c->nbuffers && (k == 0 || merge)) room += c->ops.writable(c->ctx, c->buffers[c->nbuffers - ++k]);
        if (c->nbuffers == 0 || (merge && room < len && c->nbuffers < NETD_VZ_QUEUE)) {
            *full = true;
            break;
        }
        ring_done(r);
        any = true;
        if (id >= c->rxSlots) continue;
        if (len > HEADER && len <= NETD_VZ_SLOT && len <= room) {
            c->large |= len >= LARGE;
            uint8_t *from = c->shared + NETD_VZ_SLOTS + (size_t)id * NETD_VZ_SLOT;
            uint16_t bufs = (uint16_t)k;
            memcpy(from + 10, &bufs, sizeof bufs);
            for (size_t i = 1, left = len; i <= k; i++) {
                size_t part = MIN(left, c->ops.writable(c->ctx, c->buffers[c->nbuffers - i]));
                c->ops.write(c->ctx, c->buffers[c->nbuffers - i], from, part);
                from += part, left -= part;
            }
            for (; k > 0; k--) {
                giveBack(c, c->buffers[--c->nbuffers]);
                c->buffers[c->nbuffers] = NULL;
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
static bool broken(struct netd_vz_card *c, const char *what) {
    if (!c->broken) fprintf(stderr, "netd_vz: %s; the guest's network stops\n", what);
    c->broken = true;
    return false;
}

static bool holds(struct netd_vz_card *c, uint64_t addr, uint64_t len) {
    uint64_t start = c->ramStart, size = c->ramSize;
    return addr >= start && len <= size && addr - start <= size - len;
}

static uint8_t *hostOf(struct netd_vz_card *c, uint64_t addr) { return c->ram + (addr - c->ramStart); }

static bool canSearch(struct netd_vz_card *c, int queue) {
    static int off = -1; // for tests
    if (off < 0) off = getenv("NETD_VZ_SEARCH") && !atoi(getenv("NETD_VZ_SEARCH"));
    return !off && c->ramShared && c->features & PACKED && c->sizes[queue] <= NETD_VZ_QUEUE;
}

// Looks for a queue that nothing was used of yet by its first descriptor.
static void search(struct netd_vz_card *c, int queue, bool (^matches)(const struct packed *)) {
    size_t page = (size_t)getpagesize(), size = c->ramSize, length = c->sizes[queue] * sizeof(struct packed);
    uint8_t *ram = c->ram;
    char there[256];
    c->ncandidates = 0;
    for (size_t at = 0; at < size; at += sizeof there * page) {
        size_t n = MIN(sizeof there, (size - at) / page);
        // Do not make the host allocate what the guest has never used.
        if (mincore(ram + at, n * page, there) != 0) memset(there, 1, sizeof there);
        for (size_t i = 0; i < n; i++) {
            for (size_t p = at + i * page; there[i] && p < at + (i + 1) * page; p += 4096) {
                const struct packed *d = (const void *)(ram + p);
                if (p + length > size || (d->flags & (AVAIL | USED)) != AVAIL || !matches(d)) continue;
                if (c->ncandidates < CANDIDATES) c->candidates[c->ncandidates++] = d;
            }
        }
    }
}

// The one that the framework has marked, after its first entry was returned.
// Others are what an earlier system has left behind.
static struct packed *marked(struct netd_vz_card *c, int queue) {
    struct packed *found = NULL;
    for (size_t i = 0; i < c->ncandidates && !found; i++) {
        if ((flagsOf(c->candidates[i]) & (AVAIL | USED)) == (AVAIL | USED)) found = (struct packed *)(uintptr_t)c->candidates[i];
    }
    if (!found) fprintf(stderr, "netd_vz: %s queue not found (%zu candidates); it will be slower\n", queue == RXQ ? "receive" : "transmit", c->ncandidates);
    c->ncandidates = 0;
    return found;
}

// MARK: Transmit

static void findTransmitQueue(struct netd_vz_card *c, const uint8_t *packet, size_t total) {
    search(c, TXQ, ^bool(const struct packed *d) {
        const uint8_t *p = packet;
        size_t left = total, n = c->sizes[TXQ];
        for (bool more = true; more; d++) {
            if (n-- == 0) return false;
            struct packed one = *d;
            const struct packed *list = &one;
            size_t k = 1;
            more = one.flags & NEXT;
            if (!holds(c, one.addr, one.len)) return false;
            if (one.flags & INDIRECT) {
                if (one.addr % 8) return false;
                list = (const void *)hostOf(c, one.addr), k = one.len / sizeof one;
            }
            for (size_t i = 0; i < k; i++) {
                struct packed s = list[i];
                if (s.flags & WRITE || s.len == 0 || s.len > left || !holds(c, s.addr, s.len) || memcmp(hostOf(c, s.addr), p, s.len)) return false;
                p += s.len, left -= s.len;
            }
        }
        return left == 0;
    });
    // Where the second packet will be.
    c->txPeek = 1;
    if (c->ncandidates > 0) while (c->txPeek < c->sizes[TXQ] && c->candidates[0][c->txPeek - 1].flags & NEXT) c->txPeek++;
    c->tx = CHECKING;
}

// Names what the guest has queued to netd.
static bool takePackets(struct netd_vz_card *c) {
    struct ring *r = &c->ring[TXQ];
    uint16_t size = c->sizes[TXQ];
    uint32_t had = c->last;
    while (c->nfree > 0 && offered(flagsOf(&c->txRing[c->txPeek]), c->txWrap)) {
        uint16_t id = c->free[c->nfree - 1];
        struct packet *p = &c->packets[id];
        *p = (struct packet){.slot = c->txPeek, .wrap = c->txWrap};
        struct desc *table = (struct desc *)(void *)(c->shared + NETD_VZ_TABLES) + (size_t)id * NETD_VZ_PARTS;
        size_t n = 0, total = 0;
        bool good = true, more = true;
        while (more) {
            struct packed d = c->txRing[c->txPeek]; // once: the guest may change it
            more = d.flags & NEXT;
            if (more && p->n == size) return broken(c, "endless packet");
            p->id = d.id, p->n++;
            if (++c->txPeek == size) c->txPeek = 0, c->txWrap = !c->txWrap;
            const struct packed *list = &d;
            size_t k = 1;
            if (d.flags & INDIRECT) {
                if (d.addr % 8 || !holds(c, d.addr, d.len)) {
                    good = false;
                    continue;
                }
                list = (const void *)hostOf(c, d.addr), k = d.len / sizeof d;
            }
            for (size_t i = 0; i < k && good; i++) {
                struct packed s = list[i];
                good = n < NETD_VZ_PARTS && !(s.flags & WRITE) && holds(c, s.addr, s.len);
                if (good) table[n] = (struct desc){s.addr, s.len, NEXT, (uint16_t)(n + 1)}, n++, total += s.len;
            }
        }
        c->nfree--;
        c->waiting[c->last++ % NETD_VZ_QUEUE] = id;
        if (!good || n == 0 || total <= HEADER || total > NETD_VZ_SLOT) {
            p->done = true;
            continue;
        }
        c->large |= total >= LARGE;
        table[n - 1].flags = 0;
        r->desc[id] = (struct desc){NETD_VZ_SHARED + NETD_VZ_TABLES + (uint64_t)id * NETD_VZ_PARTS * sizeof(struct desc),
                                    (uint32_t)(n * sizeof(struct desc)), INDIRECT, 0};
        ring_offer(r, id);
    }
    if (c->last == had) return false;
    ring_publish(r);
    // Has the framework stop the guest's notifications.
    if (c->txArmed) c->txArmed = false, name(c, 1);
    return true;
}

// Has the framework name the next `n` packets one by one.
static bool name(struct netd_vz_card *c, uint32_t n) {
    for (; n > 0; n--) {
        void *e = next(c, TXQ);
        if (!e) return broken(c, "a packet vanished");
        c->packets[c->waiting[c->first++ % NETD_VZ_QUEUE]].element = e;
        c->named++;
    }
    return true;
}

static void giveBackNamed(struct netd_vz_card *c, uint16_t id) {
    giveBack(c, c->packets[id].element);
    c->packets[id].element = NULL;
    c->named--;
    c->free[c->nfree++] = id;
}

// Gives back the first `n` that wait. None before them may be left.
static void giveBackWaiting(struct netd_vz_card *c, uint32_t n) {
    uint16_t size = c->sizes[TXQ];
    struct packet *first = &c->packets[c->waiting[c->first % NETD_VZ_QUEUE]], *last = &c->packets[c->waiting[(c->first + n - 1) % NETD_VZ_QUEUE]];
    uint16_t tail = (uint16_t)((last->slot + last->n - 1) % size), at = first->slot;
    for (; at != tail; at = (uint16_t)((at + 1) % size)) c->txRing[at].flags = (uint16_t)((c->txRing[at].flags & ~INDIRECT) | NEXT);
    c->txRing[tail].flags &= (uint16_t)~(INDIRECT | NEXT);
    c->txRing[tail].id = first->id;
    atomic_thread_fence(memory_order_seq_cst);
    void *e = next(c, TXQ);
    if (!e) {
        broken(c, "packets vanished");
        return;
    }
    for (uint32_t i = 0; i < n; i++) {
        uint16_t id = c->waiting[c->first++ % NETD_VZ_QUEUE];
        struct packet *p = &c->packets[id];
        c->free[c->nfree++] = id;
        if (i == 0) continue;
        c->txRing[p->slot].id = p->id, c->txRing[p->slot].len = 0;
        c->txRing[p->slot].flags = p->wrap ? AVAIL | USED : 0;
    }
    atomic_thread_fence(memory_order_seq_cst);
    giveBack(c, e);
    c->txArmed = false;
}

// Gives back what netd is done with: together if that is possible.
static bool returnPackets(struct netd_vz_card *c, bool sleep) {
    struct ring *r = &c->ring[TXQ];
    uint32_t id, len;
    bool any = false;
    for (; ring_used(r, &id, &len); any = true) {
        ring_done(r);
        if (id >= NETD_VZ_QUEUE) continue;
        c->packets[id].done = true;
        if (c->packets[id].element) giveBackNamed(c, (uint16_t)id);
    }
    uint32_t n = 0, waiting = c->last - c->first;
    while (n < waiting && c->packets[c->waiting[(c->first + n) % NETD_VZ_QUEUE]].done) n++;
    if (n > 0 && c->named == 0) giveBackWaiting(c, n), any = true;
    waiting = c->last - c->first;
    if (waiting == 0 || c->broken || (c->named == 0 && !sleep && waiting <= STUCK)) return any;
    // The first one takes longer than others, so all get names, and go back
    // one by one. Before sleeping, too: only a queue that the framework finds
    // empty makes the guest notify.
    n = waiting;
    while (!sleep && n > 0 && !c->packets[c->waiting[(c->first + n - 1) % NETD_VZ_QUEUE]].done) n--;
    uint32_t from = c->first;
    if (!name(c, n)) return any;
    for (uint32_t i = 0; i < n; i++) {
        uint16_t k = c->waiting[(from + i) % NETD_VZ_QUEUE];
        if (c->packets[k].done) giveBackNamed(c, k);
    }
    return any;
}

static bool fromGuestLocal(struct netd_vz_card *c, bool sleep) {
    if (c->tx == NEW) {
        if (!canSearch(c, TXQ)) {
            c->tx = NOT_FOUND;
        } else {
            // Nothing else is taken until this one is back.
            void *e = next(c, TXQ);
            if (!e) return false;
            // Its contents tell where it is in the guest's memory.
            size_t total = c->ops.readable(c->ctx, e);
            uint16_t slot = c->free[c->nfree - 1];
            uint64_t at = NETD_VZ_SLOTS + (uint64_t)(c->rxSlots + slot) * NETD_VZ_SLOT;
            if (total == 0 || total > NETD_VZ_SLOT || !c->ops.read(c->ctx, e, c->shared + at, total)) {
                giveBack(c, e);
                c->tx = NOT_FOUND;
                return true;
            }
            findTransmitQueue(c, c->shared + at, total);
            c->nfree--;
            c->held[slot] = e;
            c->ring[TXQ].desc[slot] = (struct desc){NETD_VZ_SHARED + at, (uint32_t)total, 0, 0};
            ring_offer(&c->ring[TXQ], slot);
            ring_publish(&c->ring[TXQ]);
            return true;
        }
    }
    if (c->tx == CHECKING) {
        bool any = returnHeld(c);
        if (c->nfree < NETD_VZ_QUEUE) return any;
        c->txRing = marked(c, TXQ);
        c->tx = c->txRing ? FOUND : NOT_FOUND;
        c->first = c->last = 0, c->named = 0;
        c->txWrap = true, c->txArmed = false;
        if (c->txPeek == c->sizes[TXQ]) c->txPeek = 0, c->txWrap = false;
    }
    if (c->tx == NOT_FOUND) return fromGuest(c);

    bool any = returnPackets(c, sleep);
    if (!c->broken) any |= takePackets(c);
    while (sleep && !c->txArmed && !c->broken) {
        if (!name(c, c->last - c->first)) break;
        void *e = next(c, TXQ);
        if (!e) {
            c->txArmed = true;
            break;
        }
        // Came just now.
        uint32_t at = c->first;
        if (!takePackets(c)) return broken(c, "unexpected packet");
        c->packets[c->waiting[at % NETD_VZ_QUEUE]].element = e, c->first++, c->named++;
        any = true;
    }
    return any;
}

// MARK: Receive

static bool findReceiveQueue(struct netd_vz_card *c) {
    if (!canSearch(c, RXQ) || !(c->features & MERGE)) {
        c->rx = NOT_FOUND;
        return true;
    }
    void *e = next(c, RXQ);
    if (!e) return false;
    // Given back at once: too short to be a packet.
    struct { uint8_t bytes[HEADER]; } mark;
    arc4random_buf(&mark, sizeof mark);
    if (c->ops.writable(c->ctx, e) >= sizeof mark && c->ops.write(c->ctx, e, &mark, sizeof mark)) {
        search(c, RXQ, ^bool(const struct packed *d) {
            return (d->flags & (WRITE | NEXT | INDIRECT)) == WRITE && d->len >= sizeof mark && holds(c, d->addr, d->len) &&
                   !memcmp(hostOf(c, d->addr), &mark, sizeof mark);
        });
    }
    giveBack(c, e);
    c->rxRing = marked(c, RXQ);
    c->rx = c->rxRing ? FOUND : NOT_FOUND;
    c->rxAt = 1, c->rxWrap = true;
    return true;
}

// Netd's queue of buffers is empty so far.
static void offerBuffers(struct netd_vz_card *c) {
    if (c->rx == FOUND) {
        c->rxPeek = c->rxAt, c->rxPeekWrap = c->rxWrap, c->nlent = 0;
        lend(c, false);
        return;
    }
    for (uint32_t i = 0; i < c->rxSlots; i++) {
        c->ring[RXQ].desc[i] = (struct desc){NETD_VZ_SHARED + NETD_VZ_SLOTS + (uint64_t)i * NETD_VZ_SLOT, NETD_VZ_SLOT, WRITE, 0};
        ring_offer(&c->ring[RXQ], (uint16_t)i);
    }
    ring_publish(&c->ring[RXQ]);
}

// Lends netd what the guest offers; true if that was something.
static bool lend(struct netd_vz_card *c, bool sleep) {
    struct ring *r = &c->ring[RXQ];
    uint16_t size = c->sizes[RXQ], had = c->nlent;
    while (c->nlent < size) {
        uint16_t flags = flagsOf(&c->rxRing[c->rxPeek]);
        if (!offered(flags, c->rxPeekWrap)) break;
        struct packed d = c->rxRing[c->rxPeek];
        d.flags = flags;
        if ((flags & (WRITE | NEXT | INDIRECT)) != WRITE || !holds(c, d.addr, d.len)) return broken(c, "unexpected receive buffer");
        c->lent[c->rxPeek] = d;
        r->desc[c->rxPeek] = (struct desc){d.addr, d.len, WRITE, 0};
        ring_offer(r, c->rxPeek);
        c->nlent++;
        if (++c->rxPeek == size) c->rxPeek = 0, c->rxPeekWrap = !c->rxPeekWrap;
    }
    ring_publish(r);
    // The framework would tell of new buffers only when all are used, and one
    // is not enough for a packet from another guest. So look now and then.
    if (c->nlent > had) c->delay = 0;
    if (sleep && c->nlent < size / 4 && !c->timer) {
        c->timer = true;
        c->delay = MIN(MAX(2 * c->delay, 100), 10000);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(c->delay * NSEC_PER_USEC)), c->queue, ^{
            enter(c, ^{
                c->timer = false;
                turn(c);
            });
        });
    }
    return c->nlent > had;
}

// Netd has filled buffers in their order, and publishes whole packets.
static bool toGuestLocal(struct netd_vz_card *c) {
    if (c->rx == NEW) {
        if (!findReceiveQueue(c)) return false;
        offerBuffers(c);
    }
    if (c->rx == NOT_FOUND) {
        bool full;
        return toGuest(c, &full);
    }
    struct ring *r = &c->ring[RXQ];
    uint16_t size = c->sizes[RXQ];
    uint16_t n = (uint16_t)(atomic_load_explicit(&r->used[1], memory_order_acquire) - r->seen);
    if (n == 0) return lend(c, false);
    if (n > c->nlent) return broken(c, "netd used more than it had");
    uint32_t lens[NETD_VZ_QUEUE], id;
    size_t total = 0;
    uint16_t first = c->rxAt, at = first;
    for (uint16_t i = 0; i < n; i++, at = (uint16_t)((at + 1) % size)) {
        ring_used(r, &id, &lens[i]);
        ring_done(r);
        if (id != at || lens[i] > c->lent[at].len) return broken(c, "netd used the wrong buffer");
        total += lens[i];
        if (i + 1 < n) c->rxRing[at].flags = c->lent[at].flags | NEXT;
        else c->rxRing[at].id = c->lent[first].id;
    }
    c->large |= total >= LARGE;
    atomic_thread_fence(memory_order_seq_cst);
    void *e = next(c, RXQ);
    if (!e) return broken(c, "buffers vanished");
    // Copies the data onto itself, which costs nothing and records the length.
    if (lens[0] > 0 && !c->ops.write(c->ctx, e, hostOf(c, c->lent[first].addr), lens[0])) return broken(c, "cannot fill a buffer");
    for (uint16_t i = 0; i < n; i++) {
        if (i > 0) {
            struct packed *d = &c->rxRing[c->rxAt];
            d->id = c->lent[c->rxAt].id, d->len = lens[i], d->flags = c->rxWrap ? AVAIL | USED : 0;
        }
        if (++c->rxAt == size) c->rxAt = 0, c->rxWrap = !c->rxWrap;
    }
    atomic_thread_fence(memory_order_seq_cst);
    giveBack(c, e);
    c->nlent -= n;
    lend(c, false);
    return true;
}

// Netd has left; what it had goes back, or is lent to the next one.
static void takeBack(struct netd_vz_card *c) {
    if (c->up && c->tx == FOUND && !c->broken) name(c, c->last - c->first);
    for (size_t i = 0; i < NETD_VZ_QUEUE; i++) {
        if (c->up && c->packets[i].element) giveBackNamed(c, (uint16_t)i);
        forget(c, &c->packets[i].element);
    }
    c->first = c->last = 0, c->named = 0, c->txArmed = false;
}

// Everything there is to do now; true if there was something.
static bool work(struct netd_vz_card *c, bool sleep) {
    if (!c->up || c->sock < 0 || c->state != READY) return false;
    bool any = fromGuestLocal(c, sleep);
    if (!c->broken) any |= toGuestLocal(c);
    if (sleep && !c->broken) {
        if (c->rx == FOUND) any |= lend(c, true);
        // Other guests' threads fill buffers too.
        any |= ring_ask(&c->ring[RXQ]);
    }
    if (c->broken) {
        c->up = false;
        disconnect(c);
        return false;
    }
    return any;
}

// MARK: Without netd's thread

// Nobody to send them to.
static void discard(struct netd_vz_card *c) {
    if (c->rings && (c->tx == NEW || c->tx == CHECKING)) return; // the search needs them
    for (void *e; (e = next(c, TXQ));) {
        for (bool more = c->tx == FOUND; more;) {
            more = c->txRing[c->txPeek].flags & NEXT;
            if (++c->txPeek == c->sizes[TXQ]) c->txPeek = 0, c->txWrap = !c->txWrap;
        }
        giveBack(c, e);
    }
}

static void turn(struct netd_vz_card *c) {
    if (c->turning || !c->up) return;
    if (c->sock < 0 || c->state != READY) return discard(c);
    if (c->pumped) {
        uint64_t one = 1;
        (void)write(c->ring[TXQ].kick, &one, sizeof one);
        return;
    }
    c->turning = true;
    uint64_t start = now(), last = start, t = start;
    for (bool more = true; more;) {
        bool full = false, any;
        if (c->rings) {
            any = work(c, false);
        } else {
            any = fromGuest(c);
            any |= toGuest(c, &full);
        }
        if (c->sock < 0) break;
        t = now();
        if (any) last = t;
        if (c->large) c->bulk = t, c->large = false;
        if (t - start > TURN_NS) {
            // Lets the framework have its say.
            dispatch_async(c->queue, ^{ turn(c); });
            break;
        }
        if (t - last > (t - c->bulk < BULK_NS ? BULK_SPIN_NS : SPIN_NS)) {
            // The guest notifies of new buffers and packets by itself.
            more = c->rings && work(c, true);
            if (c->sock < 0) break;
            more |= ring_ask(&c->ring[TXQ]);
            more |= ring_ask(&c->ring[RXQ]) && !full;
            last = more ? t : last;
        }
    }
    c->turning = false;
}

// MARK: Netd's thread

// Whether there may be something to do. Saves entering the device's queue for
// nothing, which netd would do all the time.
static bool peek(struct netd_vz_card *c) {
    if (c->state != READY || !c->shared) return false;
    if (c->rx != FOUND || c->tx != FOUND) return true;
    for (int q = 0; q < 2; q++) if (atomic_load_explicit(&c->ring[q].used[1], memory_order_acquire) != c->ring[q].seen) return true;
    if (c->nfree > 0 && offered(flagsOf(&c->txRing[c->txPeek]), c->txWrap)) return true;
    return c->nlent < c->sizes[RXQ] / 2 && offered(flagsOf(&c->rxRing[c->rxPeek]), c->rxPeekWrap);
}

static bool pump(void *card, bool sleep) {
    struct netd_vz_card *c = card;
    if (!sleep) {
        os_unfair_lock_lock(&c->life);
        bool any = peek(c);
        os_unfair_lock_unlock(&c->life);
        if (!any) return false;
    }
    __block bool any = false;
    if (c->direct) dispatch_sync(c->queue, ^{ any = work(c, sleep); });
    else c->ops.run(c->ctx, call, (void *)^{ any = work(c, sleep); });
    return any;
}
