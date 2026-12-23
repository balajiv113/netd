// The network card behind hooks/vz: moves packets between a guest's virtio
// queues and netd. It reaches Apple's Virtualization framework only through
// `netd_vz_ops`, so that programs in any language can use their own bindings
// for the framework. Swift and Objective-C programs want netd_vz.h, Go programs
// the package in go.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct netd_vz_card;

struct netd_vz_part {
    const void *at;
    size_t len;
};

// They are called on the device's queue. Queue 0 is for packets to the
// guest, 1 for those from it.
struct netd_vz_ops {
    // The next element of a queue, or NULL. It stays valid until it is given
    // back, or forgotten after the guest has stopped.
    void *(*next)(void *ctx, int queue);
    void (*give_back)(void *ctx, void *element);
    void (*forget)(void *ctx, void *element);
    // Sizes of its buffers, for the device to read and to write.
    size_t (*readable)(void *ctx, void *element);
    size_t (*writable)(void *ctx, void *element);
    // Copies exactly `len` bytes.
    bool (*read)(void *ctx, void *element, void *to, size_t len);
    bool (*write)(void *ctx, void *element, const void *from, size_t len);
    // Optional: where the readable buffers are, and how many; 0 if unknown.
    size_t (*parts)(void *ctx, void *element, struct netd_vz_part *parts, size_t max);
    // Where the guest's memory from `start` on is in this program, or NULL. The
    // last address stays valid until the guest stops.
    void *(*map)(void *ctx, uint64_t start, uint64_t len);
};

// `path` is the socket of `netd --net-vz`. With `rings` the card uses the
// guest's queues directly. That is fastest if netd is in this program, and
// needed if there is no `parts`. `queue` is the device's dispatch queue, or
// NULL if this is called on it. The card enters it by itself: a program whose
// threads wait for the queue in a call of their own may stop them all while one
// has it, as Go does to collect garbage. Cards are never freed.
struct netd_vz_card *netd_vz_card_new(const char *path, bool rings, const struct netd_vz_ops *ops, void *ctx, void *queue);

// What the device offers: a network card (1) with two queues.
#define NETD_VZ_CONFIG 12
uint64_t netd_vz_card_features(bool rings);
void netd_vz_card_config(const uint8_t mac[6], uint8_t config[NETD_VZ_CONFIG]);

// Events, to be reported on the device's queue. The guest's driver is ready,
// with the features agreed on and the sizes of the queues; the device stops or
// is reset; the guest has notified a queue; the device runs again.
void netd_vz_card_start(struct netd_vz_card *card, uint64_t features, uint16_t rx, uint16_t tx);
void netd_vz_card_stop(struct netd_vz_card *card);
void netd_vz_card_notified(struct netd_vz_card *card);
void netd_vz_card_resumed(struct netd_vz_card *card);
