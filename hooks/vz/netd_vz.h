// A network card for Apple's Virtualization framework that is served by netd
// (`--net-vz PATH`), as a process of its own or inside this program. Needs
// macOS 27.
//
// The program that runs the VM links this file's implementation, creates the
// device's configuration, and adds it to `customVirtioDevices` of the VM's.
// Everything else happens by itself, reconnecting to netd included.
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Returns a VZCustomVirtioDeviceConfiguration, retained for the caller, or
// NULL before macOS 27. `path` is netd's socket. Use it for one VM only.
void *_Nullable netd_vz_device_create(const char *_Nonnull path, const uint8_t mac[_Nonnull 6]);

// The same if netd runs in this program (see crates/netd/include/netd.h), which
// is faster. It would work with a separate netd too, but slower.
void *_Nullable netd_vz_device_create_local(const char *_Nonnull path, const uint8_t mac[_Nonnull 6]);

#ifdef __cplusplus
}
#endif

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
