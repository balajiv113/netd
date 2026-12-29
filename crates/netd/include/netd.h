// netd as a part of another program: load libnetdvz.dylib (`go/build.sh --vz OUT`
// makes it), or link libnetd.a (`cargo build --release` leaves it next to the netd
// program). All guests can use this netd, those of other programs through its
// sockets.
//
// The network ends with this program. An internal error of netd ends the
// program, as it would end netd's own.
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Starts netd on threads of its own; once per program. `options` are those of
// the netd program, one per line, the value after the first space:
//   --net-vz /tmp/a.sock
//   --net-dgram /tmp/b.sock
//   --forward 127.0.0.1:8080=192.168.5.16:80
// Returns NULL, or what is wrong, which stays valid.
const char *_Nullable netd_start(const char *_Nonnull options);

// Does what a request asks for while netd runs: adds and removes guests, port
// forwards and host names, and connects to guests. Requests and answers are JSON
// and the same as on the socket of netd's option --control; see docs/control.md:
//   {"cmd": "vm_add", "name": "a", "link": "vz", "path": "/tmp/a.sock"}
// `fd` is a descriptor that belongs to the request and is netd's from now on, or
// -1. `result_fd`, unless it is NULL, gets one that belongs to the answer and is
// the caller's, or -1. To be called from any thread but a queue that a guest of
// this program runs on. The answer has to be given to netd_free.
char *_Nonnull netd_call(const char *_Nonnull request, int fd, int *_Nullable result_fd);
void netd_free(char *_Nullable answer);

// Adds a port forward while netd runs: "127.0.0.1:8080=192.168.5.16:80", or
// "127.0.0.1:8080=80" for the first guest, or "127.0.0.1:53/udp=53". Removes the
// one that listens on "127.0.0.1:8080" or "127.0.0.1:53/udp"; connections stay. Both return like netd_start and can
// be called from any thread.
const char *_Nullable netd_forward(const char *_Nonnull forward);
const char *_Nullable netd_unforward(const char *_Nonnull address);

// The network device for guests of Apple's Virtualization framework. macOS 27.
// The netd that serves it (`--net-vz PATH`) may be another process.
//
// Create a VZCustomVirtioDeviceConfiguration for a network device: ID 1, two
// queues, PCI class 2, with these optional features in the first word and this
// configuration. Its MTU is 65520.
uint32_t netd_vz_device_features(void);
void netd_vz_device_config(const uint8_t mac[_Nonnull 6], uint8_t config[_Nonnull 12]);

// Then give netd the VZCustomVirtioDevice, whose delegate it becomes. To be called
// on its queue before the guest starts, as in
// customVirtioConfiguration:didCreateDevice:. Everything else happens by itself,
// reconnecting to netd included. Returns false if that is not possible.
//
// The queue has to come from dispatch_queue_create in C: netd changes its priority,
// and a DispatchQueue made in Swift ends the program then.
_Bool netd_vz_device_attach(void *_Nonnull device, const char *_Nonnull path);

// Changes when a function named netd_vz_ does.
#define NETD_VZ_ABI 4
uint32_t netd_vz_abi(void);

#ifdef __cplusplus
}
#endif
