// netd as a part of another program: link libnetd.a (`cargo build --release`
// leaves it next to the netd program). Guests of this program with the cards of
// hooks/vz get their fastest network; guests of other programs, QEMU's
// included, can use the same netd through its sockets.
//
// The network ends with this program. An internal error of netd ends the
// program, as it would end netd's own.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

// Starts netd on threads of its own; once per program. `options` are those of
// the netd program for guests without an agent, one per line, the value after
// the first space:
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

#ifdef __cplusplus
}
#endif
