// netd as a part of another program: link libnetd.a (`cargo build --release`
// leaves it next to the netd program). With `netd_vz_device_create_local` of
// hooks/vz, guests of this program get their fastest network; guests of other
// programs, QEMU's included, can use the same netd through its sockets.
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

#ifdef __cplusplus
}
#endif
