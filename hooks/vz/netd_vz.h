// A network card for Apple's Virtualization framework that is served by netd
// (`--net-vz PATH`), as a process of its own or inside this program. Needs
// macOS 27.
//
// The program that runs the VM links netd_vz.m and netd_vz_core.c, creates the
// device's configuration, and adds it to `customVirtioDevices` of the VM's.
// Everything else happens by itself, reconnecting to netd included.
#pragma once
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Returns a VZCustomVirtioDeviceConfiguration, retained for the caller, or
// NULL before macOS 27. `path` is netd's socket, of a netd of its own or in this
// program (see crates/netd/include/netd.h). Use it for one VM only.
void *_Nullable netd_vz_device_create(const char *_Nonnull path, const uint8_t mac[_Nonnull 6]);

// For bindings of the framework that create devices by themselves. Tells what a
// VZCustomVirtioDeviceConfiguration for a card has to offer: ID 1, two queues,
// PCI class 2, these optional features in the first word, and this
// configuration.
// NETD_VZ_ABI changes when a function here does.
#define NETD_VZ_ABI 4
uint32_t netd_vz_abi(void);
uint32_t netd_vz_device_features(void);
void netd_vz_device_config(const uint8_t mac[_Nonnull 6], uint8_t config[_Nonnull 12]);

// Then takes over a VZCustomVirtioDevice as its delegate. To be called on its
// queue before the guest starts, as in customVirtioConfiguration:didCreateDevice:.
// Returns false if that is not possible.
_Bool netd_vz_device_attach(void *_Nonnull device, const char *_Nonnull path);

#ifdef __cplusplus
}
#endif
