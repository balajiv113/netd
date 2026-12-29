# Setting it up

## Pick your option

| Your VMs run with | netd | The usual way | Use it from |
|---|---|---|---|
| [1. vz, macOS 27](#1-vz-on-macos-27) | **72 up, 55 down** | Apple's NAT: 71 up, 29 down | Go |
| [2. QEMU, macOS](#2-qemu-on-macos) | **25 up, 20 down** | slirp: 3 up, 14 down | Go, command |
| [3. QEMU, Linux](#3-qemu-on-linux) | **60 up, 62 down** ¹ | tap + vhost-net, as root: 37 up, 55 down ¹ | Go, command |
| [4. vfkit, macOS guests, others](#4-others-with-a-unix-socket) | **6 to 39 up, 7 to 23 down** | gvproxy: 3 to 23 up, 1 to 11 down | command, Go |
| [5. Lima, macOS 27](#5-lima) | **73 up, 56 down** | `user-v2`: 3 up, 3 down | a patch for Lima |

Gbit/s with 4 connections; *up* is VM to host. macOS on an Apple M1, ¹ Linux on an AMD EPYC 9V45.
All readings, and how they were taken: [benchmarks](benchmarks.md).

## 1. vz on macOS 27

For Go programs with [Code-Hex/vz](https://github.com/Code-Hex/vz) v4, on Apple
silicon, with Linux guests from kernel 5.0 on. netd shares the VM's memory. macOS guests take
[a socket](#4-others-with-a-unix-socket) instead, as Apple allows no custom devices in them.

| Apple M1, Gbit/s | up, 1 | up, 4 | down, 1 | down, 4 | VM to VM |
|---|---|---|---|---|---|
| **netd** | **83** | **72** | **64** | **55** | **62 to 68** |
| **netd, `InProcess`** | **93** | **68** | **74** | **56** | **54 to 62** |
| Apple's NAT | 93 | 71 | 33 | 29 | |
| gvproxy, MTU 65520 | 23 | 23 | 9 | 11 | |
| _the Mac's loopback, no VM_ | _109_ | _84_ | _116_ | _82_ | |

**Step 1.** Add the library. netd comes with it; vz needs Xcode's command line tools.

```sh
go get github.com/balajiv113/netd/go@v0.1.0-beta.1
```

**Step 2.** Start a network, once for all VMs.

```go
import netd "github.com/balajiv113/netd/go"

n, err := netd.Spawn(netd.Options{})   // ends with your program
defer n.Close()
```

**Step 3.** Add a VM, and give its `Device` to vz.

```go
vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.VZ})

config, err := vz.NewVirtualMachineConfiguration(boot, cpus, memory,
	vz.WithCustomVirtioDevices(vm.Device))
```

**Step 4.** Start the VM as always, and [reach it](go.md#the-go-library).

As every program with vz, yours has to be signed with the entitlement
`com.apple.security.virtualization`. Complete program: [`go/example/vz`](../go/example/vz/main.go).

`netd.Options{InProcess: true}` runs netd inside your program instead of next to it:
faster with one connection, but an internal error of netd would end your program.

## 2. QEMU on macOS

Any released QEMU from 7.2 on.

| Apple M1, Gbit/s | up, 1 | up, 4 | down, 1 | down, 4 | VM to VM |
|---|---|---|---|---|---|
| **netd** | **34** | **25** | **24** | **20** | **19** |
| gvproxy, MTU 65520 | 17 | 17 | 3 | 4 | |
| gvproxy, default MTU | 3 | 3 | 3 | 3 | |
| slirp, QEMU's default | 3 | 3 | 8 | 14 | |

### With Go

**Steps 1 and 2** are [those of vz](#1-vz-on-macos-27). **Step 3.** Add a VM, and append
its `Args` to yours.

```go
vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048})   // as in -m

args := []string{"-M", "virt", "-accel", "hvf", "-cpu", "host", "-m", "2048", ...}
cmd := exec.Command("qemu-system-aarch64", append(args, vm.Args...)...)
err = cmd.Start()
```

**Step 4.** [Reach the VM](go.md#the-go-library).

### With the command

**Step 1.** [Install netd](command.md#the-netd-command). **Step 2.** Start a network, once for all VMs.

```sh
export NETD_CONTROL=/tmp/netd.sock
netd --control $NETD_CONTROL &
```

**Step 3.** Start QEMU through `netd vm exec`, which puts the connection in place of `{fd}`.

```sh
netd vm exec web --mac 52:54:00:00:00:01 -- \
  qemu-system-aarch64 -M virt -accel hvf -cpu host -m 2048 ... \
  -netdev dgram,id=n0,local.type=fd,local.str={fd} \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01
```

The VM leaves the network when QEMU ends. Give every VM its own name and MAC address.

**Step 4.** [Reach the VM](command.md#the-netd-command).

## 3. QEMU on Linux

netd shares the VM's memory (vhost-user), and needs no root. Full speed takes Linux 6.9 or later.

| KVM, AMD EPYC 9V45, Gbit/s | up, 1 | up, 4 | down, 1 | down, 4 | latency µs |
|---|---|---|---|---|---|
| **netd** | **48** | **60** | **46** | **62** | **28** |
| tap + vhost-net, needs root | 62 | 37 | 56 | 55 | 43 |
| passt, vhost-user | 6.0 | 23 | 49 | 52 | 57 |
| gvproxy, MTU 65520 | 11 | 11 | 5.1 | 5.6 | 114 |
| slirp, QEMU's default | 1.4 | 1.3 | 7.9 | 12 | 59 |

netd is slower on other processors, Intel Xeons for example: [all readings](benchmarks.md#linux-kvm).

### With Go

The same code as [on macOS](#2-qemu-on-macos); `MemoryMB` is required here, as QEMU shares
that memory with netd.

```go
vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048})

args := []string{"-accel", "kvm", "-cpu", "host" + n.Info().CPUFlags, "-m", "2048", ...}
cmd := exec.Command("qemu-system-x86_64", append(args, vm.Args...)...)
```

### With the command

**Step 1.** [Install netd](command.md#the-netd-command). **Step 2.** Start a network, once for all VMs.

```sh
export NETD_CONTROL=/tmp/netd.sock
netd --control $NETD_CONTROL &
```

**Step 3.** Start QEMU through `netd vm exec`, which puts the socket in place of `{path}`.
`size` has to be the same as `-m`.

```sh
netd vm exec web --mac 52:54:00:00:00:01 -- \
  qemu-system-x86_64 -accel kvm -cpu host -m 2048 ... \
  -object memory-backend-memfd,id=mem,size=2048M,share=on -numa node,memdev=mem \
  -chardev socket,id=c0,path={path} -netdev vhost-user,id=n0,chardev=c0 \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01,rx_queue_size=1024,tx_queue_size=1024
```

**Step 4.** [Reach the VM](command.md#the-netd-command).

On some AMD processors, such as EPYC 7003 (Zen 3), use `-cpu host,-fsrm,-erms`: Linux
copies up to ten times slower there otherwise. `netd info` shows `cpu_flags` if
yours is one; in Go it is `n.Info().CPUFlags`.

## 4. Others with a Unix socket

netd makes a socket, and the hypervisor connects to it.

| Apple M1, vz with a datagram socket, Gbit/s | up, 1 | up, 4 | down, 1 | down, 4 |
|---|---|---|---|---|
| **netd** | **26 to 39** | **31** | **18 to 23** | **20** |
| gvproxy, MTU 65520 | 23 | 23 | 9 | 11 |
| gvproxy, default MTU | 4 | 4 | 2 | 1 |

**Steps 1 and 2** are [those of QEMU](#with-the-command). **Step 3.** Make the socket, and
point the hypervisor to it.

```sh
netd vm add web --path /tmp/web.sock --link dgram
```

| Hypervisor | `--link` | Its setting |
|---|---|---|
| vfkit, macOS | `dgram` | `--device virtio-net,unixSocketPath=/tmp/web.sock` |
| `VZFileHandleNetworkDeviceAttachment` | `dgram` | connect to it, with `maximumTransmissionUnit` 65535 |
| krunkit, macOS | `dgram` | `--device virtio-net,type=unixgram,path=/tmp/web.sock,mac=...,offloading=on,vfkitMagic=on` |
| QEMU without shared memory | `stream` | `-netdev stream,id=n0,addr.type=unix,addr.path=/tmp/web.sock` |

krunkit without `offloading=on` needs `netd --mtu 1500`: its network stops at the first larger packet.

vfkit always uses an MTU of 1500, which limits its speed. Your own program can use 65535:

| Apple M1, Gbit/s | MTU | up, 1 | up, 4 | down, 1 | down, 4 |
|---|---|---|---|---|---|
| Linux guest, vfkit 0.6.4 | 1500 | 10 | 9.4 | 13 | 11 |
| macOS 27 guest, vfkit 0.6.4 | 1500 | 6.5 | 5.8 | 7.7 | 6.7 |
| macOS 27 guest, Go with vz | 65535 | 24 | 25 | 21 | 23 |

A macOS guest gets its addresses and DNS server by itself. One that Lima has set up keeps Lima's DNS server:
`networksetup -setdnsservers Ethernet empty` in the guest changes that.

In Go: `n.AddVM(netd.VM{Name: "web", Link: netd.Dgram})`, whose result has the socket as `vm.Path`.

### If netd is to be restarted under running VMs

Start netd with fixed sockets and `--leases FILE`, which also [keeps rules](network.md#rules-what-vms-may-reach), and give QEMU 9.2 or later `reconnect-ms`. VMs are back about
a second after netd is; connections from before are reset or time out.

```sh
netd --vhost-user-net /tmp/web.sock      # Linux: -chardev socket,id=c0,path=/tmp/web.sock,reconnect-ms=1000
netd --net-stream /tmp/web.sock          # any:   -netdev stream,id=n0,addr.type=unix,addr.path=/tmp/web.sock,reconnect-ms=1000
```

VMs of vz with netd's device reconnect by themselves. VMs of vfkit, and those started with `{fd}`, have to be started again.

## 5. Lima

With a [patch](lima-user-v2.patch), Lima's `user-v2` network is run by netd: one for
all of its VMs, with Lima's DNS names and port forwards as before. It is a trial, tested on
an M1 with vz and QEMU, and not part of Lima.

| Lima on an M1, vz, Gbit/s | up, 1 | up, 4 | down, 1 | down, 4 | VM to VM | ping between VMs, µs |
|---|---|---|---|---|---|---|
| **netd** | **88** | **73** | **63** | **56** | **70** | **903** |
| **netd, MTU 1500** | **89** | **75** | **65** | **57** | **70** | **915** |
| `vzNAT` | 90 | 73 | 32 | 36 | not possible | not possible |
| `user-v2` | 3.5 | 3.3 | 3.1 | 2.9 | 3.7 | 591 |
| vmnet (`socket_vmnet`) | 1.0 | 1.0 | 1.3 | 1.3 | 1.2 | 735 |

The others have MTU 1500, Lima's default. With QEMU the large MTU matters: netd has 32 up and
23 down with it, but 6 and 2 with MTU 1500, where `user-v2` has 3 and 2.
Pings are slower with netd only while the network is idle: during a transfer between the VMs they
take 0.3 ms, and 6.8 ms with `user-v2`.
[All readings](benchmarks.md#lima-apple-m1)

**Step 1.** Build Lima with it. vz needs macOS 27.

```sh
git clone https://github.com/lima-vm/lima && cd lima
git checkout ce60afa      # what the patch was made for
curl -L https://raw.githubusercontent.com/balajiv113/netd/main/docs/lima-user-v2.patch | git apply
go get github.com/balajiv113/netd/go@v0.1.0-beta.1
make
```

**Step 2.** Start VMs in the `user-v2` network, with netd switched on.

```sh
export LIMA_NETD=1
_output/bin/limactl start --name=web --vm-type=vz --network=lima:user-v2
```

`LIMA_NETD` counts when the network starts, which is with its first VM. Without it, Lima's own
`user-v2` runs.

* VMs without `user-v2` keep Lima's default network.
* Names in Lima's `hostResolver.hosts` work, but not wildcards.
* While a VM with `vzNAT` or vmnet runs, macOS' own loopback has only a third to a half of its
  speed. That slows netd too: 53 instead of 88 Gbit/s up.
