# netd

Fast networking for virtual machines on macOS and Linux. No root, no agent in the
guest, no changes to the hypervisor.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="On each host, one netd connects all VMs with each other, the host and the internet" src="docs/architecture-light.svg">
</picture>

* **One netd, many VMs.** Every VM reaches the host, the internet and the other
  VMs, whatever hypervisor each one uses, over TCP, UDP and ping, IPv4 and IPv6.
* **Shared memory where possible**: netd moves data straight between the VM's
  memory and the host's sockets. More in [how it works](docs/design.md).

## Pick your variant

| Host | VMs run with | Variant | State |
|---|---|---|---|
| Linux, macOS | Go and QEMU | [1. Go package](#1-go) | tested |
| macOS 27 | Go and [Code-Hex/vz](https://github.com/Code-Hex/vz) v4 | [1. Go package](#1-go) | tested, fastest on macOS |
| macOS 27 | Swift, Objective-C | [2. C library](#2-swift-or-objective-c) | tested, fastest on macOS |
| macOS | QEMU 7.2+ | [3. `netd vm exec`](#3-qemu-on-macos) | tested |
| Linux | QEMU | [4. `--vhost-user-net`](#4-qemu-on-linux) | tested, fastest on Linux |
| macOS, Linux | vfkit, Lima, other | [5. Unix socket](#5-any-hypervisor-with-a-unix-socket) | tested with QEMU and vz |
| Windows | | | not supported yet |

Tested with Linux guests. With vz, netd can run **as its own
process** (VMs of several programs share one network) or **inside your program** (up to a fifth
faster with one connection, twice as fast on a busy Mac).

## Benchmarks

Gbit/s, higher is better. *Up* is VM to host, *down* is host to VM, with 1 or 4
connections.

**macOS 27, Apple M1**

| | up, 1 | up, 4 | down, 1 | down, 4 | latency µs | connections/s |
|---|---|---|---|---|---|---|
| **vz, netd by itself** | **83.3** | **71.9** | **63.9** | **54.7** | **77** | **4836** |
| **vz, netd in the program** | **93.3** | **67.9** | **73.6** | **56.2** | **91** | **4547** |
| vz, Apple's NAT | 92.7 | 70.9 | 32.6 | 29.2 | 58 | 3448 |
| vz, gvproxy, MTU 65520 | 23.3 | 23.4 | 9.5 | 11.2 | 110 | 46 |
| vz, gvproxy (default MTU) | 3.9 | 4.0 | 1.6 | 1.4 | 108 | 45 |
| **QEMU, netd** | **34.4** | **24.8** | **23.6** | **19.7** | **72** | **4736** |
| QEMU, gvproxy, MTU 65520 | 16.8 | 16.6 | 3.5 | 3.7 | 99 | 45 |
| QEMU, gvproxy (default MTU) | 3.4 | 3.4 | 3.0 | 2.5 | 99 | 45 |
| QEMU, slirp (default) | 2.9 | 2.9 | 8.0 | 13.9 | 72 | 2501 |
| _host's loopback, no VM_ | _109.3_ | _84.1_ | _116.3_ | _81.7_ | _18_ | _12711_ |

| VM to VM, 1 connection | |
|---|---|
| **vz, netd by itself** | **62 to 68** |
| **vz, netd in the program** | **54 to 62** |
| **QEMU, netd** | **19** |

**Linux, KVM** (share of the host's own loopback in brackets)

| | up, 1 | up, 4 | down, 1 | down, 4 | latency µs | connections/s |
|---|---|---|---|---|---|---|
| **QEMU, netd** `--vhost-user-net` | **48.9** (110 %) | **67.3** (49 %) | **48.8** (111 %) | **65.4** (44 %) | **27** | **8720** |
| QEMU, tap + vhost-net (needs root) | 16.6 (75 %) | 19.5 (45 %) | 18.0 (81 %) | 15.1 (35 %) | 119 | 1913 |
| QEMU, passt, vhost-user | 5.3 (24 %) | 10.2 (23 %) | 13.8 (63 %) | 7.8 (18 %) | 209 | 1348 |
| QEMU, passt | 6.4 (29 %) | 7.2 (17 %) | 6.1 (28 %) | 5.7 (13 %) | 351 | 970 |
| QEMU, gvproxy | 0.9 (4 %) | 1.0 (2 %) | 0.7 (3 %) | 0.7 (2 %) | 418 | 43 |
| QEMU, slirp | 0.4 (2 %) | 0.5 (1 %) | 1.9 (9 %) | 3.3 (8 %) | 205 | 929 |

That is the best of the processors that were measured. The share of the loopback
varies a lot between them:

| netd | up, 1 | down, 1 | up, 4 | down, 4 |
|---|---|---|---|---|
| AMD EPYC 9V45, 9V74 | 100 to 110 % | 94 to 126 % | 40 to 49 % | 37 to 44 % |
| Intel Xeon 6975P-C | 68 to 83 % | 87 to 90 % | 35 % | 31 % |
| Intel Xeon 8573C, 8370C | 73 to 77 % | 90 to 93 % | 34 % | 27 % |
| Intel Xeon 6973P-C | 60 to 75 % | 78 to 94 % | 31 % | 27 % |
| AMD EPYC 7763, with [`-cpu` as below](#4-qemu-on-linux) | 65 to 81 % | 73 to 88 % | 44 % | 43 % |
| AMD EPYC 7763, plain `-cpu host` | 37 to 53 % | 72 to 84 % | 43 % | 43 % |

| tap + vhost-net, in the same runs | up, 1 | down, 1 | up, 4 | down, 4 |
|---|---|---|---|---|
| AMD EPYC 9V74 | 96 to 127 % | 118 % | 26 % | 34 % |
| Intel Xeon 6973P-C | 74 % | 66 % | 22 % | 20 % |
| AMD EPYC 7763, with `-cpu` as below | 79 to 94 % | 28 to 36 % | 31 % | 34 % |

With 4 connections, a large part of the gap is copying: these computers have two cores with
two threads each, and data for a VM is copied three times instead of twice. The
copies alone, without a VM or a network card (`bench/ceiling.c`), reach 51 to 75 %
of the loopback with 4 connections, and 86 to 157 % with one.

Guests whose kernel clears all memory that it allocates, as Ubuntu's does, spend more
time on that than on copying. With `init_on_alloc=0` on the guest's command line,
which gives up that protection, one connection on a Xeon 6973P-C went from 60 to 72 %
up and from 78 to 95 % down.

On the M1, netd by itself has 86 % of the loopback for 4 uploads, and 67 % for 4
downloads. Single uploads vary between 83 and 94 Gbit/s from run to run.

In single runs on the Mac, one IPv6 connection had 82 to 108 % of the speed of IPv4.

<details><summary>How this was measured</summary>

* VMs with 2 CPUs. macOS: medians of three rounds with `bench/compare_mac.py`;
  VM to VM: single runs of `bench/vmtest/vz.sh`. Readings:
  [`macos-m1.json`](bench/baseline/macos-m1.json).
* Linux: GitHub's 4-CPU runners, whose processors differ. In the first table, netd ran on another one
  (AMD EPYC 9V45) than the others, so compare the percentages. Speeds of netd are
  from `bench.yml`, latency and connections from `ci.yml`. Readings of the others:
  [`linux-kvm.json`](bench/baseline/linux-kvm.json).
* gvproxy is [gvisor-tap-vsock](https://github.com/containers/gvisor-tap-vsock)
  0.9.1. Its connection test stalls for about a minute.

</details>

## Use it

Except for the Go package, build netd with `cargo build --release`. Give every VM
its own socket and its own MAC address.

### 1. Go

```sh
go get github.com/balajiv113/netd/go@vhost-user-net
go get github.com/balajiv113/netd/go/vz@vhost-user-net   # only for Code-Hex/vz
```

Nothing else has to be installed: netd comes with the package, which needs no cgo.

```go
import netd "github.com/balajiv113/netd/go"

n, err := netd.Spawn(netd.Options{})   // a netd of its own, which ends with your program
defer n.Close()
```

**QEMU**, on Linux and macOS. The package gives you the fastest arguments for the
system, and your program starts QEMU:

```go
card, err := n.NewCard(netd.VM{Name: "web"}, 2048)   // 2048: the same as -m

cmd := exec.Command("qemu-system-x86_64", append(args, card.Args(3)...)...)
cmd.ExtraFiles = card.Files                          // needed on macOS, none on Linux
err = cmd.Start()
card.Close()                                         // the VM is removed when QEMU ends
```

With KVM, use `"-cpu", "host"+n.Info().CPUFlags`: it is faster on some AMD processors.

**Code-Hex/vz**, on macOS 27:

```go
import netdvz "github.com/balajiv113/netd/go/vz"

card, vm, err := netdvz.NewCard(n, netd.VM{Name: "web"})
config, err := vz.NewVirtualMachineConfiguration(boot, cpus, memory, vz.WithCustomVirtioDevices(card))
```

**Then**, for either:

```go
host, err := n.Forward("127.0.0.1:8080", "web", 80)
host, err = n.ForwardUDP("127.0.0.1:5353", "web", 53)
err = n.WaitPort(ctx, "web", 22)
conn, err := n.Dial(ctx, "web", 22)    // without a port on the host
```

* `netd.Connect(path)` uses a netd that runs already, started with `--control path`.
* `netdvz.Start(options)` instead of `netd.Spawn` runs netd inside your program.
* If your program has the hardened runtime, sign the library of `hooks/vz/build.sh`
  with your team, and set `netdvz.Library` to its path.
* Complete program: [`go/vz/example`](go/vz/example/main.go)

### 2. Swift or Objective-C

Link `hooks/vz/netd_vz.m`, `hooks/vz/netd_vz_core.c` and `target/release/libnetd.a`.
Put [`netd.h`](crates/netd/include/netd.h) and [`netd_vz.h`](hooks/vz/netd_vz.h) in
the bridging header.

```swift
if let e = netd_start("--net-vz /tmp/vm1.sock\n--net-vz /tmp/vm2.sock") { fatalError(String(cString: e)) }

let card = netd_vz_device_create("/tmp/vm1.sock", mac1)!   // mac1: [UInt8]
config1.customVirtioDevices = [Unmanaged<VZCustomVirtioDeviceConfiguration>.fromOpaque(card).takeRetainedValue()]
```

* netd as its own process: leave out `netd_start` and `libnetd.a`.
* Complete program: [`vzguest.swift`](bench/vmtest/vzguest.swift)

### 3. QEMU on macOS

```sh
netd --control /tmp/netd.sock &
export NETD_CONTROL=/tmp/netd.sock

netd vm exec vm1 --mac 52:54:00:00:00:01 -- qemu-system-aarch64 ... \
  -netdev dgram,id=n0,local.type=fd,local.str={fd} \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01
```

`netd vm exec` adds the VM, starts QEMU with the connection in place of `{fd}`, and
removes the VM when QEMU ends. Uploads are five times faster than if QEMU connects
to a socket by itself.

### 4. QEMU on Linux

```sh
netd --vhost-user-net /tmp/vm1.sock --vhost-user-net /tmp/vm2.sock

qemu-system-x86_64 ... \
  -object memory-backend-memfd,id=mem,size=2G,share=on -numa node,memdev=mem \
  -chardev socket,id=c0,path=/tmp/vm1.sock -netdev vhost-user,id=n0,chardev=c0 \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01,rx_queue_size=1024,tx_queue_size=1024
```

`size` has to be the VM's memory size (`-m`). Full speed needs Linux 6.9 or later.

On some AMD processors, such as EPYC 7003 (Zen 3), the way in which Linux copies is
at times ten times slower, which halves uploads. netd says so when it starts, and
`netd info` has it as `cpu_flags`: use `-cpu host,-fsrm,-erms` there.

### 5. Any hypervisor with a Unix socket

| Socket | Example | netd |
|---|---|---|
| stream | QEMU `-netdev stream`, Lima `socket:` | `netd --net-stream /tmp/vm1.sock` |
| datagram, macOS | vfkit `unixSocketPath`, `VZFileHandleNetworkDeviceAttachment` | `netd --net-dgram /tmp/vm1.sock` |

With `VZFileHandleNetworkDeviceAttachment`, set `maximumTransmissionUnit` to 65535.

### While VMs run

Start netd with a control socket. VMs, port forwards and names can then come and
go at any time:

```sh
netd --control /tmp/netd.sock &
export NETD_CONTROL=/tmp/netd.sock

netd vm add web --path /tmp/web.sock     # a socket for one more VM, by default for QEMU
netd vm list
netd forward add 127.0.0.1:8080 web:80
netd forward add 127.0.0.1:5353/udp web:53
netd dns add db.internal 192.168.5.16    # a name that VMs can look up
netd wait web:80                         # until the VM accepts connections
netd vm remove web
```

| From | How |
|---|---|
| Rust | `Network::start`, `add_vm`, `forward`, ... of the crate [`netd`](crates/netd/src/network.rs) |
| Go | `netd.Spawn` or `netd.Connect`, then `n.AddVM`, `n.Forward`, ... of [`go`](go/netd.go) |
| C, Swift | `netd_call` with JSON, or `netd_forward("127.0.0.1:8080=192.168.5.16:80")` |
| any other language | JSON lines on the control socket |

All commands and the JSON: [controlling netd](docs/control.md).

To have forwards from the start, use `--forward 127.0.0.1:8080=192.168.5.16:80`, or
`127.0.0.1:5353/udp=...` for UDP.

### Addresses

| | |
|---|---|
| 192.168.5.15, .16, .17, ... | VM 1, 2, 3, ... in the order of the options, over DHCP |
| 192.168.5.2 | the host |
| 192.168.5.3 | DNS |
| fd6e:6574:6400::/64 | IPv6: VMs pick their own addresses, `::2` is the host, `::3` DNS |

`--subnet` and `--subnet6` pick other networks, `--subnet6 none` does without IPv6, and `--leases FILE` keeps the address of every
VM that is added with its MAC address.

`netd --help` lists all options. Limits: [how it works](docs/design.md#limits).

## Development

`cargo test -p netd` needs no VM. `bench/vmtest/netvm.sh` (Linux) and
`bench/vmtest/vz.sh` (macOS) test two VMs; `bench/run.py` and
`bench/compare_mac.py` compare with other networks. After changes to netd,
`go/build.sh` renews the programs that the Go packages bring along.
