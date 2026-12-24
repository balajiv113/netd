# netd

**VM networking that keeps up with your computer. No root.**

One small program gives your virtual machines the host, the internet and each other, on
macOS and Linux. While they are idle, so is netd.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/speed-dark.svg">
  <img alt="Apple M1, one connection: netd has 83 Gbit/s from VM to Mac and 64 back, for 0.5 seconds of processor time per GB; gvproxy has 3.9 and 1.6, for 16" src="docs/speed-light.svg">
</picture>

<sub>Linux VM of Apple's Virtualization framework on an M1, one connection. *Tuned* is an MTU of 65520 set by hand.
[All readings, and how they were taken](docs/benchmarks.md)</sub>

* **Fast.** On a Mac 20 to 40 times gvproxy as it comes, 4 to 7 times a tuned one, and twice Apple's
  NAT from Mac to VM. On Linux level with root's tap and vhost-net or ahead of it in most tests.
* **Light.** An idle VM on a Mac with 20 open connections costs 0.000 % of the processor with vz and
  0.005 % with QEMU, and less than 50 MB of memory.
* **Nothing to set up.** No root, no driver, no agent in the VM, no patched QEMU.
* **One network for all VMs.** They reach each other over IPv4 and IPv6, whatever runs them.
* **Everything included.** DHCP, DNS with names of your own, TCP and UDP port forwards.

> **Alpha.** It is tested with Linux guests on every change, but options may still change.
> Windows hosts are not supported yet, and macOS guests are untested.

## In your Go program

```go
n, err := netd.Spawn(netd.Options{})                                              // the network
vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048})   // a VM in it

cmd := exec.Command("qemu-system-aarch64", append(args, vm.Args...)...)           // your QEMU
err = cmd.Start()

host, err := n.Forward("127.0.0.1:8080", "web", 80)                               // localhost:8080 → VM
```

`go get github.com/balajiv113/netd/go@main` brings all of it. Not using Go? The
[`netd` command](#the-netd-command) does the same.

## What it is good for

* **Development VMs on a Mac**, such as Lima's: pull images, sync files and use databases without waiting.
* **Local Kubernetes** with several nodes that talk to each other.
* **CI and shared computers** where you have no root.
* **Apps that ship a VM**, and should not ask for a password.
* **Sandboxes** that may use the internet, but not what listens on your `localhost`: `--host-access off`.

## How it fits together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="On each host, one netd connects all VMs with each other, the host and the internet" src="docs/architecture-light.svg">
</picture>

## Pick your option

| Your VMs run with | netd | The usual way | Use it from |
|---|---|---|---|
| [1. vz, macOS 27](#1-vz-on-macos-27) | **72 up, 55 down** | Apple's NAT: 71 up, 29 down | Go |
| [2. QEMU, macOS](#2-qemu-on-macos) | **25 up, 20 down** | slirp: 3 up, 14 down | Go, command |
| [3. QEMU, Linux](#3-qemu-on-linux) | **49 % up, 44 % down** ¹ | tap + vhost-net, as root: 45 % up, 35 % down ¹ | Go, command |
| [4. vfkit, others](#4-others-with-a-unix-socket) | **31 up, 20 down** | gvproxy: 23 up, 11 down | command, Go |
| [5. Lima, macOS 27](#5-lima) | **73 up, 56 down** | `user-v2`: 3 up, 3 down | a patch for Lima |

Gbit/s with 4 connections on an Apple M1; *up* is VM to host. ¹ Of the speed that the
computer has without a VM, as the two were measured on different ones. All readings, and
how they were taken: [benchmarks](docs/benchmarks.md).

## 1. vz on macOS 27

For Go programs with [Code-Hex/vz](https://github.com/Code-Hex/vz) v4, on Apple
silicon, with Linux guests from kernel 5.0 on. netd shares the VM's memory. Try macOS guests with
[a socket](#4-others-with-a-unix-socket) instead; they are untested.

| Apple M1, Gbit/s | up, 1 | up, 4 | down, 1 | down, 4 | VM to VM |
|---|---|---|---|---|---|
| **netd** | **83** | **72** | **64** | **55** | **62 to 68** |
| **netd, `InProcess`** | **93** | **68** | **74** | **56** | **54 to 62** |
| Apple's NAT | 93 | 71 | 33 | 29 | |
| gvproxy, MTU 65520 | 23 | 23 | 9 | 11 | |
| _the Mac's loopback, no VM_ | _109_ | _84_ | _116_ | _82_ | |

**Step 1.** Add the library. netd comes with it; vz needs Xcode's command line tools.

```sh
go get github.com/balajiv113/netd/go@main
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

**Step 4.** Start the VM as always, and [reach it](#the-go-library).

As every program with vz, yours has to be signed with the entitlement
`com.apple.security.virtualization`. Complete program: [`go/example/vz`](go/example/vz/main.go).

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

**Step 4.** [Reach the VM](#the-go-library).

### With the command

**Step 1.** [Install netd](#the-netd-command). **Step 2.** Start a network, once for all VMs.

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

**Step 4.** [Reach the VM](#the-netd-command).

## 3. QEMU on Linux

netd shares the VM's memory (vhost-user), and needs no root. Full speed takes Linux 6.9 or later.

| KVM, Gbit/s (share of that computer's loopback) | up, 1 | up, 4 | down, 1 | down, 4 | latency µs |
|---|---|---|---|---|---|
| **netd** | **49** (110 %) | **67** (49 %) | **49** (111 %) | **65** (44 %) | **27** |
| tap + vhost-net, needs root | 17 (75 %) | 20 (45 %) | 18 (81 %) | 15 (35 %) | 119 |
| passt, vhost-user | 5 (24 %) | 10 (23 %) | 14 (63 %) | 8 (18 %) | 209 |
| gvproxy | 0.9 (4 %) | 1.0 (2 %) | 0.7 (3 %) | 0.7 (2 %) | 418 |
| slirp, QEMU's default | 0.4 (2 %) | 0.5 (1 %) | 1.9 (9 %) | 3.3 (8 %) | 205 |

netd was measured on a faster computer (AMD EPYC 9V45) than the others, so compare
the percentages. It is the best of several processors: on Intel Xeons netd has 60 to
83 % up and 78 to 94 % down with one connection, and 27 to 35 % with four.
[All processors](docs/benchmarks.md#linux-kvm)

### With Go

The same code as [on macOS](#2-qemu-on-macos); `MemoryMB` is required here, as QEMU shares
that memory with netd.

```go
vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048})

args := []string{"-accel", "kvm", "-cpu", "host" + n.Info().CPUFlags, "-m", "2048", ...}
cmd := exec.Command("qemu-system-x86_64", append(args, vm.Args...)...)
```

### With the command

**Step 1.** [Install netd](#the-netd-command). **Step 2.** Start a network, once for all VMs.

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

**Step 4.** [Reach the VM](#the-netd-command).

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
| QEMU without shared memory | `stream` | `-netdev stream,id=n0,addr.type=unix,addr.path=/tmp/web.sock` |

Tested with vz and QEMU; not yet with vfkit.

In Go: `n.AddVM(netd.VM{Name: "web", Link: netd.Dgram})`, whose result has the socket as `vm.Path`.

## 5. Lima

With a [patch](docs/lima-user-v2.patch), Lima's `user-v2` network is run by netd: one for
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
[All readings](docs/benchmarks.md#lima-apple-m1)

**Step 1.** Build Lima with it. vz needs macOS 27.

```sh
git clone https://github.com/lima-vm/lima && cd lima
git checkout ce60afa      # what the patch was made for
curl -L https://raw.githubusercontent.com/balajiv113/netd/main/docs/lima-user-v2.patch | git apply
go get github.com/balajiv113/netd/go@main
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

## The Go library

Needs Go 1.26. The netd program is part of it, so there is nothing else to install.

| `n.AddVM(netd.VM{Hypervisor: ...})` | returns | which goes to |
|---|---|---|
| `netd.QEMU` | `vm.Args`, a `[]string` | QEMU's command line |
| `netd.VZ` | `vm.Device` | `vz.WithCustomVirtioDevices` |
| none | `vm.Path` | a hypervisor that connects to a socket |

`vm.Name`, `vm.IP` and `vm.MAC` are there for all of them. Then:

```go
host, err := n.Forward("127.0.0.1:8080", "web", 80)      // a TCP port of the host leads to the VM; IPv6: see below
host, err = n.ForwardUDP("127.0.0.1:5353", "web", 53)    // the same for UDP
err = n.AddName("db.internal", vm.IP)                    // a name that all VMs can look up
err = n.WaitPort(ctx, "web", 22)                         // until the VM accepts connections
conn, err := n.Dial(ctx, "web", 22)                      // connect without a port on the host
err = n.RemoveVM("web")
```

* A VM can be stopped and started again with the same `Args` or `Device`. It stays in
  the network until `RemoveVM`.
* `netd.Connect("/tmp/netd.sock")` instead of `netd.Spawn` uses a netd that was started
  with `--control`, and so shares one network between programs.
* `CGO_ENABLED=0` works, without `netd.VZ`: vz itself needs cgo on macOS.
* If your program has the hardened runtime, sign the library that
  `go/build.sh --vz OUT` makes with your team, and set `netd.VZLibrary` to its path.

## The netd command

**Install** it with [Rust](https://rustup.rs):

```sh
git clone https://github.com/balajiv113/netd && cd netd
cargo build --release -p netd
sudo cp target/release/netd /usr/local/bin/
```

**How it works.** One `netd` keeps running: that is the network. It listens on a
control socket, and every other `netd ...` command talks to it there. They find the socket by
`$NETD_CONTROL`, or `--control PATH`.

```sh
export NETD_CONTROL=/tmp/netd.sock
netd --control $NETD_CONTROL &
```

| VMs | |
|---|---|
| `netd vm exec web -- COMMAND...` | start a hypervisor in the network; the VM is removed when it ends |
| `netd vm add web --path /tmp/web.sock` | make a socket for a hypervisor that you start yourself |
| `netd vm list` | names, IPv4 and IPv6 addresses, and whether they are connected |
| `netd vm remove web` | |

| Reaching them | |
|---|---|
| `netd forward add 127.0.0.1:8080 web:80` | port 8080 of the host leads to port 80 of the VM |
| `netd forward add 127.0.0.1:5353/udp web:53` | the same for UDP; [IPv6](#forwards-from-the-host-to-a-vm) works too |
| `netd forward list`, `netd forward remove 127.0.0.1:8080` | |
| `netd wait web:22` | until the VM accepts connections |
| `ssh -o ProxyCommand='netd connect web:22' user@web` | without a port on the host |
| `netd dns add db.internal 192.168.5.16` | a name that all VMs can look up |
| `netd info` | the network's addresses |

`netd info --help` lists all commands, and `netd --help` the options of the network. Programs
in other languages can send the same commands as JSON: [controlling netd](docs/control.md).

## Addresses

Every VM gets an IPv4 and an IPv6 address with the same last digits. Other VMs, and
forwards from the host, reach it at both.

| | IPv4 | IPv6 |
|---|---|---|
| network | 192.168.5.0/24 | fd6e:6574:6400::/64 |
| the host | 192.168.5.2 | fd6e:6574:6400::2 |
| DNS | 192.168.5.3 | fd6e:6574:6400::3 |
| VM 1, 2, 3, ... in the order in which they are added | 192.168.5.15, .16, .17, ... | fd6e:6574:6400::15, ::16, ::17, ... |
| how the VM gets it | DHCP | DHCPv6, announced by router advertisements |

* A VM without a DHCPv6 client makes up its own IPv6 address in the same network, and
  that works just as well. `netd vm list`, or `IP6` in what `n.VMs()` returns, has the one
  that a VM really uses, as soon as its network is up.
* `--subnet` and `--subnet6` pick other networks; `--subnet6 none` does without IPv6.
* In Go: `Subnet`, `Subnet6` and `Leases` of `netd.Options`.

### When a VM gets the same address again

| What happens | Same addresses? |
|---|---|
| the VM stops and starts, or its hypervisor crashes | yes, as long as it was not removed from the network |
| it is removed and added again, as `netd vm exec` does each time | yes, if it is added with the same MAC address |
| netd itself starts again | yes, with the same MAC address and `--leases FILE` |

`--leases FILE` (`Leases` in Go) is a JSON file with the IPv4 and MAC address of each VM. IPv6
needs no entry of its own, as that address follows from the IPv4 one. Without the file,
netd remembers them only while it runs. To pick an address yourself, use `--ip` of
`netd vm add` and `netd vm exec`, or `IP` in Go.

## Who reaches whom

| From | To | TCP | UDP | ping | IPv4 | IPv6 |
|---|---|---|---|---|---|---|
| VM | another VM, at its address | ✓ | ✓ | ✓ | ✓ | ✓ |
| VM | the host's 127.0.0.1 and ::1, at 192.168.5.2 and fd6e:6574:6400::2 | ✓ | ✓ | ✓ ¹ | ✓ | ✓ |
| VM | the internet and the host's network | ✓ | ✓ | ✓ | ✓ | if the host has it |
| host | VM, through a [forward](#forwards-from-the-host-to-a-vm) | ✓ | ✓ | | ✓ | ✓ |

¹ netd answers itself. Nothing has to be set up for the first three. VMs talk to each other
directly, without the host's network in between:

```sh
curl http://192.168.5.16/                  # in VM 1, to VM 2
curl http://[fd6e:6574:6400::16]/          # the same over IPv6
```

### Forwards: from the host to a VM

A forward is a port of the host that leads to a port of a VM. Which address of the *host*
it has, and which address of the *VM* it leads to, are separate choices:

| Forward | Host listens on | The VM gets it at |
|---|---|---|
| `netd forward add 127.0.0.1:8080 web:80` | IPv4, TCP | its IPv4 address |
| `netd forward add 127.0.0.1:5353/udp web:53` | IPv4, UDP | its IPv4 address |
| `netd forward add [::1]:8080 web:80` | IPv6, TCP | its IPv4 address |
| `netd forward add [::1]:8080 [fd6e:6574:6400::15]:80` | IPv6, TCP | its IPv6 address |
| `netd forward add [::1]:5353/udp [fd6e:6574:6400::15]:53` | IPv6, UDP | its IPv6 address |

In Go:

```go
n.Forward("127.0.0.1:8080", "web", 80)                    // TCP, to the IPv4 address
n.ForwardUDP("[::1]:5353", "fd6e:6574:6400::15", 53)      // UDP, to the IPv6 address
```

* A VM's name stands for its IPv4 address. Give the IPv6 address for a service that
  only listens there.
* With `127.0.0.1` or `[::1]` only this computer can connect. `0.0.0.0:8080` and
  `[::]:8080` let the whole network in.
* The VM sees 192.168.5.2 or fd6e:6574:6400::2 as the sender, not the client's address.
* UDP answers go back to whoever has sent; netd forgets a sender after 90 quiet seconds.

### DNS

VMs learn the DNS server 192.168.5.3 over DHCP, and fd6e:6574:6400::3 over IPv6.

1. A name that you have added is answered by netd itself.
2. Everything else goes to the host's first nameserver, or the one of `--dns`, over UDP or TCP.

```sh
netd dns add db.internal 192.168.5.16            # an IPv4 address (A)
netd dns add db6.internal fd6e:6574:6400::16     # an IPv6 address (AAAA)
```

In Go: `n.AddName("db.internal", vm.IP)`. A name has one address, and VMs do not get
names by themselves.

## More

* [How it works, and its limits](docs/design.md)
* [All benchmarks](docs/benchmarks.md), and [what may break with a new macOS](docs/private.md)
* **Development:** `cargo test -p netd` needs no VM. `bench/vmtest/netvm.sh` (Linux) and
  `bench/vmtest/vz.sh` (macOS) test two VMs; `bench/compare_linux.py` and
  `bench/compare_mac.py` compare with other networks. After changes to netd,
  `go/build.sh` renews what the Go library brings along.
