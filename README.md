# netd

**VM networking that keeps up with your computer. No root.**

One small program gives your virtual machines the host, the internet and each other, on
macOS and Linux.

> **Alpha.** Tested with Linux VMs on macOS and Linux. Options may still change. macOS
> VMs are untested, and Windows hosts are not supported yet.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="On each host, one netd connects all VMs with each other, the host and the internet" src="docs/architecture-light.svg">
</picture>

One netd per host is the network for all of its VMs. With QEMU on Linux and vz on macOS it shares
the VM's memory, so packets are not copied on their way to netd. Other hypervisors connect to a
Unix socket. netd uses ordinary sockets of the host, which is why it needs no root.

## Highlights

* **Fast.** On a Mac 20 to 40 times gvproxy as it comes, and twice Apple's NAT from Mac to VM.
* **Light.** An idle VM costs 0.000 % of the processor with vz, and 0.005 % with QEMU.
* **Nothing to set up.** No root, no driver, no agent in the VM, no patched QEMU.
* **One network for all VMs.** They reach each other directly, whatever runs them.
* **Real IPv4 and IPv6.** Every VM gets an address of each kind, and the same ones when it comes back.
* **TCP, UDP and ping**, to the host, the internet and other VMs.
* **Port forwards and DNS** with names of your own, changed while VMs run.
* **Go library, command line, or JSON** on a socket for other languages.

Good for development VMs, local Kubernetes, CI without root, sandboxes, and apps that ship a VM.

## How to use

### Go library

```sh
go get github.com/balajiv113/netd/go@main      # brings netd along, nothing else to install
```

```go
import netd "github.com/balajiv113/netd/go"

// The network. It ends with your program.
n, err := netd.Spawn(netd.Options{Control: "/tmp/netd.sock"})   // all options are optional
defer n.Close()
// n, err := netd.Connect("/tmp/netd.sock")                      // or use one that runs already

// A VM with QEMU: add vm.Args to your own.
vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048})
cmd := exec.Command("qemu-system-aarch64", append(args, vm.Args...)...)
err = cmd.Start()

// A VM with vz: give it db.Device.
db, err := n.AddVM(netd.VM{Name: "db", Hypervisor: netd.VZ})
config, err := vz.NewVirtualMachineConfiguration(boot, cpus, memory, vz.WithCustomVirtioDevices(db.Device))

// Reach a VM.
err = n.WaitPort(ctx, "web", 22)                              // wait until it accepts connections
conn, err := n.Dial(ctx, "web", 22)                           // connect, without a port on the host
host, err := n.Forward("127.0.0.1:8080", "web", 80)           // TCP: localhost:8080 leads to the VM
udp, err := n.ForwardUDP("127.0.0.1:8053", "web", 53)         // UDP
six, err := n.Forward("[::1]:8080", "fd6e:6574:6400::15", 80) // IPv6, on both sides

// Names that all VMs can look up.
err = n.AddName("db.internal", db.IP)

// What there is.
info := n.Info()                                              // addresses of the network
vms, err := n.VMs()                                           // with IPv4, IPv6 and MAC addresses
forwards, err := n.Forwards()
names, err := n.Names()

// Take things away.
err = n.Unforward("127.0.0.1:8080")
err = n.UnforwardUDP("127.0.0.1:8053")
err = n.RemoveName("db.internal")
err = n.RemoveVM("web")
```

Complete program for vz: [`go/example/vz`](go/example/vz/main.go). [More about the library](docs/go.md)

### Command line

```sh
git clone https://github.com/balajiv113/netd && cd netd
cargo build --release -p netd && sudo cp target/release/netd /usr/local/bin/
```

```sh
# The network. The other commands find it by $NETD_CONTROL.
export NETD_CONTROL=/tmp/netd.sock
netd --control $NETD_CONTROL &

# A VM with QEMU on macOS: add your own arguments in place of the dots.
netd vm exec web --mac 52:54:00:00:00:01 -- qemu-system-aarch64 -m 2048 ... \
  -netdev dgram,id=n0,local.type=fd,local.str={fd} \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01 &

# The same on Linux, where netd shares the VM's memory.
netd vm exec web --mac 52:54:00:00:00:01 -- qemu-system-x86_64 -m 2048 ... \
  -object memory-backend-memfd,id=mem,size=2048M,share=on -numa node,memdev=mem \
  -chardev socket,id=c0,path={path} -netdev vhost-user,id=n0,chardev=c0 \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01,rx_queue_size=1024,tx_queue_size=1024 &

# Or a socket for vfkit and others.
netd vm add db --path /tmp/db.sock --link dgram

# Reach a VM.
netd wait web:22                                              # wait until it accepts connections
ssh -o ProxyCommand='netd connect web:22' user@web            # connect, without a port on the host
netd forward add 127.0.0.1:8080 web:80                        # TCP: localhost:8080 leads to the VM
netd forward add 127.0.0.1:8053/udp web:53                    # UDP
netd forward add '[::1]:8080' '[fd6e:6574:6400::15]:80'       # IPv6, on both sides

# Names that all VMs can look up.
netd dns add db.internal 192.168.5.16

# What there is.
netd info                                                     # addresses of the network
netd vm list                                                  # with IPv4, IPv6 and MAC addresses
netd forward list
netd dns list

# Take things away.
netd forward remove 127.0.0.1:8080
netd forward remove 127.0.0.1:8053/udp
netd dns remove db.internal
netd vm remove web
```

[More about the commands](docs/command.md)

### Setup, step by step

[vz on macOS 27](docs/setup.md#1-vz-on-macos-27) ·
[QEMU on macOS](docs/setup.md#2-qemu-on-macos) ·
[QEMU on Linux](docs/setup.md#3-qemu-on-linux) ·
[vfkit and others](docs/setup.md#4-others-with-a-unix-socket) ·
[Lima, as a trial](docs/setup.md#5-lima)

## Performance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/speed-dark.svg">
  <img alt="Apple M1, one connection: netd has 83 Gbit/s from VM to Mac and 64 back, for 0.5 seconds of processor time per GB; gvproxy has 3.9 and 1.6, for 16" src="docs/speed-light.svg">
</picture>

<sub>Linux VM of Apple's Virtualization framework on an M1, one connection. *Tuned* is an MTU of 65520 set by hand.
[All readings](docs/benchmarks.md)</sub>

One connection, VM to host / host to VM. More is better.

| Host | VMs run with | **netd** | Built in, or as root | gvproxy, default | gvproxy, tuned | slirp | passt |
|---|---|---|---|---|---|---|---|
| macOS | vz | **83 / 64** | Apple's NAT: 93 / 33 | 3.9 / 1.6 | 23 / 9.5 | | |
| macOS | QEMU | **34 / 24** | | 3.4 / 3.0 | 17 / 3.5 | 2.9 / 8.0 | |
| macOS | Lima, vz | **88 / 63** | `vzNAT`: 90 / 32 | `user-v2`: 3.5 / 3.1 | | | |
| Linux ¹ | QEMU, KVM | **110 % / 111 %** | tap + vhost-net, root: 75 % / 81 % | 4 % / 3 % | | 2 % / 9 % | 24 % / 63 % |

macOS: Gbit/s on an Apple M1. ¹ Share of the speed that the computer has without a VM, as netd was measured on
another one than the rest. That is netd's best processor: on Intel Xeons it has 60 to 83 % up and 78 to 94 % down.
[4 connections, latency, processor time, and how it was measured](docs/benchmarks.md)

## Learn more

* [Addresses, port forwards, IPv6 and DNS](docs/network.md)
* [All benchmarks](docs/benchmarks.md)
* [How it works, and its limits](docs/design.md)
* [Control it from other languages](docs/control.md)
* [What may break with a new macOS](docs/private.md)
* [Working on netd](docs/development.md)

[Apache License 2.0](LICENSE)
