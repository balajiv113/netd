# netd

**VM networking that keeps up with your computer. No root.**

One small program gives your virtual machines the host, the internet and each other, on
macOS and Linux.

> **Beta.** Tested with Linux VMs on macOS and Linux, and with macOS VMs on macOS. Options may
> still change. Windows hosts are not supported yet.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="On each host, one netd connects all VMs with each other, the host and the internet" src="docs/architecture-light.svg">
</picture>

One netd per host is the network for all of its VMs. With QEMU on Linux and vz on macOS it shares
the VM's memory, so packets are not copied on their way to netd. Other hypervisors connect to a
Unix socket. netd uses ordinary sockets of the host, which is why it needs no root.

## Highlights

* **Hosts:** macOS 13 or later on Apple silicon and Intel, and Linux.
* **Hypervisors:** vz on macOS 27, QEMU 7.2 or later on macOS and Linux, and any other that connects to a
  Unix socket, such as vfkit. Guests run Linux or macOS.
* **Shared memory** for Linux VMs with QEMU on Linux and with vz, so that packets need no extra copy. macOS VMs
  use a socket, as Apple allows them no other device.
* **Many VMs in one network,** with different hypervisors, talking to each other directly.
* **IPv4 and IPv6** for every VM, over DHCP, DHCPv6 and router advertisements. A VM that comes back gets the same
  address while netd runs, and with `--leases` also after that.
* **TCP, UDP and ping** to other VMs, the host and the internet.
* **Port forwards** from the host to a VM, TCP and UDP, over IPv4 and IPv6, added and removed while VMs run.
* **DNS** as on the host. VMs reach each other by name, `ping web`, and the host as `host.internal`.
* **Access control:** rules for all VMs or one, such as `deny 10.0.0.0/8` or `allow host:8080`, changed while VMs run.
* **No root,** no driver, no agent in the VM, no patched hypervisor.
* **Go library, command line, and JSON** on a socket for any other language.

## How to use

### Go library

```sh
go get github.com/balajiv113/netd/go@v0.1.0-beta.2   # brings netd along, nothing else to install
```

```go
import netd "github.com/balajiv113/netd/go"

// The network. It ends with your program.
n, err := netd.Spawn(netd.Options{                              // all options are optional
	Subnet:   "10.10.0.0/24",                                   // default 192.168.5.0/24
	Subnet6:  "fd00:10:10::/64",                                // default fd6e:6574:6400::/64, or "none"
	Resolver: netip.MustParseAddrPort("1.1.1.1:53"),            // default: as the host itself does
	Leases:   "/var/tmp/vms.json",                              // default: addresses are kept while netd runs
	Rules:    []string{"deny 10.0.0.0/8"},                      // default: VMs reach all that the host does
	MTU:      65520,                                            // the default
	Control:  "/tmp/netd.sock",                                 // for Connect and the netd command
})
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
six, err := n.Forward("[::1]:8080", "fd00:10:10::15", 80)     // IPv6, on both sides

// Names that all VMs can look up.
err = n.AddName("db.internal", db.IP)

// What VMs may reach beyond their network.
err = n.SetRules("deny 10.0.0.0/8")                           // all VMs
err = n.SetVMRules("web", "allow dns", "allow all:443", "deny all")   // one VM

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

Complete program for vz: [`go/example/vz`](go/example/vz/main.go). [More about the library](docs/go.md) ·
[All functions and options, on pkg.go.dev](https://pkg.go.dev/github.com/balajiv113/netd/go)

### Command line

```sh
# Mac with Apple silicon. Others: macos-intel, linux-x86_64, linux-arm64.
curl -L https://github.com/balajiv113/netd/releases/download/v0.1.0-beta.2/netd-0.1.0-beta.2-macos-arm64.tar.gz | tar xz
sudo mkdir -p /usr/local/bin && sudo cp netd-0.1.0-beta.2-macos-arm64/netd /usr/local/bin/
```

```sh
# The network. The other commands find it by $NETD_CONTROL.
export NETD_CONTROL=/tmp/netd.sock
netd --control $NETD_CONTROL --subnet 10.10.0.0/24 --subnet6 fd00:10:10::/64 --dns 1.1.1.1:53 \
  --leases /var/tmp/vms.json &                                # default: addresses are kept while netd runs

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
netd forward add '[::1]:8080' '[fd00:10:10::15]:80'           # IPv6, on both sides

# Names that all VMs can look up.
netd dns add db.internal 10.10.0.16

# What VMs may reach beyond their network.
netd rule set 'deny 10.0.0.0/8'
netd rule set --vm web 'allow dns' 'allow all:443' 'deny all'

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

[More about the commands](docs/command.md) ·
[All options and commands](docs/options.md)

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

All numbers are Gbit/s, VM to host / host to VM. More is better.

| Host | VMs run with | Connections | **netd** | System's own | passt | gvproxy | gvproxy, tuned | slirp |
|---|---|---|---|---|---|---|---|---|
| macOS | vz | 1 | **83 / 64** | 93 / 33 (Apple's NAT) | Linux only | 3.9 / 1.6 | 23 / 9.5 | QEMU only |
| | | 4 | **72 / 55** | 71 / 29 | | 4.0 / 1.4 | 23 / 11 | |
| macOS | vz, macOS VM | 1 | **24 / 21** | not measured | Linux only | not measured | not measured | QEMU only |
| | | 4 | **25 / 23** | | | | | |
| macOS | QEMU | 1 | **34 / 24** | needs root | Linux only | 3.4 / 3.0 | 17 / 3.5 | 2.9 / 8.0 |
| | | 4 | **25 / 20** | | | 3.4 / 2.5 | 17 / 3.7 | 2.9 / 14 |
| Linux | QEMU | 1 | **48 / 46** | 62 / 56 (tap + vhost-net, root) | 6.0 / 49 | 2.9 / 1.6 | 11 / 5.1 | 1.4 / 7.9 |
| | | 4 | **60 / 62** | 37 / 55 | 23 / 52 | 2.9 / 2.0 | 11 / 5.6 | 1.3 / 12 |

macOS on an Apple M1, Linux on an AMD EPYC 9V45; compare within a row. VMs run Linux where
nothing else is said. The macOS VM uses a socket with an MTU of 65535; with vfkit, whose MTU is 1500, it has 6.5 / 7.7.
*Tuned* is an MTU of 65520 set by hand.
passt is measured with vhost-user, like netd; its ordinary socket mode has 23 / 19 and 25 / 19.
Idle, a VM costs netd 0.000 % of the processor with vz and 0.005 % with QEMU.
[Lima, latency, processor time, other processors, and how it was measured](docs/benchmarks.md)

## Learn more

* [Addresses, port forwards, IPv6 and DNS](docs/network.md)
* [All benchmarks](docs/benchmarks.md)
* [How it works, and its limits](docs/design.md)
* [Control it from other languages](docs/control.md)
* [What may break with a new macOS](docs/private.md)
* [Working on netd](docs/development.md)

[Apache License 2.0](LICENSE)
