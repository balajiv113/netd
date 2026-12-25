# netd

**VM networking that keeps up with your computer. No root.**

One small program gives your virtual machines the host, the internet and each other, on
macOS and Linux. While they are idle, so is netd.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/speed-dark.svg">
  <img alt="Apple M1, one connection: netd has 83 Gbit/s from VM to Mac and 64 back, for 0.5 seconds of processor time per GB; gvproxy has 3.9 and 1.6, for 16" src="docs/speed-light.svg">
</picture>

<sub>Linux VM of Apple's Virtualization framework on an M1, one connection. *Tuned* is an MTU of 65520 set by hand.
[All readings](docs/benchmarks.md)</sub>

* **Nothing to set up.** No root, no driver, no agent in the VM, no patched QEMU.
* **One network for all VMs.** They reach each other over IPv4 and IPv6, whatever runs them.
* **Everything included.** DHCP, DNS with names of your own, TCP and UDP port forwards.

> **Alpha.** Tested with Linux VMs on macOS and Linux. Options may still change. macOS
> VMs are untested, and Windows hosts are not supported yet.

## Use it from Go

```sh
go get github.com/balajiv113/netd/go@main
```

```go
n, err := netd.Spawn(netd.Options{})                                              // the network
vm, err := n.AddVM(netd.VM{Name: "web", Hypervisor: netd.QEMU, MemoryMB: 2048})   // a VM in it

cmd := exec.Command("qemu-system-aarch64", append(args, vm.Args...)...)           // your QEMU
err = cmd.Start()

host, err := n.Forward("127.0.0.1:8080", "web", 80)                               // localhost:8080 → VM
```

With [vz](https://github.com/Code-Hex/vz) it is `Hypervisor: netd.VZ`, and `vm.Device` goes to
`vz.WithCustomVirtioDevices`. [More about the Go library](docs/go.md)

## Use it from the command line

```sh
git clone https://github.com/balajiv113/netd && cd netd
cargo build --release -p netd && sudo cp target/release/netd /usr/local/bin/

export NETD_CONTROL=/tmp/netd.sock
netd --control $NETD_CONTROL &                       # the network
netd vm exec web -- qemu-system-aarch64 ...          # a VM in it
netd forward add 127.0.0.1:8080 web:80               # localhost:8080 → VM
```

What to put in place of the dots: [QEMU on macOS](docs/setup.md#2-qemu-on-macos),
[QEMU on Linux](docs/setup.md#3-qemu-on-linux). [All commands](docs/command.md)

## Step by step for your setup

* [vz on macOS 27](docs/setup.md#1-vz-on-macos-27), the fastest on a Mac
* [QEMU on macOS](docs/setup.md#2-qemu-on-macos)
* [QEMU on Linux](docs/setup.md#3-qemu-on-linux)
* [vfkit and others with a Unix socket](docs/setup.md#4-others-with-a-unix-socket)
* [Lima](docs/setup.md#5-lima), as a trial

## What it is good for

* **Development VMs**: pull images, sync files and use databases without waiting.
* **Local Kubernetes** with several nodes that talk to each other.
* **CI and shared computers** where you have no root.
* **Apps that ship a VM**, and should not ask for a password.
* **Sandboxes** that may use the internet, but not what listens on your `localhost`: `--host-access off`.

## How it fits together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <img alt="On each host, one netd connects all VMs with each other, the host and the internet" src="docs/architecture-light.svg">
</picture>

## Learn more

* [Addresses, port forwards, IPv6 and DNS](docs/network.md)
* [Benchmarks](docs/benchmarks.md)
* [How it works, and its limits](docs/design.md)
* [Control it from other languages](docs/control.md)
* [What may break with a new macOS](docs/private.md)
* [Working on netd](docs/development.md)

[Apache License 2.0](LICENSE)
