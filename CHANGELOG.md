# Changes

## Unreleased

* New for vz: if netd's fast way through the guest's queues fails, the network goes on through Apple's public functions.
  It used to stop until the VM was restarted. Open connections are lost.
* `NETD_VZ_SEARCH=0`, which avoids that way from the start, is much faster: downloads at 49 Gbit/s on an M1 instead of 3.
  See [private.md](docs/private.md).

## 0.1.0-beta.2

```sh
go get github.com/balajiv113/netd/go@v0.1.0-beta.2
```

* New: [all options and commands](https://github.com/balajiv113/netd/blob/main/docs/options.md) with their defaults, on
  one page.
* New: the [documentation of the Go package](https://pkg.go.dev/github.com/balajiv113/netd/go) has every field with its
  default and the matching option, how rules work, and examples.

The network itself is that of 0.1.0-beta.1, with the same known limits.

## 0.1.0-beta.1

```sh
go get github.com/balajiv113/netd/go@v0.1.0-beta.1
```

* Fixed: uploads to the host from a macOS VM, or any other behind a socket (`dgram`), could
  slow to a crawl after a burst of lost packets. netd keeps what arrives after the gap now, and
  asks only for what is missing (SACK).
* Fixed: UDP datagrams above 1500 bytes did not get from a VM with the large MTU to one
  behind a socket. They are split now.
* New: `--mtu`, and `MTU` in Go's `Options`, for network cards that need packets of 1500 bytes, like
  krunkit's without offloading. The default stays 65520.
* Fixed: the name of a VM did not lead to its IPv6 address if that was set by hand without duplicate
  address detection, as in Apple's `container`, or after a restart of netd. netd asks the VM for it now.
* Fixed: rules changed with `netd rule set` were lost if netd crashed. With `--leases FILE`, a netd that starts again
  uses them again.

**Known limits**

* vfkit's MTU of 1500 limits it to about 10 Gbit/s. netd's fast device for vz is for Linux guests only.
* A name that does not exist looks like one without an address on macOS hosts.
* Windows hosts are not supported. For Lima there is a patch to try, not an integration.
* The programs for macOS are not notarized. A browser marks its downloads, and macOS then refuses to
  start them until `xattr -d com.apple.quarantine netd`.
* Rules take addresses, not names of websites, and do not end connections that are open.

## 0.1.0-alpha.4

```sh
go get github.com/balajiv113/netd/go@v0.1.0-alpha.4
```

* Fixed: netd dropped packets of a VM that sent faster than another one received. That
  VM waits now, as it does with a full network card.
* Fixed: a VM that was busy receiving from the host left no room for packets of
  other VMs. They take turns now.
* Fixed: large TCP packets for a VM behind a socket (QEMU `dgram` and `stream`)
  were dropped if they came from a VM with offloads. They are cut to size now.
* Known: connections between VMs with Linux 7.0 can stop for good when both ends send as
  much as they can. It is a bug of that kernel, on any network; 7.1 does not have it. See
  [the limits](https://github.com/balajiv113/netd/blob/main/docs/design.md#limits).

## 0.1.0-alpha.3

```sh
go get github.com/balajiv113/netd/go@v0.1.0-alpha.3
```

* Rules for what VMs may reach, for the whole network or one VM: `--rule 'deny 10.0.0.0/8'`, `netd rule set`,
  and `Rules`, `SetRules` and `SetVMRules` in Go. They can be changed while VMs run.
* `host.internal` is the host, and names can be added for everything below: `*.apps.test`.
* A forward to a VM's name also finds a TCP server that only listens on IPv6.

**Known limits**

* vfkit's MTU of 1500 limits it to about 10 Gbit/s. netd's fast device for vz is for Linux guests only.
* A name that does not exist looks like one without an address on macOS hosts.
* Windows hosts are not supported. For Lima there is a patch to try, not an integration.
* The programs for macOS are not notarized. A browser marks its downloads, and macOS then refuses to
  start them until `xattr -d com.apple.quarantine netd`.
* Rules take addresses, not names of websites, and do not end connections that are open.

## 0.1.0-alpha.2

```sh
go get github.com/balajiv113/netd/go@v0.1.0-alpha.2
```

* VMs get the DNS answers that the host itself gets: on macOS from the system's resolver, with the names of
  VPNs, `/etc/hosts` and `.local`; on Linux from `/etc/hosts` and all nameservers in `/etc/resolv.conf`.
* VMs find each other by name: a VM `web` is `web` and `web.internal`.
* QEMU VMs with shared memory (Linux) and `reconnect-ms` work again after netd was restarted. Before, about
  half of them stayed without a network.
* Tested with vfkit, and with macOS guests.

**Known limits**

* vfkit's MTU of 1500 limits it to about 10 Gbit/s. netd's fast device for vz is for Linux guests only.
* A name that does not exist looks like one without an address on macOS hosts.
* Windows hosts are not supported. For Lima there is a patch to try, not an integration.
* The programs for macOS are not notarized. A browser marks its downloads, and macOS then refuses to
  start them until `xattr -d com.apple.quarantine netd`.

## 0.1.0-alpha.1

The first release. Options and the Go library may still change.

**What it does**

* One network for VMs of QEMU, Apple's Virtualization framework (vz) and others that connect to a
  Unix socket, without root: the host, the internet and each other, over IPv4 and IPv6.
* TCP, UDP and ping, port forwards, DNS with names of your own, and addresses that VMs keep.
* A Go library that brings netd along, a command line, and JSON on a socket.

```sh
go get github.com/balajiv113/netd/go@v0.1.0-alpha.1
```

Or take the program for your system from the files below, and see the
[README](https://github.com/balajiv113/netd#readme) for how to use it.

**What it needs**

* macOS 13 or Linux. The fastest way for vz takes macOS 27, an Apple silicon Mac and guests with Linux 5.0.
* On Linux hosts, 6.9 for full speed. Older ones work, with an extra copy.
* QEMU 7.2, unpatched. Go 1.26 for the library.

**Known limits**

* VMs ask the first DNS server in the host's `/etc/resolv.conf`. Names that only the DNS server of a VPN
  knows do not work in VMs if that is not the first one.
* Only Linux guests are tested. macOS guests and vfkit are not, and Windows hosts are not supported.
* For Lima there is a patch to try, not an integration.
* The programs for macOS are not notarized. A browser marks its downloads, and macOS then refuses to
  start them until `xattr -d com.apple.quarantine netd`.
* A VM of QEMU has to be started again after netd was.
