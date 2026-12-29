# How netd works

| In [`crates/netd/src`](../crates/netd/src) | |
|---|---|
| `main.rs`, `cli.rs`, `options.rs` | the `netd` command |
| `lib.rs`, `network.rs`, `control.rs`, `ffi.rs` | the library: a network, its commands as JSON, and functions for other languages |
| `engine/` | the core: connections, the switch between VMs, forwards, and a worker per queue |
| `protocol/` | Ethernet, IP, TCP, UDP, ICMP, DHCP and DNS as bytes; knows nothing of sockets, VMs or the engine |
| `vm/` | how VMs are attached: memory, virtqueues, vhost-user, sockets, and `vm/vz/` for Apple's framework |
| `system/` | what differs between Linux and macOS |

## The guest's network device (`--vhost-user-net`, `--net-*`)

```
guest app ──TCP──▶ guest kernel ──virtio-net──▶ netd ──TCP──▶ host / internet
                                                 └──────────▶ other guests
```

netd ends the guest's TCP connections itself and maps all guest memory, so
payload moves between guest packet buffers and host sockets in one copy:

* **Guest to host**: packets of up to 64 KiB are written to the socket straight
  from the guest's buffers. While the socket is full they stay in the TX ring,
  and the TCP window tells the guest to slow down.
* A guest behind a socket can lose packets when that is full. netd keeps what arrives after
  the gap and asks only for what is missing (SACK).
* **Host to guest**: data is received into the guest's RX buffers with
  `MSG_PEEK` and leaves the socket's queue only when the guest has
  acknowledged it. The socket is the retransmission buffer, so nothing is
  copied for that purpose. Needs `SO_PEEK_OFF` for TCP (host Linux 6.9) for
  full speed; elsewhere netd keeps a copy of its own until then.
* **Guest to guest**: packets are copied once, from one guest's buffers to the
  other's, offload metadata included. If the receiver has no buffers, they wait
  up to 100 ms in the sender's ring instead of being dropped.

A transfer to the host is copied three times in all (application to guest
kernel, guest to host socket, socket to application) against two on the host's
loopback. Each queue pair of a guest has its own worker thread, which
polls for `--busy-poll-us` after the last work before it sleeps. A connection
belongs to one worker and moves when its data starts to arrive on another
queue; other packets on the wrong queue are passed on to the right worker.

Guests limit what may be in a transmit queue, so data that the host does not
take within about 10 ms is copied, and the guest gets its buffers back. A stalled
connection does not hold up others.

### Apple's Virtualization framework (`--net-vz`)

netd brings its own virtio device, which the program that runs the VM loads as a
library (`libnetdvz.dylib`, from `crates/netd/src/vm/vz`). It shares the guest's memory with netd, which can be a process of its own or
a part of the program. Uploads go to host sockets straight from the guest's
memory. For downloads the device finds the guest's queues in its memory, and netd
fills the receive buffers itself. That relies on things that Apple does not
document: see [private.md](private.md).

With netd as a process of its own, the device needs a thread, which runs at low
priority: Macs have few fast cores, and netd, the host's program and the guest's
processors need them. So
netd's own threads ask for the fast ones when a guest shares its memory; that and
writes of up to 1 MiB by two helper threads made four uploads a quarter faster. If other programs keep the fast cores busy, netd inside the
program is up to twice as fast.

The queues are only found if they are packed ones, as in Linux 5.0 and later.
Older guests are not supported with vz: their downloads are slow and can stall.

The Go package has vz create the device, and the library takes it over, so
packets do not pass through Go. For that it looks up the native object in private
fields of vz. Should they change, it uses vz's public functions instead, at
half the speed or more.

### Sockets (`--net-stream`, `--net-dgram`)

Frames are copied once more by the hypervisor, and need checksums.

### Tuning on Linux

* More queue pairs (`queues=N` on the netdev, `mq=on,vectors=2N+2` on the device,
  up to 8) shorten round trips, but do not make transfers faster on small hosts.
* Huge pages for the guest's memory (`hugetlb=on,hugetlbsize=2M`) gave 2 to 12 %
  more with four connections.
* `net.core.busy_read=50` in the guest shortens round trips and costs CPU time.
* netd fixes the receive buffer of its connections to the host's loopback at 1 MiB
  if `net.core.rmem_max` allows that; raise it if it is lower.

### If netd or a VM fails

* When netd ends, VMs go on without a network and use no processor time for it. VMs of vz connect
  again by themselves once a netd has a VM with the same socket path; connections from before are reset
  or time out. QEMU does with
  [`reconnect-ms`](setup.md#if-netd-is-to-be-restarted-under-running-vms), and otherwise has to be started again.
* A VM that sends damaged packets or breaks its own queues only harms its own network. Tests do that
  with random data: `HOSTILE_SECS=60 HOSTILE_SEED=2 cargo test -p netd hostile`.

### Limits

* Guests are tested with Linux and macOS 27. macOS guests cannot have netd's device, as Apple allows
  no custom devices in them: give them vz's own network card and `--net-dgram`.
* Between two VMs their own kernels do all of TCP. With Linux 7.0 (Ubuntu 26.04's) a connection can
  stop for good when both ends send as much as they can and run out of buffers: each ignores the
  other's acknowledgements. Two such VMs do so without netd too, joined by a socket of QEMU's. With
  7.1 and 7.3 it did not happen. Connections to the host and beyond are not affected.
* Multicast does not get to the host or other VMs, so a macOS guest does not find `.local` names of the host.
* The guests' IPv6 addresses are private ones, so guests prefer IPv4 for what has
  both. Reaching the internet over IPv6 takes a host that can.
* A guest that forwards packets itself, as with Docker, may ignore router
  advertisements: Linux then wants `net.ipv6.conf.eth0.accept_ra=2`.
* Forwards reach a guest over IPv4 unless they name its IPv6 address. netd learns
  that one from what the guest sends, and asks the guest for it; until it has an answer, such a
  forward refuses connections.
* Of ICMP only pings get beyond the gateway. On Linux netd's group has to be within
  `net.ipv4.ping_group_range`, as is the default of most distributions.
* IPv6 extension headers other than that of fragments are dropped.
* MAC addresses cannot be taken over from a running guest, but IP addresses are not
  policed.
* A netd inside a program ends with it.
