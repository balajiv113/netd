# How netd works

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
loopback and four with the agent. Each queue pair of a guest has its own worker thread, which
polls for `--busy-poll-us` after the last work before it sleeps. A connection
belongs to one worker and moves when its data starts to arrive on another
queue; other packets on the wrong queue are passed on to the right worker.

Guests limit what may be in a transmit queue, so data that the host does not
take within about 10 ms is copied, and the guest gets its buffers back. A stalled
connection does not hold up others.

### Apple's Virtualization framework (`--net-vz`)

The device in `hooks/vz` is a custom virtio device in the program that runs the
VM. It shares the guest's memory with netd, which can be a process of its own or
a part of the program. Uploads go to host sockets straight from the guest's
memory. For downloads the device finds the guest's queues in its memory, and netd
fills the receive buffers itself.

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

### Limits

* The guests' IPv6 addresses are private ones, so guests prefer IPv4 for what has
  both. Reaching the internet over IPv6 takes a host that can.
* A guest that forwards packets itself, as with Docker, may ignore router
  advertisements: Linux then wants `net.ipv6.conf.eth0.accept_ra=2`.
* Forwards reach a guest over IPv4 unless they name its IPv6 address. That one is
  learned from what the guest sends; until then such a forward refuses connections.
* Of ICMP only pings get beyond the gateway. On Linux netd's group has to be within
  `net.ipv4.ping_group_range`, as is the default of most distributions.
* IPv6 extension headers other than that of fragments are dropped.
* MAC addresses cannot be taken over from a running guest, but IP addresses are not
  policed.
* A netd inside a program ends with it.

## Socket offload (`--vhost-user`)

```
guest app ──TCP──▶ iptables REDIRECT ──▶ netd-agent ──AF_VSOCK──▶ netd (vhost-user-vsock device) ──TCP──▶ host / internet
                                       (SO_ORIGINAL_DST)          (unix socket to QEMU, no root)
```

* No Ethernet frames, ARP, NAT or TCP state machine in the data path: the
  host kernel's TCP stack does the real work.
* Port forwards go the other way: `netd --forward 127.0.0.1:8080=80` connects
  to the agent's vsock port, which connects to the guest-local service.
* QEMU: `-chardev socket,id=c1,path=SOCK -device vhost-user-vsock-pci,chardev=c1`
  with shared guest memory; netd: `--vhost-user SOCK --guest-cid 3`.

### Shared-memory data path

As the vhost-user backend, netd already maps all guest RAM. The agent
allocates hugepages (pinned, physically contiguous), looks up their
guest-physical addresses in `/proc/self/pagemap` and registers them with netd
over vsock (`--shm-slots N`, default 16; 0 = off). Each offloaded connection
that gets a slot then moves its payload through two lock-free byte rings
(guest→host and host→guest, 2 MiB each, `netd_common::shm`); netd reads and
writes the host socket directly from/to guest memory. The connection's vsock
stream only carries the handshake and one-byte doorbells, sent only when the
other side has announced that it is about to sleep. netd validates every ring
position, so a misbehaving guest can only corrupt its own connections.
Connections without a free slot fall back to payload over vsock.

Doorbells cost a guest kernel round trip, a VM exit and an interrupt, so both
sides poll briefly before arming them: netd's worker keeps servicing active
rings for `--busy-poll-us` (default 50) after the last work, like vhost-net's
busyloop, and the agent spins for `--spin-us` (default 50) before sleeping.
For outbound connections the agent initially spins for 200 µs, until the
first response or 256 KiB of outbound data; an explicit `--spin-us` sets
both budgets. Set either option to zero to disable polling on that side.
Both only poll while waiting for data: a side blocked by a full ring or
socket is in a bulk transfer and sleeps until the peer has freed half the
ring, rather than taking CPU from the peer that has to make room. Payload
is published in chunks of up to 256 KiB guest-to-host or 512 KiB
host-to-guest, so both sides copy at the same time. The host can combine
published guest-to-host chunks into a 512 KiB socket write.

Connection setup avoids round trips too. Each ring slot has one persistent
vsock stream, opened when the rings are registered, and the slot's
connections run over it one after another: the agent sends `Open{id, dst}`,
starts relaying at once without waiting for an answer, and finishes with
`Close` or `Reset`. netd only replies with `Fail{id, errno}` if the connect
fails, and the agent then resets the guest connection. A connection therefore
costs no vsock stream setup or teardown, only a few frames. When no slot is
free (or shm is off) the agent falls back to its `--pool N` (default 4) of
per-connection vsock streams.

### Limitations

* TCP only (no UDP/ICMP/DNS yet); IPv4 destinations exercised by the benchmark.
* One thread pair per connection; no per-core sharding yet.
