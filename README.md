# netd

Unprivileged, cross-platform VM networking. This repository currently holds
Linux prototypes of two data paths, and a benchmark harness comparing them
with native, passt, gvisor-tap-vsock, slirp and tap+vhost-net:

* **`--vhost-user-net`**: netd is the guest's network card. No guest agent,
  works with any guest OS that has virtio-net, and connects several guests
  with each other.
* **`--vhost-user`** (socket offload): an agent in the guest hands its TCP
  connections to netd over vsock and shared memory.

## Agentless networking (`--vhost-user-net`)

```
guest app ──TCP──▶ guest kernel ──virtio-net──▶ netd ──TCP──▶ host / internet
                                                 └──────────▶ other guests
```

```sh
netd --vhost-user-net /tmp/a.sock --vhost-user-net /tmp/b.sock \
     --forward 127.0.0.1:8080=80 --forward 127.0.0.1:8081=192.168.5.16:80
qemu-system-x86_64 ... \
     -object memory-backend-memfd,id=mem,size=2G,share=on -numa node,memdev=mem \
     -chardev socket,id=c0,path=/tmp/a.sock -netdev vhost-user,id=n0,chardev=c0,queues=2 \
     -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:0a,rx_queue_size=1024,tx_queue_size=1024,mq=on,vectors=6
```

This uses two queue pairs (`queues=N,mq=on,vectors=2N+2`, up to 8). They shorten
round trips, but have not made transfers faster on a 4-CPU host, and slow down
some, above all between guests. Leave out `queues`, `mq` and `vectors` for a
single pair if throughput matters more.

Guests get 192.168.5.15, .16, ... over DHCP. 192.168.5.2 is the gateway and
leads to the host's loopback; 192.168.5.3 answers DNS through the host's
resolver (`--dns` to change it). Every guest needs its own MAC address.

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

`net.core.busy_read=50` in the guest lets blocking reads poll the network card,
which can shorten round trips at the cost of guest CPU time.

For the last few percent of throughput, back the guest's memory with huge pages
(`hugetlb=on,hugetlbsize=2M` on the memory backend, with enough
`vm.nr_hugepages`): 2 to 12 % more with four streams, depending on the CPU.
netd fixes the receive buffer of its connections to the host's loopback at
1 MiB if `net.core.rmem_max` allows that; raise it if it is lower.

Limitations: IPv4 only between guest and host (guests can use IPv6 among
themselves); no ICMP beyond the gateway; at most 8 queue pairs per guest. Guests on
the same netd can reach each other. MAC addresses cannot be taken over from a
running guest, but IP addresses are not policed.

`bench/vmtest/netvm.sh` tests all of this with two small guests, with or
without KVM.

### Other hosts and hypervisors

The same engine serves guests that do not share their memory, over a Unix
socket that carries Ethernet frames. Options can be mixed and repeated; all
guests are on one network.

| Host | Hypervisor | Option | State |
|---|---|---|---|
| Linux | QEMU | `--vhost-user-net` | tested, fastest |
| Linux | QEMU 7.2+ `-netdev stream` | `--net-stream` | tested |
| macOS 27 | Virtualization framework (vz) with [`hooks/vz`](hooks/vz/netd_vz.h) | `--net-vz` | tested with Linux guests |
| macOS | Virtualization framework (vz) | `--net-dgram` | tested with Linux guests |
| macOS | QEMU 7.2+ `-netdev dgram`, started by `netd --run` | `--net-dgram` | tested with Linux guests |
| macOS | QEMU 7.2+ `-netdev stream` | `--net-stream` | tested with Linux guests, slower |
| Windows | QEMU, Hyper-V | | not supported yet |

```sh
netd --net-stream /tmp/a.sock
qemu-system-aarch64 ... -netdev stream,id=n0,addr.type=unix,addr.path=/tmp/a.sock \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:0a
```

On macOS, let netd start QEMU. QEMU leaves the socket's buffers at the system's
8 KiB, and a guest then uploads at a fifth of the speed. `netd --run` connects a
socket with large buffers and puts its descriptor in place of `{fd}`:

```sh
netd --net-dgram /tmp/a.sock
netd --run /tmp/a.sock -- qemu-system-aarch64 ... \
  -netdev dgram,id=n0,local.type=fd,local.str={fd} \
  -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:0a
```

QEMU needs no changes for any of this. Its `vhost-user` network backend is not
part of the macOS builds, so it cannot share the guest's memory there.

`--net-vz` needs a network card of ours in the program that runs the VM. It
reconnects by itself, so netd can be restarted under a running guest
(connections break). netd is either of these:

* A process of its own, which also connects guests of different programs. It
  shares the guest's memory. Uploads are written to host sockets straight from
  there; downloads are copied by the card, as the framework does not tell where
  the guest's receive buffers are.
* A part of the program ([`netd.h`](crates/netd/include/netd.h)), which is
  faster: the card finds the guest's queues in its memory, and netd fills the
  receive buffers itself. Other programs' guests can still use its sockets. If
  the program ends, so does the network, and the other way round.

| Program | How |
|---|---|
| Go, [Code-Hex/vz](https://github.com/Code-Hex/vz) v4 | package [`hooks/vz/go`](hooks/vz/go/netdvz.go) |
| Objective-C, Swift | link `hooks/vz/netd_vz.m`, `netd_vz_core.c` and, for netd in the program, `libnetd.a`; add the result of `netd_vz_device_create` or `netd_vz_device_create_local` to the VM's `customVirtioDevices` |

```go
lib, err := netdvz.Load("libnetdvz.dylib") // made by hooks/vz/build.sh
err = lib.Start("--net-vz", "/tmp/a.sock") // or run netd by itself
card, err := lib.NewDevice("/tmp/a.sock", mac)
config, err := vz.NewVirtualMachineConfiguration(boot, cpus, memory, vz.WithCustomVirtioDevices(card))
```

The package needs neither cgo nor changes to vz. Packets do not pass through Go:
vz creates the device, and the library takes it over. For that the package looks
up the native object in private fields of vz. Should they change, it uses vz's
public functions instead, at two thirds of the speed or more. `hooks/vz/go/example`
is a complete program. With the hardened runtime, the library has to be signed by
the same team as the program.

The other links cost an extra copy in the hypervisor, and checksums. A vz
attachment should set `maximumTransmissionUnit` to 65535: the guest learns its
MTU over DHCP. `bench/vmtest/vz.sh` shows and tests a complete setup.

## How the offload path works (`--vhost-user`)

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

## Crates

| crate | purpose |
|---|---|
| `netd-common` | offload wire protocol, splice relay, vsock helpers |
| `netd` | host daemon: `vunet` (vhost-user-net), `vu` (vhost-user-vsock) |
| `netd-agent` | guest agent |
| `nbench` | latency / connection-rate microbenchmark |

## Benchmark

Runs on GitHub Actions (`.github/workflows/bench.yml`, KVM-enabled
`ubuntu-24.04` runners) or any Linux host with KVM:

```sh
cargo build --release
bench/provision.sh            # Ubuntu 24.04 guest image with iperf3, agent, nbench
python3 bench/run.py          # all contenders, or e.g.: python3 bench/run.py netd
```

Needs `qemu-system-x86`, `qemu-utils`, `cloud-image-utils`, `iperf3`, `passt`,
`gvproxy` (`GVPROXY=`) and sudo
for the privileged reference contenders.

Percentages are given against `native` (host loopback, unrestricted) and
`native-cpu` (host loopback pinned to as many CPUs as the guest has vCPUs),
the fairer bound when the runner has few cores.

### On a Mac

`bench/compare_mac.py` compares networks that need no root, with the same guest
as `bench/vmtest/vz.sh`. Gbit/s on an M1 with macOS 27.3.1, medians of three
rounds; all readings are in `bench/baseline/macos-m1.json`:

| | up, 1 stream | up, 4 | down, 1 | down, 4 | latency µs | connections/s |
|---|---|---|---|---|---|---|
| host loopback, for reference | 108.6 | 84.8 | 116.0 | 81.5 | 18 | 12683 |
| vz, Apple's NAT | 92.4 | 71.5 | 28.2 | 29.2 | 73 | 3442 |
| vz, netd with `hooks/vz` | 58.6 | 55.6 | 47.6 | 42.0 | 85 | 4914 |
| vz, netd over a socket | 39.1 | 31.8 | 22.4 | 20.6 | 76 | 4536 |
| vz, gvproxy 0.9.1, MTU 65520 | 23.3 | 23.4 | 9.5 | 11.2 | 110 | 46 |
| vz, gvproxy 0.9.1, MTU 1500 (its default) | 3.9 | 4.0 | 1.6 | 1.4 | 108 | 45 |
| QEMU 11.2, netd | 33.0 | 26.0 | 23.7 | 20.1 | 73 | 4796 |
| QEMU 11.2, gvproxy, MTU 65520 | 16.8 | 16.6 | 3.5 | 3.7 | 99 | 45 |
| QEMU 11.2, gvproxy, MTU 1500 | 3.4 | 3.4 | 3.0 | 2.5 | 99 | 45 |
| QEMU 11.2, slirp | 2.9 | 2.9 | 8.0 | 13.9 | 72 | 2501 |

netd in the same program as the VMs is faster. A single run of
`bench/vmtest/vz.sh` with the Go package, as Gbit/s:

| | up, 1 stream | up, 4 | down, 1 | down, 4 | guest to guest, 1 | latency µs |
|---|---|---|---|---|---|---|
| netd in the program (`LINK=local GO=go`) | 91.6 | 58.9 | 68.2 | 54.3 | 50.5 | 99 |
| netd by itself (`LINK=hook GO=go`) | 59.3 | 55.6 | 47.4 | 40.6 | 41.1 | 85 |

With gvproxy, the connection test stalls for about a minute. passt does not
run on macOS, and QEMU's vmnet needs root.

## Prototype limitations of the offload path

* TCP only (no UDP/ICMP/DNS yet); IPv4 destinations exercised by the benchmark.
* One thread pair per connection; no per-core sharding yet.
