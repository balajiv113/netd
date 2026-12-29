# Benchmarks

Gbit/s, higher is better. *Up* is VM to host, *down* is host to VM, with 1 or 4
connections.

## macOS 27, Apple M1

| | up, 1 | up, 4 | down, 1 | down, 4 | latency µs | connections/s |
|---|---|---|---|---|---|---|
| **vz, netd by itself** | **83.3** | **71.9** | **63.9** | **54.7** | **77** | **4836** |
| **vz, netd in the program** | **93.3** | **67.9** | **73.6** | **56.2** | **91** | **4547** |
| vz, Apple's NAT | 92.7 | 70.9 | 32.6 | 29.2 | 58 | 3448 |
| vz, gvproxy, MTU 65520 | 23.3 | 23.4 | 9.5 | 11.2 | 110 | 46 |
| vz, gvproxy (default MTU) | 3.9 | 4.0 | 1.6 | 1.4 | 108 | 45 |
| **vz's own network card, netd** `--net-dgram`, MTU 65535 | **26.5** | **31.3** | **19.0** | **20.4** | **76** | **4486** |
| **QEMU, netd** | **34.4** | **24.8** | **23.6** | **19.7** | **72** | **4736** |
| QEMU, gvproxy, MTU 65520 | 16.8 | 16.6 | 3.5 | 3.7 | 99 | 45 |
| QEMU, gvproxy (default MTU) | 3.4 | 3.4 | 3.0 | 2.5 | 99 | 45 |
| QEMU, slirp (default) | 2.9 | 2.9 | 8.0 | 13.9 | 72 | 2501 |
| _host's loopback, no VM_ | _109.3_ | _84.1_ | _116.3_ | _81.7_ | _18_ | _12711_ |

With netd and vz's own network card (`--net-dgram`), as macOS guests need it:

| | MTU | up, 1 | up, 4 | down, 1 | down, 4 |
|---|---|---|---|---|---|
| macOS 27 guest, Go with vz | 65535 | 24 | 25 | 21 | 23 |
| macOS 27 guest, vfkit 0.6.4 | 1500 | 6.5 | 5.8 | 7.7 | 6.7 |
| Linux guest, vfkit 0.6.4 | 1500 | 10 | 9.4 | 13 | 11 |

| VM to VM, 1 connection | |
|---|---|
| **vz, netd by itself** | **62 to 68** |
| **vz, netd in the program** | **54 to 62** |
| **QEMU, netd** | **19** |

On the M1, netd by itself has 86 % of the loopback for 4 uploads, and 67 % for 4
downloads. Single uploads vary between 83 and 94 Gbit/s from run to run.

In single runs on the Mac, one IPv6 connection had 82 to 108 % of the speed of IPv4.

### Processor time

Seconds of processor time per GB, of the whole computer without what it uses when idle. In
brackets: the network's own program. Lower is better.

| | up, 1 | up, 4 | down, 1 | down, 4 | idle: processor | idle: wakeups/s | idle: memory |
|---|---|---|---|---|---|---|---|
| **vz, netd by itself** | **0.38** (0.09) | **0.66** (0.19) | **0.50** (0.10) | **0.61** (0.13) | **0.000 %** | **0** | **11 to 28 MB** |
| vz, Apple's NAT | 0.22 | 0.38 | 0.60 | 0.95 | | | |
| vz, gvproxy, MTU 65520 | 1.56 (0.70) | 1.95 (0.91) | 3.75 (2.08) | 3.82 (2.29) | 0.016 % | 2.9 | 34 MB |
| vz, gvproxy (default MTU) | 8.30 (5.51) | 9.06 (6.07) | 16.07 (8.61) | 22.44 (13.66) | 0.016 % | 4.5 | 35 MB |
| **QEMU, netd** | **0.96** (0.33) | **1.32** (0.53) | **1.30** (0.42) | **1.58** (0.47) | **0.005 %** | **1.1** | **46 MB** |
| QEMU, gvproxy, MTU 65520 | 2.54 (1.40) | 2.84 (1.60) | 6.85 (3.71) | 6.79 (3.64) | 0.016 % | 3.7 | 32 MB |
| QEMU, gvproxy (default MTU) | 9.94 (5.81) | 9.97 (5.89) | 9.67 (5.27) | 13.85 (7.84) | 0.014 % | 2.9 | 39 MB |
| QEMU, slirp (default) | 7.75 | 7.67 | 1.94 | 1.45 | | | |

* *Idle* is a VM with 20 open connections that nobody uses. Apple's NAT works in the kernel and
  slirp in QEMU, so they have no program of their own to measure.
* To measure it: `python3 bench/compare_mac.py --cpu`, with nothing else running.

## Lima, Apple M1

Two Ubuntu VMs with 2 CPUs and 2 GB each, Lima `ce60afa` with
[the patch](lima-user-v2.patch), iperf3 for 4 seconds, median of 3 runs. Each network ran by
itself.

| vz | MTU | up, 1 | up, 4 | down, 1 | down, 4 | VM to VM, 1 | VM to VM, 4 | ping host µs | ping VM µs |
|---|---|---|---|---|---|---|---|---|---|
| **netd** | 65520 | **88.3** | **73.4** | **62.9** | **55.8** | **69.7** | **64.0** | **448** | **903** |
| **netd** | 1500 | **89.2** | **74.9** | **64.6** | **57.1** | **69.9** | **66.1** | **403** | **915** |
| `vzNAT` | 1500 | 90.1 | 72.9 | 31.7 | 35.7 | | | 423 | |
| `user-v2` | 1500 | 3.5 | 3.3 | 3.1 | 2.9 | 3.7 | 3.6 | 407 | 591 |
| vmnet | 1500 | 1.0 | 1.0 | 1.3 | 1.3 | 1.2 | 1.1 | 599 | 735 |

| QEMU | MTU | up, 1 | up, 4 | down, 1 | down, 4 | VM to VM, 1 | VM to VM, 4 | ping VM µs |
|---|---|---|---|---|---|---|---|---|
| **netd** | 65520 | **31.6** | **27.7** | **23.4** | **20.1** | **18.4** | **17.1** | **804** |
| **netd** | 1500 | **5.7** | **5.5** | **2.1** | **2.1** | **2.0** | **2.0** | **762** |
| `user-v2` | 1500 | 3.0 | 3.0 | 2.5 | 2.0 | 2.1 | 2.1 | 739 |
| vmnet | 1500 | 1.4 | 1.4 | 1.8 | 1.6 | 1.4 | 1.4 | 707 |

* With vz the MTU makes no difference to netd: guests hand over up to 64 KB at once either way.
  A QEMU socket on macOS carries single packets, so there the MTU decides.
* VMs with `vzNAT` cannot reach each other.
* Pings vary between runs: with netd 661 to 915 µs between VMs. More under Latency below.
* vmnet is `socket_vmnet` 1.2.2 without root, connected with Lima's `socket:` setting.

### Latency

Round trips in µs with vz: medians of 4 (netd) and 2 (`user-v2`) runs of ping, and of 3 runs
of the rest. TCP sends 100 bytes and waits for them to come back.

| | netd, VM to VM | `user-v2`, VM to VM | netd, VM to Mac | `user-v2`, VM to Mac |
|---|---|---|---|---|
| **ping while iperf3 runs between the VMs** | **325** | 6777 | | |
| TCP, one after another | 138 | **119** | 248 | 249 |
| TCP, every 10 ms | 1385 | **857** | 2067 | 1936 |
| ping, every 2 ms | 171 | **91** | 89 | **47** |
| ping, every 10 ms | 902 | **617** | 595 | **362** |
| ping, every 200 ms | 1357 | **764** | 791 | **536** |

* Idle, `user-v2` is faster; with traffic, netd is 20 times as fast, as nothing queues up.
* Why netd is slower when idle: vz hands the packets of a custom device to the program that
  started the VM, which hands them to netd, and the same on the way back. `user-v2` gets them
  from the VM's process directly. An idle Mac needs longer for each of these wakeups.
* Of the 900 µs at a ping every 10 ms, about 550 pass in the two guests and in vz on the way to
  and from them, 150 in waking and running netd, and 80 in vz's interrupts to the guests. netd's
  part in the VM's program takes 1 to 14 µs a step. Timestamps on each step, one run.
* Tried without effect: faster cores for that part, and 500 instead of 50 µs of waiting awake.

### The Mac's loopback

Without any VM traffic, Gbit/s, while such a network exists:

| | up, 1 | up, 4 | down, 1 | down, 4 |
|---|---|---|---|---|
| neither | 109 | 85 | 117 | 82 |
| a VM with `vzNAT` | 62 | 30 | 63 | 30 |
| `socket_vmnet` | 61 | 29 | 63 | 30 |

## Linux, KVM

One computer with an AMD EPYC 9V45, medians of five rounds in which all took turns.

| | up, 1 | up, 4 | down, 1 | down, 4 | latency µs | connections/s |
|---|---|---|---|---|---|---|
| **QEMU, netd** `--vhost-user-net` | **47.8** | **59.9** | **46.3** | **62.0** | **28** | **8791** |
| **QEMU, netd** `--net-stream` | **24.8** | **24.4** | **21.2** | **22.1** | **90** | **3550** |
| QEMU, tap + vhost-net (needs root) | 62.1 | 36.9 | 56.1 | 55.3 | 43 | 6827 |
| QEMU, passt, vhost-user | 6.0 | 23.4 | 49.3 | 51.5 | 57 | 4692 |
| QEMU, passt | 23.2 | 25.0 | 19.1 | 19.1 | 78 | 3635 |
| QEMU, gvproxy, MTU 65520 | 11.1 | 11.2 | 5.1 | 5.6 | 114 | 45 |
| QEMU, gvproxy (default MTU) | 2.9 | 2.9 | 1.6 | 2.0 | 109 | 45 |
| QEMU, slirp (default) | 1.4 | 1.3 | 7.9 | 12.1 | 59 | 2829 |
| _host's loopback, no VM_ | _44.5_ | _141.0_ | _43.6_ | _146.0_ | _21_ | _12440_ |

* With one connection, tap + vhost-net is faster than netd. From host to VM, passt with vhost-user
  is level with netd: 44 to 51 in these rounds, and netd 40 to 51. In another run on this processor
  netd had 49 and passt 45. With 4 connections, in latency and in new connections netd is ahead.
* passt's uploads vary a lot: 5.6 to 14.7 with vhost-user and 7.7 to 23.6 without, for one connection.

One connection from host to VM on other processors, medians of five rounds in Gbit/s:

| | netd | passt, vhost-user |
|---|---|---|
| AMD EPYC 9V74 | 37.8 | 34.0 |
| AMD EPYC 7763 | 27.0 | 26.6 |
| Intel Xeon 6973P-C | 45.2 | 35.0 |

Other processors, in earlier runs, as a share of the loopback of the same computer:

| netd | up, 1 | down, 1 | up, 4 | down, 4 |
|---|---|---|---|---|
| AMD EPYC 9V45, 9V74 | 100 to 110 % | 94 to 126 % | 40 to 49 % | 37 to 44 % |
| Intel Xeon 6975P-C | 68 to 83 % | 87 to 90 % | 35 % | 31 % |
| Intel Xeon 8573C, 8370C | 73 to 77 % | 90 to 93 % | 34 % | 27 % |
| Intel Xeon 6973P-C | 60 to 75 % | 78 to 94 % | 31 % | 27 % |
| AMD EPYC 7763, with [`-cpu` flags](setup.md#3-qemu-on-linux) | 65 to 81 % | 73 to 88 % | 44 % | 43 % |
| AMD EPYC 7763, plain `-cpu host` | 37 to 53 % | 72 to 84 % | 43 % | 43 % |

| tap + vhost-net, in the same runs | up, 1 | down, 1 | up, 4 | down, 4 |
|---|---|---|---|---|
| AMD EPYC 9V74 | 96 to 127 % | 118 % | 26 % | 34 % |
| Intel Xeon 6973P-C | 74 % | 66 % | 22 % | 20 % |
| AMD EPYC 7763, with `-cpu` flags | 79 to 94 % | 28 to 36 % | 31 % | 34 % |

With 4 connections, a large part of the gap is copying: these computers have two cores with
two threads each, and data for a VM is copied three times instead of twice. The
copies alone, measured without a VM or a network card, reach 51 to 75 %
of the loopback with 4 connections, and 86 to 157 % with one.

Guests whose kernel clears all memory that it allocates, as Ubuntu's does, spend more
time on that than on copying. With `init_on_alloc=0` on the guest's command line,
which gives up that protection, one connection on a Xeon 6973P-C went from 60 to 72 %
up and from 78 to 95 % down.

## How this was measured

* VMs with 2 CPUs. macOS: medians of three rounds with `bench/compare_mac.py`;
  VM to VM: single runs of `bench/vmtest/vz.sh`. Readings:
  [`macos-m1.json`](../bench/baseline/macos-m1.json).
* Linux: `bench.yml` on GitHub's 4-CPU runners, whose processors differ from run to run. Readings:
  [`linux-kvm.json`](../bench/baseline/linux-kvm.json).
* gvproxy is [gvisor-tap-vsock](https://github.com/containers/gvisor-tap-vsock)
  0.9.1. Its connection test stalls for about a minute.
