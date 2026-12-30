# Private parts

netd uses released QEMU, macOS and [vz](https://github.com/Code-Hex/vz) as they
are. In three places it relies on something that their authors do not promise, all of
them for guests of Apple's Virtualization framework. They are marked `PRIVATE` in the code:

```sh
git grep -n PRIVATE
```

| Where | What it relies on | If that changes | To try that |
|---|---|---|---|
| [`vm/vz/guest.rs`](../crates/netd/src/vm/vz/guest.rs) | The framework offers packed queues; `nextElement` reads a descriptor from the guest's memory only when it gets to it, and returning an element writes its first descriptor | Packets go through the framework's public functions, as below, and the program prints why. If that happens while the guest runs, its open connections are lost | `NETD_VZ_SEARCH=0` |
| [`vm/vz/memory.rs`](../crates/netd/src/vm/vz/memory.rs) | The addresses at which the framework puts the guest's memory | Packets are copied through memory shared with netd | |
| [`go/vz_darwin.go`](../go/vz_darwin.go) | The names of private fields of the Go package vz, to get at the Objective-C object of a device | The Go package uses vz's public functions, at half the speed or more | `NETD_VZ_NATIVE=0` |

QEMU, on any system, and guests on `--net-dgram` need none of this.

## Without the search

`NETD_VZ_SEARCH=0`, set for the program that has the VM, keeps to Apple's public functions for the packets. The guest
then gets large receive buffers, which need far fewer calls. On an M1, in Gbit/s:

| | up, 1 | up, 4 | down, 1 | down, 4 | VM to VM |
|---|---|---|---|---|---|
| Default | 88 | 74 | 60 | 53 | 66 |
| `NETD_VZ_SEARCH=0` | 68 | 60 | 49 | 44 | 43 |
| The search has failed | 71 | 67 | 4 | 13 | 3 |

The kind of buffers is settled when the guest starts, so a search that fails leaves it with small ones. If a new macOS
does that, set `NETD_VZ_SEARCH=0`. `NETD_VZ_SEARCH=break` makes the search fail after a while, to test this.

## After an update of macOS or vz

```sh
KERNEL=Image INITRD=initrd.gz LINK=spawn bench/vmtest/vz.sh
```

This boots two guests and tests their network. Speeds as in
[benchmarks.md](benchmarks.md) mean that the fast way is still in use: without it,
downloads (`down1`) are much slower.
