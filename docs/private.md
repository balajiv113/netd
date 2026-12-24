# Private parts

netd uses released QEMU, macOS and [vz](https://github.com/Code-Hex/vz) as they
are. In three places it relies on something that their authors do not promise, all of
them for guests of Apple's Virtualization framework. They are marked `PRIVATE` in the code:

```sh
git grep -n PRIVATE
```

| Where | What it relies on | If that changes | To try that |
|---|---|---|---|
| [`vm/vz/guest.rs`](../crates/netd/src/vm/vz/guest.rs) | The framework offers packed queues; `nextElement` reads a descriptor from the guest's memory only when it gets to it, and returning an element writes its first descriptor | Queues that are not found, or not packed: packets go through the framework's functions, slower. If the framework no longer follows, the guest gets no network until it restarts, and the program prints why | `NETD_VZ_SEARCH=0` |
| [`vm/vz/memory.rs`](../crates/netd/src/vm/vz/memory.rs) | The addresses at which the framework puts the guest's memory | Packets are copied through memory shared with netd | |
| [`go/vz_darwin.go`](../go/vz_darwin.go) | The names of private fields of the Go package vz, to get at the Objective-C object of a device | The Go package uses vz's public functions, at half the speed or more | `NETD_VZ_NATIVE=0` |

QEMU, on any system, and guests on `--net-dgram` need none of this.

## After an update of macOS or vz

```sh
KERNEL=Image INITRD=initrd.gz LINK=spawn bench/vmtest/vz.sh
```

This boots two guests and tests their network. Speeds as in
[benchmarks.md](benchmarks.md) mean that the fast way is still in use: without it,
downloads (`down1`) are much slower.
