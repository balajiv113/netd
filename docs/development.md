# Working on netd

```sh
cargo clippy --all-targets -- -D warnings
cargo test -p netd                 # needs no VM
(cd go && go vet . && go test .)   # with KERNEL and INITRD also with a VM of QEMU
bench/vmtest/netvm.sh              # two VMs, on Linux
bench/vmtest/vz.sh                 # two VMs, on macOS
bench/compare_linux.py             # speed against other networks
bench/compare_mac.py
go/build.sh                        # after changes to netd: renews what the Go library brings along
```

The scripts say at their top what they need. The Rust code is formatted by hand, not with `cargo fmt`. How the code is laid out: [design.md](design.md).
