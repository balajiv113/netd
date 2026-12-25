# Working on netd

```sh
cargo test -p netd                 # needs no VM
bench/vmtest/netvm.sh              # two VMs, on Linux
bench/vmtest/vz.sh                 # two VMs, on macOS
bench/compare_linux.py             # speed against other networks
bench/compare_mac.py
go/build.sh                        # after changes to netd: renews what the Go library brings along
```

The scripts say at their top what they need. How the code is laid out: [design.md](design.md).
