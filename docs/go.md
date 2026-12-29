# The Go library

**[All functions, options and examples are on pkg.go.dev](https://pkg.go.dev/github.com/balajiv113/netd/go).** This page is the short form.

Needs Go 1.26. The netd program is part of it, so there is nothing else to install.

| `n.AddVM(netd.VM{Hypervisor: ...})` | returns | which goes to |
|---|---|---|
| `netd.QEMU` | `vm.Args`, a `[]string` | QEMU's command line |
| `netd.VZ` | `vm.Device` | `vz.WithCustomVirtioDevices` |
| none | `vm.Path` | a hypervisor that connects to a socket |

`vm.Name`, `vm.IP` and `vm.MAC` are there for all of them. Then:

```go
host, err := n.Forward("127.0.0.1:8080", "web", 80)      // a TCP port of the host leads to the VM
host, err = n.ForwardUDP("127.0.0.1:8053", "web", 53)    // the same for UDP
err = n.AddName("db.internal", vm.IP)                    // a name that all VMs can look up
err = n.SetVMRules("web", "allow dns", "allow all:443", "deny all")   // what the VM may reach
err = n.WaitPort(ctx, "web", 22)                         // until the VM accepts connections
conn, err := n.Dial(ctx, "web", 22)                      // connect without a port on the host
err = n.RemoveVM("web")
```

* A VM can be stopped and started again with the same `Args` or `Device`. It stays in
  the network until `RemoveVM`.
* `netd.Connect("/tmp/netd.sock")` instead of `netd.Spawn` uses a netd that was started
  with `--control`, and so shares one network between programs.
* `CGO_ENABLED=0` works, without `netd.VZ`: vz itself needs cgo on macOS.
* If your program has the hardened runtime, sign the library that
  `go/build.sh --vz OUT` makes with your team, and set `netd.VZLibrary` to its path.

More in network.md: [rules](network.md#rules-what-vms-may-reach), [forwards over IPv6](network.md#forwards-from-the-host-to-a-vm).
