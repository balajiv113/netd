# Controlling a running netd

Everything below is possible while VMs run, in five ways that do the same:

| From | How |
|---|---|
| a shell | `netd COMMAND`, with `--control PATH` or `$NETD_CONTROL` |
| any language, netd as its own process | JSON lines on the socket of `netd --control PATH` |
| any language, netd in the program | `netd_call` of [`netd.h`](../crates/netd/include/netd.h), with the same JSON |
| Go | the package [`go`](../go/netd.go) |
| Rust | `netd::Network` |

```sh
netd --control /tmp/netd.sock &
export NETD_CONTROL=/tmp/netd.sock

netd vm add web --path /tmp/web.sock --mac 52:54:00:00:00:01
netd forward add 127.0.0.1:8080 web:80
netd forward add 127.0.0.1:8053/udp web:53
netd wait web:80
netd vm list
```

`netd info --help` lists all commands.

## The socket

A request is a JSON object on one line. The answer is one line too, either
`{"ok": RESULT}` or `{"error": "what is wrong"}`. Answers come in the order of the
requests; for something that takes time, such as `wait_port`, use a connection of
its own. Only the user who started netd can use the socket.

A program that starts netd for itself needs no name for the socket: it keeps one
end of a socket pair, and has netd inherit the other with `--control-fd FD`. netd
ends when that connection does. `control` gives more connections.

```sh
$ netd call '{"cmd": "forward_add", "host": "127.0.0.1:0", "vm": "web", "port": 80}'
{"ok":{"host":"127.0.0.1:53967","port":80,"vm":"web"}}
```

| `cmd` | Fields | Result |
|---|---|---|
| `info` | | `version`, `protocol`, `pid`, `subnet`, `gateway`, `dns`, `mtu`, and with IPv6 `subnet6`, `gateway6`, `dns6`; `cpu_flags` if QEMU's `-cpu host` needs an addition for full speed on this computer |
| `control` | | null, and a descriptor: another connection for requests |
| `vm_add` | `name`, `mac`, `ip`, `link`, `path`, `once`, `rules`, all optional | the VM |
| `vm_remove` | `vm` | null |
| `vm_list` | | a list of VMs: `name`, `ip`, `mac`, `link`, `path`, `connected`, and `ip6` once the VM uses an IPv6 address |
| `forward_add` | `proto`, `host`, `vm`, `port` | the same |
| `forward_remove` | `proto`, `host` | null |
| `forward_list` | | a list of forwards |
| `dns_add` | `name`, `ip` | null |
| `dns_remove` | `name` | null |
| `dns_list` | | an object of names and addresses |
| `rules_set` | `vm`, `rules` | null |
| `rules_list` | `vm` | a list of rules |
| `dial` | `vm`, `port`, `timeout_ms` | null, and a descriptor |
| `wait_port` | `vm`, `port`, `timeout_ms` | null |

* `vm` is a VM's name, or one of its IP addresses. With its IPv6 address, forwards,
  `dial` and `wait_port` reach the VM over IPv6. By name that is only so if it refuses over IPv4; forwards
  to IPv6 have `"ip6": true` in results. Without `vm`, forwards, `dial` and `wait_port`
  take the first VM, and `rules_set` and `rules_list` mean the network's own rules.
* `rules` is a list like `["allow host:8080", "deny all"]`, as in [network.md](network.md#rules-what-vms-may-reach).
  An empty one allows everything.
* `host` is an address of the host like `127.0.0.1:8080`. With port 0 the host
  picks one, and the result has it.
* `proto` is `tcp`, also if it is missing, or `udp`. Results have it for UDP only.
* `ip` of `dns_add` can be an IPv6 address.
* `timeout_ms` is 10000 by default. `wait_port` also waits for a VM that has not
  been added yet.
* `protocol` is 1. It changes only if existing requests change. Unknown commands
  and fields are errors.

## Adding a VM

`link` is how the hypervisor hands over packets:

| `link` | For | Default on |
|---|---|---|
| `vhost-user` | QEMU on Linux | Linux |
| `dgram` | QEMU, vfkit and vz on macOS | macOS |
| `stream` | QEMU's `-netdev stream`, any system | |
| `vz` | netd's own device for Apple's Virtualization framework, macOS 27 | |

The connection is one of these:

* **`path`**: netd makes a socket there. The VM stays until it is removed, and
  its hypervisor can stop and connect again, also right away: a connection waits
  until netd is done with the last one. With `"once": true` the VM is removed
  when its hypervisor leaves.
* **A descriptor** (`SCM_RIGHTS` with the request, or `fd` of `netd_call`): one end
  of a socket pair whose other end the hypervisor gets. The VM is removed when the
  hypervisor ends. QEMU cannot use it for `vhost-user`.

`netd vm exec` starts a command with whichever is right for the link.

A VM with a `mac` gets the same IP address when it comes back. `netd --leases FILE`
keeps the addresses when netd itself starts again.

`dial` connects to a TCP port of a VM without opening a port on the host. The
connection comes as a descriptor with the answer. Send an empty line when you
have it: netd keeps its own copy open until then, or for a second. `netd connect` does this for
standard input and output:

```sh
ssh -o ProxyCommand='netd connect web:22' user@web
```
