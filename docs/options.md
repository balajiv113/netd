# All options and commands

Everything that the `netd` program takes, with its default and the same in Go. For a start see
[the netd command](command.md); the Go package is documented at
[pkg.go.dev](https://pkg.go.dev/github.com/balajiv113/netd/go). `netd --help` has the short form.

* [The network](#the-network): `netd [run] OPTIONS`
* [Commands for a running network](#commands-for-a-running-network): `netd COMMAND`

## The network

`netd OPTIONS` runs until it is stopped, and is the network for all of its VMs. It needs a way to get VMs: `--control`,
`--control-fd`, or one of `--vhost-user-net`, `--net-stream`, `--net-dgram` and `--net-vz`. All others are
optional. Options marked with + can be given more than once.

### Addresses

| Option | Default | What it does | In Go |
|---|---|---|---|
| `--subnet CIDR` | `192.168.5.0/24` | The IPv4 network of the VMs, /8 to /27. Address 2 is the host, 3 the DNS server, and VMs get 15 and up | `Options.Subnet` |
| `--subnet6 CIDR` or `none` | `fd6e:6574:6400::/64` | Their IPv6 network, always a /64, or no IPv6. VMs have the last digits of their IPv4 address: .15 is ::15 | `Options.Subnet6` |
| `--leases FILE` | none: addresses are only remembered while netd runs | Keeps the addresses of VMs that are added with a MAC address, so that they get the same ones after netd was restarted. With `--control`, rules that were changed with `netd rule set` are kept in `FILE.rules`. Each network needs its own file | `Options.Leases`, for addresses |
| `--mtu BYTES` | `65520` | The largest packet that VMs are told to use over DHCP, 1280 to 65520. Large ones are faster; some network cards need 1500 | `Options.MTU` |

More: [addresses](network.md#addresses), [when a VM gets the same one again](network.md#when-a-vm-gets-the-same-address-again).

```sh
netd --control /tmp/netd.sock --subnet 10.10.0.0/24 --subnet6 none --leases ~/.my-vms.json --mtu 1500
```

### DNS

| Option | Default | What it does | In Go |
|---|---|---|---|
| `--dns ADDR:PORT` | what the host itself uses, with its VPN and `/etc/hosts` | The nameserver for all names that netd does not know itself | `Options.Resolver` |
| `--dns-name NAME=IP` + | none | A name that all VMs can look up, IPv4 or IPv6. `*.NAME` is for all names below that have no address of their own | `n.AddName` |

More: [DNS](network.md#dns).

```sh
netd --control /tmp/netd.sock --dns 1.1.1.1:53 --dns-name db.internal=192.168.5.16 --dns-name '*.apps.test=192.168.5.16'
```

### What VMs may reach

| Option | Default | What it does | In Go |
|---|---|---|---|
| `--rule RULE` + | none: everything is allowed | What VMs may open connections to beyond their network. The first rule that fits decides. [All forms](network.md#rules-what-vms-may-reach) | `Options.Rules` |
| `--host-access on` or `off` | `on` | Whether VMs reach servers on the host's loopback, 127.0.0.1 and ::1. For all addresses of the host, use the rule `deny host` | `Options.NoHostAccess` |
| `--host-alias IP` + | none | One more address at which VMs reach the host's loopback | `Options.HostAliases` |

```sh
netd --control /tmp/netd.sock --rule 'allow host:8080' --rule 'deny host' --rule 'deny 10.0.0.0/8'
```

### Control

| Option | Default | What it does | In Go |
|---|---|---|---|
| `--control PATH` | none | Makes a Unix socket, for the [commands](#commands-for-a-running-network), `netd.Connect` and [other programs](control.md). Only the user who started netd can use it. The path has at most 103 bytes | `Options.Control` |
| `--control-fd FD` | none | Takes requests on a socket that netd inherits as descriptor FD, 3 or higher, and ends with that connection. For programs that start netd for themselves | `netd.Spawn` does so |

### VMs from the start

With `--control`, VMs can be added at any time. These are for VMs whose socket is there as soon as netd is, and
[stays the same](setup.md#if-netd-is-to-be-restarted-under-running-vms) when netd is restarted. They are called
`vm1`, `vm2` and so on, and get the addresses 15, 16 and so on.

| Option | On | For |
|---|---|---|
| `--vhost-user-net PATH` + | Linux | QEMU with shared memory, the fastest there. Up to 8 queue pairs |
| `--net-stream PATH` + | any | QEMU's `-netdev stream`, and others that send frames over a stream socket |
| `--net-dgram PATH` + | macOS | vfkit, krunkit and `VZFileHandleNetworkDeviceAttachment`: a frame per datagram |
| `--net-vz PATH` + | macOS 27 | vz with netd's own device, which the Go library makes |
| `--forward ADDR[/udp]=[IP:]PORT` + | any | A port of the host that leads to a port of the VM at IP, by default the first VM. An IPv6 address needs brackets |

```sh
netd --net-stream /tmp/web.sock --net-stream /tmp/db.sock \
  --forward 127.0.0.1:8080=80 --forward 127.0.0.1:8053/udp=192.168.5.16:53
```

What to give the hypervisor: [setup](setup.md).

### Others

| Option | Default | What it does |
|---|---|---|
| `--busy-poll-us US` | `50` | How many microseconds netd keeps looking for more packets of a busy connection before it sleeps. 0 saves processor time and is slower |
| `--run PATH -- COMMAND...` | | Has to come first, and starts no network: runs COMMAND, a hypervisor, connected to the `--net-stream` or `--net-dgram` socket PATH of a running netd, through a descriptor that replaces `{fd}` in COMMAND. `netd vm exec` does the same without a PATH |
| `-h`, `--help` | | Shows all options and commands |
| `-V`, `--version` | | Shows the version |

## Commands for a running network

All of them take `--control PATH`, the socket that the network was started with. Without it they use `$NETD_CONTROL`.

A VM is given by its name, or by its IPv4 or IPv6 address. Where it is optional, the default is the first VM. An IPv6 address
needs brackets before a port: `[fd6e:6574:6400::15]:80`. If something is wrong, commands say so and end with a code other than 0.

### `netd info`

Shows the addresses of the network, its MTU, netd's version and process, and `cpu_flags` if QEMU needs more than
`-cpu host` for full speed on this computer. Go: `n.Info()`.

### `netd vm list`

Shows a line for each VM: name, IPv4 address, MAC address, link, `connected` or `waiting`, socket, and IPv6 address. `-`
is for what is not known. Go: `n.VMs()`.

### `netd vm add NAME --path PATH`

Adds a VM, and makes a socket for its hypervisor. The VM stays until it is removed, also while its hypervisor is
stopped. Go: `n.AddVM`.

| Option | Default | What it does | In Go |
|---|---|---|---|
| `NAME` | has to be given | Unique, without spaces and colons. Other VMs find it as NAME and NAME.internal | `VM.Name` |
| `--path PATH` | has to be given | The socket, with at most 103 bytes | `VM.Path` |
| `--link LINK` | `vhost-user` on Linux, `dgram` on macOS | How the hypervisor hands over packets: `vhost-user`, `stream`, `dgram` or `vz`. [Which one](control.md#adding-a-vm) | `VM.Link` |
| `--mac MAC` | the one that the VM uses | Its MAC address. A VM that comes back with it gets the same IP address | `VM.MAC` |
| `--ip IP` | the one it had before, or the next free one | Its IPv4 address, from address 4 of the network on | `VM.IP` |
| `--rule RULE` + | none | What this VM may reach. Goes before the rules of the network | `VM.Rules` |

```sh
netd vm add db --path /tmp/db.sock --link dgram --mac 52:54:00:00:00:02 --ip 192.168.5.20 --rule 'deny host'
```

### `netd vm exec NAME -- COMMAND...`

Adds a VM, and starts COMMAND, its hypervisor, with the VM's connection. That takes the place of `{fd}` in COMMAND, or of `{path}`
with the link `vhost-user`. The VM is removed when COMMAND ends. It takes the options of `vm add` without `--path`. Give it `--mac`
if the VM is to get the same address the next time.

```sh
netd vm exec web --mac 52:54:00:00:00:01 -- qemu-system-aarch64 ... \
  -netdev dgram,id=n0,local.type=fd,local.str={fd} -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01
```

### `netd vm remove VM`

Removes a VM and its forwards, and ends its connections. Its hypervisor goes on without a network. Go: `n.RemoveVM`.

### `netd forward add ADDR:PORT[/udp] [VM:]PORT`

Makes a port of the host lead to a port of a VM, and shows it. The first address is the host's: `127.0.0.1` and `[::1]` are for this
computer only, `0.0.0.0` and `[::]` for the whole network. With port 0 the host picks one. `/udp` is for UDP, otherwise it is TCP.
[More about forwards](network.md#forwards-from-the-host-to-a-vm). Go: `n.Forward`, `n.ForwardUDP`.

```sh
netd forward add 127.0.0.1:8080 web:80
netd forward add 127.0.0.1:8053/udp web:53
netd forward add '[::1]:8080' '[fd6e:6574:6400::15]:80'
```

### `netd forward list`, `netd forward remove ADDR:PORT[/udp]`

Shows all forwards, or ends one, given by its address on the host. Connections that were made stay. Go: `n.Forwards()`,
`n.Unforward`, `n.UnforwardUDP`.

### `netd dns add NAME IP`, `netd dns list`, `netd dns remove NAME`

Gives a name an address for all VMs, in place of the one it had, shows these names, or removes one. `*.NAME` is for all
names below. Names of VMs need no entry. Go: `n.AddName`, `n.Names()`, `n.RemoveName`.

### `netd rule set [RULE]... [--vm VM]`, `netd rule list [--vm VM]`

Replaces all rules of the network, or of one VM, or shows them. `rule set` without a rule removes them all. New rules are for what VMs open from
then on. [All forms](network.md#rules-what-vms-may-reach). Go: `n.SetRules`, `n.SetVMRules`.

```sh
netd rule set 'deny 10.0.0.0/8'
netd rule set --vm agent 'allow dns' 'allow all:443' 'deny all'
```

### `netd wait [VM:]PORT [--timeout SECONDS]`

Waits until a VM accepts TCP connections to a port, by default for up to 60 seconds. The VM may be added in that time too. Go: `n.WaitPort`.

### `netd connect [VM:]PORT [--timeout SECONDS]`

Connects standard input and output to a TCP port of a VM, without a port on the host. It tries for up to 10 seconds by default. Go: `n.Dial`.

```sh
ssh -o ProxyCommand='netd connect web:22' user@web
```

### `netd call JSON`

Sends a request as [other programs](control.md#the-socket) do, and prints the answer.

```sh
netd call '{"cmd": "vm_list"}'
```
