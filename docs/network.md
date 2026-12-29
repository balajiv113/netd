# Addresses, forwards and DNS

## Addresses

Every VM gets an IPv4 and an IPv6 address with the same last digits. Other VMs, and
forwards from the host, reach it at both.

| | IPv4 | IPv6 |
|---|---|---|
| network | 192.168.5.0/24 | fd6e:6574:6400::/64 |
| the host | 192.168.5.2 | fd6e:6574:6400::2 |
| DNS | 192.168.5.3 | fd6e:6574:6400::3 |
| VM 1, 2, 3, ... in the order in which they are added | 192.168.5.15, .16, .17, ... | fd6e:6574:6400::15, ::16, ::17, ... |
| how the VM gets it | DHCP | DHCPv6, announced by router advertisements |

* A VM without a DHCPv6 client makes up its own IPv6 address in the same network, and
  that works just as well. `netd vm list`, or `IP6` in what `n.VMs()` returns, has the one
  that a VM really uses, as soon as its network is up.
* `--subnet` and `--subnet6` pick other networks; `--subnet6 none` does without IPv6.
* VMs are told to use packets of up to 65520 bytes, which is faster. `--mtu 1500` is for network cards that cannot take that; see [other hypervisors](setup.md).
* A VM may also set its addresses itself, without DHCP: add it with `--ip`, and give it that IPv4
  address, 192.168.5.2 as the gateway and 192.168.5.3 as the DNS server.
* In Go: `Subnet`, `Subnet6`, `Leases` and `MTU` of `netd.Options`.

### When a VM gets the same address again

| What happens | Same addresses? |
|---|---|
| the VM stops and starts, or its hypervisor crashes | yes, as long as it was not removed from the network |
| it is removed and added again, as `netd vm exec` does each time | yes, if it is added with the same MAC address |
| netd itself starts again | yes, with the same MAC address and `--leases FILE` |

`--leases FILE` (`Leases` in Go) is a JSON file with the IPv4 and MAC address of each VM. IPv6
needs no entry of its own, as that address follows from the IPv4 one. Without the file,
netd remembers them only while it runs. One file is for
one network with all its VMs: a second netd needs another. A program can also do without it, and give each VM its
address and rules itself. To pick an address yourself, use `--ip` of
`netd vm add` and `netd vm exec`, or `IP` in Go.

## Who reaches whom

| From | To | TCP | UDP | ping | IPv4 | IPv6 |
|---|---|---|---|---|---|---|
| VM | another VM, at its address | ✓ | ✓ | ✓ | ✓ | ✓ |
| VM | the host's 127.0.0.1 and ::1, at 192.168.5.2 and fd6e:6574:6400::2 | ✓ | ✓ | ✓ ¹ | ✓ | ✓ |
| VM | the internet and the host's network | ✓ | ✓ | ✓ | ✓ | if the host has it |
| host | VM, through a [forward](#forwards-from-the-host-to-a-vm) | ✓ | ✓ | | ✓ | ✓ |

¹ netd answers itself. Nothing has to be set up for the first three. VMs talk to each other
directly, without the host's network in between:

```sh
curl http://192.168.5.16/                  # in VM 1, to VM 2
curl http://[fd6e:6574:6400::16]/          # the same over IPv6
```

### Rules: what VMs may reach

Without rules a VM reaches everything that the host does. Rules limit that, for all VMs or for one, from
outside the VMs:

```sh
netd --rule 'deny 10.0.0.0/8' --rule 'deny fd00::/8' ...                    # keep all VMs out of the office network
netd vm exec agent --rule 'allow dns' --rule 'allow all:443' --rule 'deny all' -- ...    # one VM: only HTTPS
netd rule set --vm agent 'allow 203.0.113.7:443/tcp' 'deny all'             # replace its rules while it runs
netd rule list --vm agent
```

In Go: `Rules` of `netd.Options` and `netd.VM`, `n.SetRules(...)` and `n.SetVMRules("agent", ...)`.

| A rule is `allow` or `deny`, and | |
|---|---|
| `all` | everything, also the host and DNS |
| `host` | this computer: 192.168.5.2, and its addresses in other networks |
| `dns` | names that netd has to ask the host for; its [own names](#dns) are always answered |
| `10.0.0.0/8`, `10.1.2.3`, `fd00::/8` | addresses |
| any of them with `:443`, `:8000-8080`, `:53/udp`, `:443/tcp` | only these ports; without a protocol, TCP and UDP. IPv6 needs brackets: `[fd00::/8]:443` |

* The first rule that fits decides: those of the VM, then those of the network. If none fits, it is allowed.
* A denied TCP connection is refused at once, a DNS query too; other UDP packets and pings get no answer.
* Rules are for what a VM opens. Forwards into it still work, and so do connections that were open before a
  change.
* After a crash, netd starts with the rules on its command line, and VMs with those they are added with. With
  `--leases FILE`, a netd with `--control` also saves what `netd rule set` changed, in `FILE.rules`, and uses it
  again. If the command line has other rules by then, those count. Removing a VM removes its saved rules. A Go program
  whose netd it has started itself has to set them again.
* VMs of one network always reach each other, and could pass something on. Put a VM that must not into a network
  of its own, with another netd.
* Names are not possible in rules, only addresses.
* A VM that may ask DNS can also send data out in the names it asks for. `deny dns` prevents that.

### Forwards: from the host to a VM

A forward is a port of the host that leads to a port of a VM. Which address of the *host*
it has, and which address of the *VM* it leads to, are separate choices:

| Forward | Host listens on | The VM gets it at |
|---|---|---|
| `netd forward add 127.0.0.1:8080 web:80` | IPv4, TCP | its IPv4 address |
| `netd forward add 127.0.0.1:8053/udp web:53` | IPv4, UDP | its IPv4 address |
| `netd forward add [::1]:8080 web:80` | IPv6, TCP | its IPv4 address |
| `netd forward add [::1]:8080 [fd6e:6574:6400::15]:80` | IPv6, TCP | its IPv6 address |
| `netd forward add [::1]:8053/udp [fd6e:6574:6400::15]:53` | IPv6, UDP | its IPv6 address |

In Go:

```go
n.Forward("127.0.0.1:8080", "web", 80)                    // TCP, to the IPv4 address
n.ForwardUDP("[::1]:8053", "fd6e:6574:6400::15", 53)      // UDP, to the IPv6 address
```

* A VM's name stands for its IPv4 address, and for TCP also for the IPv6 one if the VM refuses at the first. So
  a server that only listens on IPv6 is found too. For UDP, give the IPv6 address.
* With `127.0.0.1` or `[::1]` only this computer can connect. `0.0.0.0:8080` and
  `[::]:8080` let the whole network in.
* The VM sees 192.168.5.2 or fd6e:6574:6400::2 as the sender, not the client's address.
* UDP answers go back to whoever has sent; netd forgets a sender after 90 quiet seconds.

### DNS

VMs learn the DNS server 192.168.5.3 over DHCP, and fd6e:6574:6400::3 over IPv6.

1. A name that you have added is answered by netd itself.
2. So is the name of a VM: one added as `web` is `web` and `web.internal` for all VMs, with its IPv4 and
   IPv6 address, for as long as it is part of the network. The domain `internal` comes over DHCP.
   `host.internal` is the host, unless a VM has that name.
3. Everything else is answered as the host itself would, over UDP or TCP, and follows the host at once when it
   gets another Wi-Fi or a VPN:
   * On macOS the system's resolver answers. VMs reach the names that only a VPN's DNS server knows,
     those in `/etc/hosts`, and `.local` ones. A name that does not exist looks like one without an address.
   * On Linux it is `/etc/hosts`, then the first three nameservers in `/etc/resolv.conf`, the next one if one
     fails or is silent for 2 seconds. With systemd-resolved, that is the one that knows about VPNs.
4. `--dns`, or `Resolver` in Go, sends them to a nameserver of your choice instead.

An address such as 127.0.0.1 in the host's `/etc/hosts` means the VM itself in a VM. Add such a name with the
host's address, 192.168.5.2.

```sh
netd dns add db.internal 192.168.5.16            # an IPv4 address (A)
netd dns add db6.internal fd6e:6574:6400::16     # an IPv6 address (AAAA)
netd dns add '*.apps.test' 192.168.5.16          # every name below apps.test that has no address of its own
```

In Go: `n.AddName("db.internal", vm.IP)`. A name that you add has one address, and goes
before that of a VM.
