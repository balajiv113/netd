# The netd command

**Install** it from the [releases](https://github.com/balajiv113/netd/releases):

```sh
# Mac with Apple silicon. Others: macos-intel, linux-x86_64, linux-arm64.
curl -L https://github.com/balajiv113/netd/releases/download/v0.1.0-beta.2/netd-0.1.0-beta.2-macos-arm64.tar.gz | tar xz
sudo mkdir -p /usr/local/bin && sudo cp netd-0.1.0-beta.2-macos-arm64/netd /usr/local/bin/
```

The programs for macOS are not notarized. If you download them with a browser instead of `curl`, macOS
refuses to start netd until `xattr -d com.apple.quarantine netd`.

Or build it with [Rust](https://rustup.rs):

```sh
git clone https://github.com/balajiv113/netd && cd netd
cargo build --release -p netd
sudo cp target/release/netd /usr/local/bin/
```

**How it works.** One `netd` keeps running: that is the network. It listens on a
control socket, and every other `netd ...` command talks to it there. They find the socket by
`$NETD_CONTROL`, or `--control PATH`.

```sh
export NETD_CONTROL=/tmp/netd.sock
netd --control $NETD_CONTROL &
```

On a Mac, set `ProcessType` to `Interactive` if launchd starts it. As a `Background` one it has only about half
the speed, as macOS keeps such programs on its slow cores.

| VMs | |
|---|---|
| `netd vm exec web -- COMMAND...` | start a hypervisor in the network; the VM is removed when it ends |
| `netd vm add web --path /tmp/web.sock` | make a socket for a hypervisor that you start yourself |
| `netd vm list` | names, IPv4 and IPv6 addresses, and whether they are connected |
| `netd vm remove web` | |

| Reaching them | |
|---|---|
| `netd forward add 127.0.0.1:8080 web:80` | port 8080 of the host leads to port 80 of the VM |
| `netd forward add 127.0.0.1:8053/udp web:53` | the same for UDP; [IPv6](network.md#forwards-from-the-host-to-a-vm) works too |
| `netd forward list`, `netd forward remove 127.0.0.1:8080` | |
| `netd wait web:22` | until the VM accepts connections |
| `ssh -o ProxyCommand='netd connect web:22' user@web` | without a port on the host |
| `netd dns add db.internal 192.168.5.16` | a name that all VMs can look up |
| `netd rule set 'allow host:8080' 'deny 10.0.0.0/8'` | what VMs may reach; [with `--vm web`](network.md#rules-what-vms-may-reach) one of them |
| `netd info` | the network's addresses |

**[All options and commands](options.md)**, with their defaults. `netd --help` has the short form. Programs
in other languages can send the same commands as JSON: [controlling netd](control.md).
