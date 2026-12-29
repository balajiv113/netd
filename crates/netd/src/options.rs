//! The options of the program and of `netd_start`.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::control;
use crate::network::{self, Link, Network, NewVm, Options, Proto, Rule, Subnet, Subnet6};
use crate::system::cpu;

pub const USAGE: &str = "usage: netd [run] [options]
       netd COMMAND ...      control a running netd, see below
  --vhost-user-net PATH    be the guest's vhost-user-net device on socket PATH; Linux only
                           (QEMU: -chardev socket,id=c0,path=PATH -netdev vhost-user,id=n0,chardev=c0,queues=N
                           -device virtio-net-pci,netdev=n0,mac=...,rx_queue_size=1024,tx_queue_size=1024,
                           mq=on,vectors=2N+2); up to 8 queue pairs, or one without these.
                           Repeat it for more guests: they get 192.168.5.15, .16, ... over DHCP and
                           reach each other directly; every guest needs its own MAC address
  --net-stream PATH        same for hypervisors that send frames over a Unix stream socket, on any system
                           (QEMU: -netdev stream,id=n0,addr.type=unix,addr.path=PATH; Lima: socket: PATH)
  --net-dgram PATH         same over a Unix datagram socket, for Apple's Virtualization framework
                           (vfkit: --device virtio-net,unixSocketPath=PATH); macOS only
  --net-vz PATH            same for guests with netd's own device, which shares their memory; faster; macOS 27
  --run PATH -- COMMAND... start COMMAND, a hypervisor, connected to the --net-stream or --net-dgram socket PATH
                           of a running netd, through a file descriptor that replaces {fd} in its arguments.
                           Five times faster uploads from QEMU on macOS than if it connects itself
                           (QEMU: -netdev dgram,id=n0,local.type=fd,local.str={fd}
                           or -netdev stream,id=n0,addr.type=fd,addr.str={fd})
  --dns ADDR:PORT          where guest DNS queries go (default: what the
                           host itself uses, with its VPN and /etc/hosts)
  --forward ADDR[/udp]=[IP:]PORT
                           forward host TCP or UDP ADDR (e.g. 127.0.0.1:8080) to port PORT
                           of the guest at IP, an IPv6 one in brackets (default: the first)
  --control PATH           take commands on Unix socket PATH, also to add guests.
                           Then there need not be any at the start
  --control-fd FD          take commands on a connection that this program was started with, and end with it
  --subnet CIDR            the guests' network (default 192.168.5.0/24): address 2 is the host, 3 the DNS server,
                           and guests begin at 15
  --subnet6 CIDR|none      their IPv6 network, of 64 bits (default fd6e:6574:6400::/64); guests get addresses
                           from router advertisements
  --leases FILE            keep the IP addresses of guests that are added with a MAC address in FILE,
                           and rules that change while netd runs in FILE.rules, for when it starts again
  --mtu BYTES              largest packet that guests are told to use, 1280 to 65520 (default 65520).
                           Some network cards need 1500, like that of krunkit without offloading
  --dns-name NAME=IP       answer DNS queries for NAME (repeatable)
  --host-access on|off     whether guests reach servers on the host's loopback (default on)
  --rule RULE              what guests may open beyond their own network: 'deny 10.0.0.0/8', 'allow host:8080/tcp',
                           'allow [fd00::/8]:80-90', 'deny all'. The first that fits decides, and
                           else it is allowed. host is this computer, dns the DNS server (repeatable)
  --host-alias IP          guest-visible address that maps to host loopback (repeatable)
  --busy-poll-us US        keep polling active connections this long
                           before sleeping (default 50, 0 = event driven only)";

/// What the options say; those that were not given have the network's defaults.
#[derive(Default)]
pub struct Config {
    guests: Vec<(Link, String)>,
    subnet: Option<Subnet>,
    subnet6: Option<Option<Subnet6>>,
    leases: Option<String>,
    /// Not for a program that starts netd for itself: it sets its rules again.
    keep_rules: bool,
    mtu: Option<u16>,
    names: Vec<(String, IpAddr)>,
    no_host_access: bool,
    rules: Vec<Rule>,
    dns: Option<SocketAddr>,
    forwards: Vec<ForwardSpec>,
    control: Option<String>,
    pub control_fd: Option<i32>,
    aliases: Vec<IpAddr>,
    busy_poll: Option<Duration>,
}

fn parse<T: std::str::FromStr>(v: &str, what: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("bad {what}: {v}"))
}

/// Host address, guest, and its port.
pub type ForwardSpec = ((Proto, SocketAddr), Option<IpAddr>, u16);

pub fn parse_forward(v: &str) -> Result<ForwardSpec, String> {
    let (h, g) = v.split_once('=').ok_or("a forward is ADDR[/udp]=[IP:]PORT")?;
    let (ip, port) = match g.rsplit_once(':') {
        Some((ip, port)) => (Some(parse(ip.trim_start_matches('[').trim_end_matches(']'), "guest address")?), port),
        None => (None, g),
    };
    Ok((network::host_port(h)?, ip, parse(port, "forward port")?))
}

/// With `library`, there may be no guest yet, nor a way for others to add one.
pub fn parse_args(mut args: impl Iterator<Item = String>, library: bool) -> Result<Config, String> {
    let mut c = Config::default();
    while let Some(a) = args.next() {
        let v = args.next().ok_or_else(|| format!("{a} needs a value"))?;
        match a.as_str() {
            "--vhost-user-net" => c.guests.push((Link::VhostUser, v)),
            "--net-stream" => c.guests.push((Link::Stream, v)),
            // Elsewhere the end of such a peer goes unnoticed.
            "--net-dgram" | "--net-vz" if !cfg!(target_os = "macos") => {
                return Err(format!("{a} is only supported on macOS"));
            }
            "--net-dgram" => c.guests.push((Link::Dgram, v)),
            "--net-vz" => c.guests.push((Link::Vz, v)),
            "--dns" => c.dns = Some(parse(&v, "DNS server")?),
            "--forward" => c.forwards.push(parse_forward(&v)?),
            "--control" => c.control = Some(v),
            "--control-fd" if library => return Err("--control-fd is for the netd program".into()),
            "--control-fd" => c.control_fd = Some(parse(&v, "descriptor")?),
            "--subnet" => c.subnet = Some(v.parse()?),
            "--subnet6" => c.subnet6 = Some(if v == "none" { None } else { Some(v.parse()?) }),
            "--leases" => c.leases = Some(v),
            "--mtu" => c.mtu = Some(parse(&v, "MTU")?),
            "--dns-name" => {
                let (name, ip) = v.split_once('=').ok_or("--dns-name is NAME=IP")?;
                c.names.push((name.into(), parse(ip, "address")?));
            }
            "--host-access" => {
                c.no_host_access = match v.as_str() {
                    "on" => false,
                    "off" => true,
                    _ => return Err(format!("--host-access is on or off, not {v}")),
                }
            }
            "--rule" => c.rules.push(v.parse()?),
            "--host-alias" => c.aliases.push(parse(&v, "alias")?),
            "--busy-poll-us" => c.busy_poll = Some(Duration::from_micros(parse(&v, "microseconds")?)),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if !library && c.guests.is_empty() && c.control.is_none() && c.control_fd.is_none() {
        return Err("there is no guest, and without --control none can come".into());
    }
    c.keep_rules = !library && c.control.is_some() && c.control_fd.is_none();
    Ok(c)
}

/// The same with an option on each line.
pub fn parse_lines(options: &str) -> Result<Config, String> {
    let mut args = vec![];
    for l in options.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = l.split_once(' ').ok_or_else(|| format!("{l} needs a value"))?;
        args.extend([k.to_string(), v.trim_start().to_string()]);
    }
    parse_args(args.into_iter(), true)
}

impl Config {
    /// Starts the network.
    pub fn start(&self) -> Result<Network, String> {
        let default = Options::default();
        let net = Network::start(Options {
            subnet: self.subnet.unwrap_or(default.subnet),
            subnet6: self.subnet6.unwrap_or(default.subnet6),
            resolver: self.dns,
            aliases: self.aliases.clone(),
            host_access: !self.no_host_access,
            rules: self.rules.clone(),
            leases: self.leases.clone().map(Into::into),
            mtu: self.mtu.unwrap_or(default.mtu),
            busy_poll: self.busy_poll.unwrap_or(default.busy_poll),
        })?;
        if let (true, Some(leases)) = (self.keep_rules, &self.leases) {
            net.keep_rules(format!("{leases}.rules").into())?;
        }
        if let (false, Some(flags)) = (self.guests.is_empty(), cpu::qemu_flags()) {
            eprintln!("netd: this processor needs QEMU with -cpu host{flags} for fast uploads");
        }
        for (link, path) in &self.guests {
            net.add_vm(NewVm { link: *link, path: Some(path.clone()), ..NewVm::default() })?;
        }
        for (name, ip) in &self.names {
            net.add_name(name, *ip)?;
        }
        for &((proto, host), guest, port) in &self.forwards {
            net.forward(proto, host, &guest.map(|ip| ip.to_string()).unwrap_or_default(), port)?;
        }
        if let Some(path) = &self.control {
            control::listen(&net, path).map_err(|e| format!("--control {path}: {e}"))?;
        }
        Ok(net)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_needs_something_to_do() {
        let args = |s: &str| parse_args(s.split_whitespace().map(String::from), false).map(drop);
        for good in ["--net-stream /a", "--control /c", "--control-fd 3 --subnet 10.0.0.0/24"] {
            assert_eq!(args(good), Ok(()));
        }
        for bad in ["", "--subnet 10.0.0.0/24", "--forward 127.0.0.1:0=80"] {
            assert!(args(bad).unwrap_err().contains("no guest"), "{bad}");
        }
    }

    /// The page has every option and command, and nothing that does not exist.
    #[test]
    fn the_docs_have_all_options() {
        let docs = include_str!("../../../docs/options.md");
        let options = |s: &str| {
            let mut all: Vec<_> = s
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                // Not the lines of tables, nor an option of vfkit.
                .filter(|w| w.starts_with("--") && w.len() > 2 && !w.starts_with("---") && *w != "--device")
                .map(String::from)
                .collect();
            all.extend(["--help".into(), "--version".into()]);
            all.sort();
            all.dedup();
            all
        };
        assert_eq!(options(&format!("{USAGE} {}", crate::cli::USAGE)), options(docs));
        for c in ["info", "vm list", "vm add", "vm exec", "vm remove", "forward add", "forward list", "forward remove"]
            .into_iter()
            .chain(["dns add", "dns list", "dns remove", "rule set", "rule list", "wait", "connect", "call"])
        {
            assert!(docs.contains(&format!("`netd {c}")), "{c}");
        }
    }

    #[test]
    fn forwards_name_a_port_and_maybe_a_guest() {
        let p = |s| parse_forward(s).unwrap();
        assert_eq!(p("127.0.0.1:1=80"), ((Proto::Tcp, "127.0.0.1:1".parse().unwrap()), None, 80));
        assert_eq!(
            p("[::1]:1/udp=[fd00::5]:80"),
            ((Proto::Udp, "[::1]:1".parse().unwrap()), Some("fd00::5".parse().unwrap()), 80)
        );
        for bad in ["127.0.0.1:1", "127.0.0.1:1=x", "127.0.0.1:1=vm:80", "=80"] {
            assert!(parse_forward(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn options_of_a_library_are_lines() {
        // Guests can come later.
        assert!(parse_lines("").is_ok());
        let c = parse_lines("--net-stream /tmp/with space/a.sock\n\n  --forward 127.0.0.1:0=80\n").ok().unwrap();
        assert_eq!((c.guests[0].1.as_str(), c.forwards.len()), ("/tmp/with space/a.sock", 1));
        for (bad, why) in [
            ("--net-stream", "--net-stream needs a value"),
            ("--net-stream /a\n--bad x", "unknown option --bad"),
            ("--net-stream /a\n--forward x=1", "bad address of the host: x"),
            ("--control-fd 3", "is for the netd program"),
            ("--subnet 10.0.0.1/8", "does not begin there"),
            ("--host-access no", "on or off"),
            ("--rule deny everything", "look like"),
        ] {
            let e = parse_lines(bad).err().unwrap();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
