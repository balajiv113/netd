//! A network for virtual machines, for use from Rust. The control socket, the
//! C functions and the command line do the same things through `control`.
//!
//! ```no_run
//! use netd::{Link, Network, NewVm, Options, Proto};
//!
//! let net = Network::start(Options::default())?;
//! let vm = net.add_vm(NewVm { link: Link::Stream, path: Some("/tmp/vm1.sock".into()), ..NewVm::named("vm1") })?;
//! // Now start a hypervisor with -netdev stream,id=n0,addr.type=unix,addr.path=/tmp/vm1.sock
//! net.forward(Proto::Tcp, "127.0.0.1:8080".parse().unwrap(), "vm1", 80)?;
//! println!("{} is http://127.0.0.1:8080", vm.ip);
//! # Ok::<(), String>(())
//! ```

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::engine::{self, Attached, Listener, Names, Source, Switch, To};
pub use crate::engine::{Proto, Rule};
pub use crate::protocol::ethernet::Mac;
use crate::protocol::ip::Net6;
use crate::saved::{self, SavedRules};
use crate::system::cpu;
pub use crate::vm::Link;

/// A range of addresses. Its second address is the host, its third the DNS
/// server, and guests begin at the fifteenth.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Subnet {
    start: u32,
    prefix: u8,
}

const GATEWAY: u32 = 2;
const DNS: u32 = 3;
const FIRST_VM: u32 = 15;

impl Default for Subnet {
    fn default() -> Self {
        Subnet { start: Ipv4Addr::new(192, 168, 5, 0).into(), prefix: 24 }
    }
}

impl FromStr for Subnet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("bad subnet {s}: it has to look like 192.168.5.0/24");
        let (ip, prefix) = s.split_once('/').ok_or_else(bad)?;
        let (ip, prefix) = (ip.parse::<Ipv4Addr>().map_err(|_| bad())?, prefix.parse().map_err(|_| bad())?);
        if !(8..=27).contains(&prefix) {
            return Err(format!("bad subnet {s}: only /8 to /27 are possible"));
        }
        let start = u32::from(ip);
        if start & (u32::MAX >> prefix) != 0 {
            return Err(format!("bad subnet {s}: it does not begin there"));
        }
        Ok(Subnet { start, prefix })
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.start), self.prefix)
    }
}

impl Subnet {
    fn at(&self, i: u32) -> Ipv4Addr {
        (self.start + i).into()
    }

    pub fn gateway(&self) -> Ipv4Addr {
        self.at(GATEWAY)
    }

    pub fn dns(&self) -> Ipv4Addr {
        self.at(DNS)
    }

    /// Those that guests get, in order.
    fn guests(&self) -> impl Iterator<Item = Ipv4Addr> + Clone + use<> {
        // Without the broadcast address.
        (self.start + FIRST_VM..self.start + (u32::MAX >> self.prefix)).map(Ipv4Addr::from)
    }

    /// Whether a guest may ask for this one.
    fn allows(&self, ip: Ipv4Addr) -> bool {
        let i = u32::from(ip).wrapping_sub(self.start);
        i > DNS && i < u32::MAX >> self.prefix
    }
}

/// The guests' IPv6 addresses. Address 2 is the host, 3 the DNS server, and
/// guests have the last digits of their IPv4 address: 192.168.5.15 is ::15.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Subnet6(Ipv6Addr);

/// A private one, so guests prefer IPv4 for everything that has both, and do
/// without IPv6 if the host has none.
impl Default for Subnet6 {
    fn default() -> Self {
        Subnet6(Ipv6Addr::new(0xfd6e, 0x6574, 0x6400, 0, 0, 0, 0, 0))
    }
}

impl FromStr for Subnet6 {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("bad subnet {s}: it has to look like fd00:1:2:3::/64");
        let ip: Ipv6Addr = s.strip_suffix("/64").and_then(|ip| ip.parse().ok()).ok_or_else(bad)?;
        // Global or unique local.
        if ip.octets()[8..] != [0; 8] || !matches!(ip.octets()[0], 0x20..=0x3f | 0xfc..=0xfd) {
            return Err(bad());
        }
        Ok(Subnet6(ip))
    }
}

impl std::fmt::Display for Subnet6 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/64", self.0)
    }
}

impl Subnet6 {
    fn at(&self, i: u32) -> Ipv6Addr {
        (u128::from(self.0) + u128::from(i)).into()
    }

    pub fn gateway(&self) -> Ipv6Addr {
        self.at(GATEWAY)
    }

    pub fn dns(&self) -> Ipv6Addr {
        self.at(DNS)
    }

    fn net(&self) -> Net6 {
        Net6 { prefix: self.0, gateway: self.gateway(), dns: self.dns() }
    }
}

/// An address of the host to forward: 127.0.0.1:53/udp, or without /udp for
/// TCP.
pub(crate) fn host_port(s: &str) -> Result<(Proto, SocketAddr), String> {
    let (proto, addr) = match s.rsplit_once('/') {
        Some((a, "udp")) => (Proto::Udp, a),
        Some((a, "tcp")) => (Proto::Tcp, a),
        _ => (Proto::Tcp, s),
    };
    Ok((proto, addr.parse().map_err(|_| format!("bad address of the host: {s}"))?))
}

/// What a network is to be like.
#[derive(Clone, Debug)]
pub struct Options {
    pub subnet: Subnet,
    /// None for guests without IPv6.
    pub subnet6: Option<Subnet6>,
    /// Where DNS queries go; by default to what the host itself uses.
    pub resolver: Option<SocketAddr>,
    /// More addresses that lead to the host's loopback, as the gateway does.
    pub aliases: Vec<IpAddr>,
    /// Whether guests reach the host's loopback at all.
    pub host_access: bool,
    /// What guests may open connections to beyond their network; all without.
    pub rules: Vec<Rule>,
    /// A file that keeps the addresses of guests that have a fixed MAC address:
    /// a JSON object of IP and MAC addresses.
    pub leases: Option<PathBuf>,
    /// The largest packet that guests are told to use over DHCP. A large one is
    /// faster, but some network cards only take 1500 bytes.
    pub mtu: u16,
    /// How long active connections are polled before a thread sleeps.
    pub busy_poll: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            subnet: Subnet::default(),
            subnet6: Some(Subnet6::default()),
            resolver: None,
            aliases: vec![],
            host_access: true,
            rules: vec![],
            leases: None,
            mtu: engine::MTU,
            busy_poll: Duration::from_micros(50),
        }
    }
}

/// A guest to add.
#[derive(Debug, Default)]
pub struct NewVm {
    /// Has to be unique; empty for one that is made up.
    pub name: String,
    /// The guest's MAC address if it is known. It gets the same IP address again
    /// if it is removed and comes back.
    pub mac: Option<Mac>,
    /// By default the next one that is free.
    pub ip: Option<Ipv4Addr>,
    pub link: Link,
    /// These go before those of the network.
    pub rules: Vec<Rule>,
    /// The name of the socket that netd makes for the hypervisor. The guest
    /// stays until it is removed, also while no hypervisor is there.
    pub path: Option<String>,
    /// Remove the guest when the hypervisor that has connected to `path` leaves.
    pub once: bool,
    /// Instead of it, a socket whose other end the hypervisor has. The guest is
    /// removed when that is closed.
    pub socket: Option<OwnedFd>,
}

impl NewVm {
    pub fn named(name: &str) -> Self {
        NewVm { name: name.into(), ..Self::default() }
    }
}

/// A guest of the network.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Vm {
    pub name: String,
    pub ip: Ipv4Addr,
    /// The IPv6 address that it uses, once it is known: the guest takes one when
    /// its network starts. With a DHCPv6 client that is the one netd has for it,
    /// with the last digits of `ip`, and otherwise one that it made up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip6: Option<Ipv6Addr>,
    /// The one that it was added with, or that it was seen to use.
    pub mac: Option<Mac>,
    pub link: Link,
    pub path: Option<String>,
    /// Whether its hypervisor is there.
    pub connected: bool,
}

/// An address of the host that leads to a port of a guest.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Forward {
    #[serde(default, skip_serializing_if = "Proto::is_tcp")]
    pub proto: Proto,
    pub host: SocketAddr,
    pub vm: String,
    pub port: u16,
    /// Whether it leads to the guest's IPv6 address.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ip6: bool,
}

/// How the network was set up.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Info {
    pub version: String,
    /// Of the commands in `control`; it grows when they change.
    pub protocol: u32,
    pub pid: u32,
    pub subnet: String,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
    /// These are missing without IPv6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway6: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns6: Option<Ipv6Addr>,
    pub mtu: u16,
    /// What to append to QEMU's `-cpu host` for full speed on this computer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_flags: Option<String>,
}

/// A running network. Clones are the same one; it ends with the last.
#[derive(Clone)]
pub struct Network(Arc<Inner>);

struct Inner {
    subnet: Subnet,
    subnet6: Option<Subnet6>,
    mtu: u16,
    /// Addresses that no guest gets.
    aliases: Vec<IpAddr>,
    leases: Option<PathBuf>,
    switch: Arc<Switch>,
    names: Arc<Names>,
    _resolver: engine::Resolver,
    guests: Mutex<Guests>,
    /// To be locked after `guests`.
    saved: Mutex<Option<SavedRules>>,
}

#[derive(Default)]
struct Guests {
    list: Vec<Entry>,
    /// The number of the last one that was added.
    last: u64,
    /// Kept for guests that come back.
    reserved: BTreeMap<Ipv4Addr, Mac>,
}

struct Entry {
    id: u64,
    name: String,
    ip: Ipv4Addr,
    /// The IPv6 address that it gets if it asks.
    lease6: Option<Ipv6Addr>,
    mac: Option<Mac>,
    link: Link,
    path: Option<String>,
    served: Arc<Attached>,
}

impl Entry {
    fn vm(&self) -> Vm {
        Vm {
            name: self.name.clone(),
            ip: self.ip,
            ip6: self.served.ip6(),
            mac: self.served.mac().or(self.mac),
            link: self.link,
            path: self.path.clone(),
            connected: self.served.connected(),
        }
    }
}

impl Guests {
    /// Has them answered for by name.
    fn tell(&self, names: &Names) {
        names.set_guests(self.list.iter().map(|g| (g.name.as_str(), &*g.served)));
    }

    /// By name or address; the first if `vm` is empty.
    fn find(&self, vm: &str) -> Result<&Entry, String> {
        let is = |g: &Entry| match vm.parse() {
            Ok(IpAddr::V4(ip)) => g.ip == ip,
            Ok(IpAddr::V6(ip)) => g.lease6 == Some(ip) || g.served.ip6() == Some(ip),
            Err(_) => vm.is_empty() || g.name == vm,
        };
        self.list
            .iter()
            .find(|g| is(g))
            .ok_or_else(|| if vm.is_empty() { "there is no VM".into() } else { format!("no VM {vm}") })
    }

    fn choose(&self, subnet: Subnet, aliases: &[IpAddr], new: &NewVm) -> Result<Ipv4Addr, String> {
        let used = |ip: Ipv4Addr| self.list.iter().any(|g| g.ip == ip) || aliases.contains(&IpAddr::V4(ip));
        if let Some(ip) = new.ip {
            return match ip {
                _ if !subnet.allows(ip) => Err(format!("{ip} is not for VMs in {subnet}")),
                _ if used(ip) => Err(format!("{ip} is in use")),
                _ => Ok(ip),
            };
        }
        let known =
            new.mac.and_then(|m| self.reserved.iter().find(|(ip, r)| **r == m && subnet.allows(**ip) && !used(**ip)));
        if let Some((ip, _)) = known {
            return Ok(*ip);
        }
        let mut free = subnet.guests().filter(|&ip| !used(ip));
        // One of a guest that is away only if there is no other.
        free.clone()
            .find(|ip| !self.reserved.contains_key(ip))
            .or_else(|| free.next())
            .ok_or_else(|| format!("no address is left in {subnet}"))
    }
}

/// What a port of a guest did not do in time, or a wrong name.
fn failed(vm: &str, port: u16, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => format!("{vm} refuses connections to port {port}"),
        io::ErrorKind::TimedOut => format!("{vm} does not answer on port {port}"),
        _ => format!("connecting to port {port} of {vm}: {e}"),
    }
}

impl Network {
    pub fn start(o: Options) -> Result<Self, String> {
        // IPv6 does not work with less.
        if !(1280..=engine::MTU).contains(&o.mtu) {
            return Err(format!("bad MTU {}: it is 1280 to {}", o.mtu, engine::MTU));
        }
        let gateway = o.subnet.gateway();
        let mut aliases = o.aliases;
        aliases.push(gateway.into());
        aliases.extend(o.subnet6.map(|s| IpAddr::from(s.gateway())));
        let mut guests = Guests::default();
        if let Some(path) = &o.leases {
            guests.reserved = saved::read(path)?;
        }
        let names = Arc::new(Names::new(
            [Some(gateway.into()), o.subnet6.map(|s| s.gateway().into())].into_iter().flatten().collect(),
        ));
        let resolver = engine::Resolver::new(o.resolver).map_err(|e| format!("the DNS server for guests: {e}"))?;
        let switch = Switch::new(engine::Config {
            gateway,
            prefix: o.subnet.prefix,
            dns: o.subnet.dns(),
            resolver: resolver.addr(),
            net6: o.subnet6.map(|s| s.net()),
            names: names.clone(),
            aliases: aliases.clone(),
            loopback: o.host_access,
            mtu: o.mtu,
            busy_poll: o.busy_poll,
        });
        switch.set_rules(o.rules);
        Ok(Network(Arc::new(Inner {
            mtu: o.mtu,
            subnet: o.subnet,
            subnet6: o.subnet6,
            aliases,
            leases: o.leases,
            switch,
            names,
            _resolver: resolver,
            guests: Mutex::new(guests),
            saved: Mutex::default(),
        })))
    }

    pub fn info(&self) -> Info {
        Info {
            version: env!("CARGO_PKG_VERSION").into(),
            protocol: crate::control::PROTOCOL,
            pid: std::process::id(),
            subnet: self.0.subnet.to_string(),
            gateway: self.0.subnet.gateway(),
            dns: self.0.subnet.dns(),
            subnet6: self.0.subnet6.map(|s| s.to_string()),
            gateway6: self.0.subnet6.map(|s| s.gateway()),
            dns6: self.0.subnet6.map(|s| s.dns()),
            mtu: self.0.mtu,
            cpu_flags: cpu::qemu_flags().map(Into::into),
        }
    }

    /// Adds a guest; its hypervisor can connect as soon as this returns.
    pub fn add_vm(&self, mut new: NewVm) -> Result<Vm, String> {
        if matches!(new.link, Link::Dgram | Link::Vz) && !cfg!(target_os = "macos") {
            return Err(format!("{} is only supported on macOS", new.link));
        }
        let source = match (new.path.clone(), new.socket.take()) {
            (Some(p), None) if (1..=103).contains(&p.len()) && !p.contains('\0') => {
                Source::Path { path: p, once: new.once }
            }
            (Some(p), None) => return Err(format!("the name of a socket has to have 1 to 103 bytes: {p:?}")),
            (None, Some(s)) => Source::Socket(s),
            _ => return Err("a VM needs either a path or a socket".into()),
        };
        let mut guests = self.0.guests.lock().unwrap();
        let id = guests.last + 1;
        if new.name.is_empty() {
            let taken = |n: &String| guests.list.iter().any(|g| g.name == *n);
            new.name = (1..).map(|i| format!("vm{i}")).find(|n| !taken(n)).unwrap();
        }
        // It appears in lists, and in VM:PORT.
        if new.name.len() > 255
            || new.name.chars().any(|c| c.is_control() || c.is_whitespace() || c == ':')
            || new.name.parse::<Ipv4Addr>().is_ok()
        {
            return Err(format!("bad name for a VM: {:?}", new.name));
        }
        if guests.list.iter().any(|g| g.name == new.name) {
            return Err(format!("there is a VM {} already", new.name));
        }
        if let Some(g) = guests.list.iter().find(|g| new.path.is_some() && g.path == new.path) {
            return Err(format!("{} has that socket already", g.name));
        }
        if let Some(m) = new.mac
            && let Some(g) = guests.list.iter().find(|g| g.mac == Some(m))
        {
            return Err(format!("{} has the MAC address {m} already", g.name));
        }
        let ip = guests.choose(self.0.subnet, &self.0.aliases, &new)?;
        let inner: Weak<Inner> = Arc::downgrade(&self.0);
        let gone = move || {
            if let Some(i) = inner.upgrade() {
                let mut guests = i.guests.lock().unwrap();
                // Unless it was removed, and may have a successor.
                if let Some(at) = guests.list.iter().position(|g| g.id == id) {
                    i.forget_rules(&guests.list.remove(at).name);
                    guests.tell(&i.names);
                }
            }
        };
        if let Some(s) = &mut *self.0.saved.lock().unwrap() {
            new.rules = s.start(&new.name, new.rules);
        }
        // Its end waits for the lock on the guests.
        let served = self.0.switch.attach(new.link, source, ip, new.rules, gone).map_err(|e| match &new.path {
            Some(p) => format!("{p}: {e}"),
            None => format!("{}: {e}", new.name),
        })?;
        guests.last = id;
        let lease6 = self.0.subnet6.map(|s| s.net().guest(u32::from(ip) - self.0.subnet.start));
        let entry = Entry {
            id,
            name: new.name,
            ip,
            lease6,
            mac: new.mac,
            link: new.link,
            path: new.path,
            served: Arc::new(served),
        };
        let vm = entry.vm();
        guests.list.push(entry);
        guests.tell(&self.0.names);
        eprintln!("netd: VM {} has the address {ip}", vm.name);
        if let Some(m) = new.mac
            && guests.reserved.get(&ip) != Some(&m)
        {
            guests.reserved.retain(|_, r| *r != m);
            guests.reserved.insert(ip, m);
            if let Some(path) = &self.0.leases {
                saved::write(path, &guests.reserved);
            }
        }
        Ok(vm)
    }

    /// Has rules that change while the network runs saved in a file, and uses those
    /// that are there. To be called before there are guests.
    pub(crate) fn keep_rules(&self, path: PathBuf) -> Result<(), String> {
        let mut saved = SavedRules::open(path)?;
        self.0.switch.set_rules(saved.start(saved::ALL, self.0.switch.rules()));
        *self.0.saved.lock().unwrap() = Some(saved);
        Ok(())
    }

    /// Removes a guest, by name or address: its connections and port forwards
    /// end, and its socket goes away.
    ///
    /// Not to be called on the queue of a VM with netd's device for vz.
    pub fn remove_vm(&self, vm: &str) -> Result<(), String> {
        if vm.is_empty() {
            return Err("which VM?".into());
        }
        let entry = {
            let mut guests = self.0.guests.lock().unwrap();
            let id = guests.find(vm)?.id;
            let i = guests.list.iter().position(|g| g.id == id).unwrap();
            let entry = guests.list.remove(i);
            self.0.forget_rules(&entry.name);
            guests.tell(&self.0.names);
            entry
        };
        entry.served.detach();
        Ok(())
    }

    /// The guests in the order in which they were added.
    pub fn vms(&self) -> Vec<Vm> {
        self.0.guests.lock().unwrap().list.iter().map(Entry::vm).collect()
    }

    pub fn vm(&self, vm: &str) -> Result<Vm, String> {
        self.0.guests.lock().unwrap().find(vm).map(Entry::vm)
    }

    /// An address stands for the VM at that one, and a name for the IPv4 one, and
    /// for the IPv6 one if that is refused.
    fn target(&self, vm: &str, port: u16) -> Result<(String, Arc<Attached>, To), String> {
        let (name, served) = self.served(vm)?;
        Ok((name, served, To { port, ip6: vm.parse::<Ipv6Addr>().is_ok(), or6: vm.parse::<IpAddr>().is_err() }))
    }

    fn served(&self, vm: &str) -> Result<(String, Arc<Attached>), String> {
        self.0.guests.lock().unwrap().find(vm).map(|g| (g.name.clone(), g.served.clone()))
    }

    /// Has connections or datagrams to an address of the host go to a port of a guest, given
    /// by name or address, or the first if `vm` is empty. They come to the
    /// guest's IPv6 address if `vm` is that, and else to the IPv4 one, whatever `host` is. With a
    /// name, TCP connections that the guest refuses there are tried at its IPv6 address. The address of the host is returned, as the host picks the port if it is 0.
    pub fn forward(&self, proto: Proto, host: SocketAddr, vm: &str, port: u16) -> Result<SocketAddr, String> {
        let (name, served, to) = self.target(vm, port)?;
        if port == 0 {
            return Err("a VM has no port 0".into());
        }
        let l = Listener::bind(proto, host).map_err(|e| format!("forward {host}: {e}"))?;
        let host = l.addr().map_err(|e| format!("forward {host}: {e}"))?.1;
        served.forwards.add(l, to).map_err(|e| format!("forward {host}: {e}"))?;
        eprintln!("netd: forwarding {host}{} to port {port} of {name}", if proto.is_tcp() { "" } else { "/udp" });
        Ok(host)
    }

    /// Ends that; connections that were made stay.
    pub fn unforward(&self, proto: Proto, host: SocketAddr) -> Result<(), String> {
        let guests = self.0.guests.lock().unwrap();
        if guests.list.iter().any(|g| g.served.forwards.remove(proto, host)) {
            Ok(())
        } else {
            Err(format!("{host} is not forwarded"))
        }
    }

    pub fn forwards(&self) -> Vec<Forward> {
        let guests = self.0.guests.lock().unwrap();
        let of = |g: &Entry| {
            g.served
                .forwards
                .list()
                .into_iter()
                .map(|((proto, host), To { port, ip6, .. })| Forward { proto, host, vm: g.name.clone(), port, ip6 })
                .collect::<Vec<_>>()
        };
        guests.list.iter().flat_map(of).collect()
    }

    /// Decides what guests may open from now on, all or one of them, whose rules
    /// go before those for all. Connections that were made stay.
    pub fn set_rules(&self, vm: Option<&str>, rules: Vec<Rule>) -> Result<(), String> {
        let guest = vm.map(|vm| self.served(vm)).transpose()?;
        let mut saved = self.0.saved.lock().unwrap();
        if let Some(s) = &mut *saved {
            s.change(guest.as_ref().map_or(saved::ALL, |(name, _)| name), rules.clone());
        }
        match guest {
            Some((_, served)) => served.set_rules(rules),
            None => self.0.switch.set_rules(rules),
        }
        Ok(())
    }

    pub fn rules(&self, vm: Option<&str>) -> Result<Vec<Rule>, String> {
        Ok(match vm {
            Some(vm) => self.served(vm)?.1.rules(),
            None => self.0.switch.rules(),
        })
    }

    /// Connects to a TCP port of a guest without a port of the host that others
    /// could use.
    pub fn dial(&self, vm: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
        let (name, served, to) = self.target(vm, port)?;
        served.forwards.dial(to, timeout).map_err(|e| failed(&name, port, &e))
    }

    /// Waits until a guest accepts connections to a TCP port. The guest may also
    /// be added in that time.
    pub fn wait_port(&self, vm: &str, port: u16, timeout: Duration) -> Result<(), String> {
        let end = Instant::now() + timeout;
        let (name, served, to) = loop {
            match self.target(vm, port) {
                Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
                r => break r?,
            }
        };
        let mut last = io::ErrorKind::TimedOut.into();
        loop {
            // It may have been removed, and another one is of no interest.
            if !self.0.guests.lock().unwrap().list.iter().any(|g| Arc::ptr_eq(&g.served, &served)) {
                return Err(format!("{name} is gone"));
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(failed(&name, port, &last));
            }
            match served.forwards.dial(to, left.min(Duration::from_secs(2))) {
                Ok(_) => return Ok(()),
                // The last try may have been cut short.
                Err(e) if e.kind() == io::ErrorKind::TimedOut && left < Duration::from_secs(2) => {}
                Err(e) => last = e,
            }
            std::thread::sleep(end.saturating_duration_since(Instant::now()).min(Duration::from_millis(100)));
        }
    }

    /// Gives a name an address in the guests' DNS, in place of the one it had.
    /// `*.example.com` is for all names below that have no address of their own.
    pub fn add_name(&self, name: &str, ip: IpAddr) -> Result<(), String> {
        let name = plain(name);
        let rest = name.strip_prefix("*.").unwrap_or(&name);
        if name.len() > 253
            || rest.split('.').any(|l| l.is_empty() || l.len() > 63)
            || !rest.is_ascii()
            || rest.contains('*')
        {
            return Err(format!("bad host name {name:?}"));
        }
        self.0.names.add(name, ip);
        Ok(())
    }

    pub fn remove_name(&self, name: &str) -> Result<(), String> {
        if self.0.names.remove(&plain(name)) { Ok(()) } else { Err(format!("no name {name}")) }
    }

    pub fn names(&self) -> BTreeMap<String, IpAddr> {
        self.0.names.added()
    }
}

fn plain(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

impl Inner {
    fn forget_rules(&self, vm: &str) {
        if let Some(s) = &mut *self.saved.lock().unwrap() {
            s.forget(vm);
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        for g in std::mem::take(&mut self.guests.get_mut().unwrap().list) {
            g.served.detach();
        }
    }
}
