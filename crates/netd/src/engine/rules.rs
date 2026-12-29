//! What guests may open connections to beyond their own network.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::Proto;
use crate::system as os;

/// `allow WHERE` or `deny WHERE`, as in `deny 10.0.0.0/8` and `allow host:8080/tcp`.
/// The first rule that fits a new connection decides, and without one it is
/// allowed.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Rule {
    allow: bool,
    to: Place,
    /// The first and the last one.
    ports: Option<(u16, u16)>,
    /// Only with ports; both without one.
    proto: Option<Proto>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Place {
    All,
    Host,
    Dns,
    Range(IpAddr, u8),
}

/// What a destination of a guest is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// An address in the guests' network that leads to the host.
    Host,
    /// The one of the DNS server there.
    Dns,
    Other,
}

/// A destination. A ping has neither protocol nor port.
#[derive(Clone, Copy, Debug)]
pub struct Dest {
    pub ip: IpAddr,
    pub port: Option<(Proto, u16)>,
    pub kind: Kind,
}

fn width(ip: &IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

/// The IPv4 address that a NAT64 gateway takes an IPv6 one for.
fn inside(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    match ip.octets() {
        [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d] => Some(Ipv4Addr::new(a, b, c, d)),
        _ => None,
    }
}

fn contains(start: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (start, ip) {
        (IpAddr::V4(s), IpAddr::V4(ip)) => prefix == 0 || (u32::from(s) ^ u32::from(ip)) >> (32 - prefix) == 0,
        (IpAddr::V6(s), IpAddr::V6(ip)) => prefix == 0 || (u128::from(s) ^ u128::from(ip)) >> (128 - prefix) == 0,
        (IpAddr::V4(_), IpAddr::V6(ip)) => inside(ip).is_some_and(|ip| contains(start, prefix, ip.into())),
        _ => false,
    }
}

impl Rule {
    fn fits(&self, d: &Dest, ours: &impl Fn(IpAddr) -> bool) -> bool {
        let port = match (self.ports, d.port) {
            (None, _) => true,
            (Some((first, last)), Some((proto, port))) => {
                (first..=last).contains(&port) && self.proto.is_none_or(|p| p == proto)
            }
            _ => false,
        };
        port && match self.to {
            Place::All => true,
            Place::Dns => d.kind == Kind::Dns,
            // Its services are also there at its addresses in other networks.
            Place::Host => d.kind == Kind::Host || d.kind == Kind::Other && ours(d.ip),
            // A range that happens to have the guests' network in it is not
            // meant to take their DNS away.
            Place::Range(start, prefix) => {
                (d.kind == Kind::Other || prefix == width(&start)) && contains(start, prefix, d.ip)
            }
        }
    }
}

/// Whether the first of the rules that fits allows it; none if none fits.
pub fn decide(rules: &[Rule], d: &Dest) -> Option<bool> {
    decide_at(rules, d, &os::is_our_address)
}

fn decide_at(rules: &[Rule], d: &Dest, ours: &impl Fn(IpAddr) -> bool) -> Option<bool> {
    rules.iter().find(|r| r.fits(d, ours)).map(|r| r.allow)
}

impl FromStr for Rule {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("bad rule {s:?}: {why}");
        let form = || bad("it has to look like `deny 10.0.0.0/8`, `allow host:8080/tcp` or `deny all`");
        let mut words = s.split_whitespace();
        let (Some(verb), Some(to), None) = (words.next(), words.next(), words.next()) else { return Err(form()) };
        let allow = match verb {
            "allow" => true,
            "deny" => false,
            _ => return Err(form()),
        };
        // An IPv6 address has colons itself, and needs brackets before a port.
        let (place, ports) = match to.strip_prefix('[') {
            Some(r) => {
                let (place, rest) = r.split_once(']').ok_or_else(form)?;
                (place, if rest.is_empty() { None } else { Some(rest.strip_prefix(':').ok_or_else(form)?) })
            }
            None if to.matches(':').count() == 1 => to.split_once(':').map(|(a, b)| (a, Some(b))).unwrap(),
            None => (to, None),
        };
        let (ports, proto) = match ports {
            None => (None, None),
            Some(p) => {
                let (p, proto) = match p.split_once('/') {
                    None => (p, None),
                    Some((p, "tcp")) => (p, Some(Proto::Tcp)),
                    Some((p, "udp")) => (p, Some(Proto::Udp)),
                    Some(_) => return Err(bad("a protocol is tcp or udp")),
                };
                let (first, last) = p.split_once('-').unwrap_or((p, p));
                match (first.parse::<u16>(), last.parse::<u16>()) {
                    (Ok(a), Ok(b)) if 0 < a && a <= b => (Some((a, b)), proto),
                    _ => return Err(bad("a port is 1 to 65535, or a range like 8000-8080")),
                }
            }
        };
        let to = match place {
            "all" => Place::All,
            "host" => Place::Host,
            "dns" => Place::Dns,
            p => {
                let (ip, prefix) = p.split_once('/').map_or((p, None), |(ip, n)| (ip, Some(n)));
                let ip: IpAddr = ip.parse().map_err(|_| form())?;
                let prefix = prefix.map_or(Ok(width(&ip)), |n| n.parse().map_err(|_| form()))?;
                if prefix > width(&ip) {
                    return Err(form());
                }
                let rest = match ip {
                    IpAddr::V4(ip) => u32::from(ip).checked_shl(prefix.into()).unwrap_or(0) != 0,
                    IpAddr::V6(ip) => u128::from(ip).checked_shl(prefix.into()).unwrap_or(0) != 0,
                };
                if rest {
                    return Err(bad("the range does not begin there"));
                }
                Place::Range(ip, prefix)
            }
        };
        Ok(Rule { allow, to, ports, proto })
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let place = match self.to {
            Place::All => "all".into(),
            Place::Host => "host".into(),
            Place::Dns => "dns".into(),
            Place::Range(ip, prefix) => {
                let r = if prefix == width(&ip) { ip.to_string() } else { format!("{ip}/{prefix}") };
                if ip.is_ipv6() && self.ports.is_some() { format!("[{r}]") } else { r }
            }
        };
        write!(f, "{} {place}", if self.allow { "allow" } else { "deny" })?;
        match self.ports {
            Some((a, b)) if a == b => write!(f, ":{a}")?,
            Some((a, b)) => write!(f, ":{a}-{b}")?,
            None => {}
        }
        match self.proto {
            Some(Proto::Tcp) => write!(f, "/tcp"),
            Some(Proto::Udp) => write!(f, "/udp"),
            None => Ok(()),
        }
    }
}

impl TryFrom<String> for Rule {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl From<Rule> for String {
    fn from(r: Rule) -> Self {
        r.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(l: &[&str]) -> Vec<Rule> {
        l.iter().map(|r| r.parse().unwrap()).collect()
    }

    fn to(kind: Kind, ip: &str, port: Option<(Proto, u16)>) -> Dest {
        Dest { ip: ip.parse().unwrap(), port, kind }
    }

    #[test]
    fn rules_are_text() {
        for good in [
            "deny all",
            "allow host",
            "deny dns:53/udp",
            "allow 10.0.0.0/8",
            "deny 0.0.0.0/0",
            "allow 1.2.3.4:443/tcp",
            "deny fd00::/8",
            "allow [2001:db8::1]:80-90",
            "deny ::/0",
            "allow all:443",
        ] {
            assert_eq!(good.parse::<Rule>().unwrap().to_string(), good);
        }
        assert_eq!("allow  [fd00::/8]".parse::<Rule>().unwrap().to_string(), "allow fd00::/8");
        assert_eq!("deny 1.2.3.4/32".parse::<Rule>().unwrap().to_string(), "deny 1.2.3.4");
        for (bad, why) in [
            ("", "look like"),
            ("all", "look like"),
            ("drop all", "look like"),
            ("deny all now", "look like"),
            ("deny example.com", "look like"),
            ("deny 10.0.0.0/33", "look like"),
            ("deny 10.0.0.1/8", "does not begin there"),
            ("deny fd00::1/8", "does not begin there"),
            ("deny all:0", "a port is"),
            ("deny all:9-8", "a port is"),
            ("deny all:", "a port is"),
            ("deny all:80/sctp", "tcp or udp"),
            ("deny [fd00::1]80", "look like"),
        ] {
            let e = bad.parse::<Rule>().unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn the_first_that_fits_decides() {
        let web = Some((Proto::Tcp, 443));
        let r = rules(&["allow 10.0.0.5:443/tcp", "deny 10.0.0.0/8", "deny fd00::/8"]);
        let ask = |r: &[Rule], d: Dest| decide_at(r, &d, &|ip| ip == IpAddr::from([192, 168, 1, 7]));
        assert_eq!(ask(&r, to(Kind::Other, "10.0.0.5", web)), Some(true));
        assert_eq!(ask(&r, to(Kind::Other, "10.0.0.5", Some((Proto::Udp, 443)))), Some(false));
        assert_eq!(ask(&r, to(Kind::Other, "10.0.0.5", Some((Proto::Tcp, 80)))), Some(false));
        assert_eq!(ask(&r, to(Kind::Other, "10.0.0.5", None)), Some(false), "a ping");
        assert_eq!(ask(&r, to(Kind::Other, "11.0.0.5", web)), None);
        assert_eq!(ask(&r, to(Kind::Other, "fdff::1", web)), Some(false));
        assert_eq!(ask(&r, to(Kind::Other, "64:ff9b::a00:9", web)), Some(false), "IPv4 behind NAT64");
        assert_eq!(ask(&r, to(Kind::Other, "64:ff9b::b00:9", web)), None);

        // The host and the DNS server have words of their own.
        for (kind, ip) in [(Kind::Host, "10.0.0.2"), (Kind::Dns, "10.0.0.3")] {
            assert_eq!(ask(&r, to(kind, ip, web)), None);
            assert_eq!(ask(&rules(&["deny all"]), to(kind, ip, web)), Some(false));
            assert_eq!(ask(&rules(&[&format!("deny {ip}")]), to(kind, ip, web)), Some(false));
        }
        let r = rules(&["allow dns", "deny host:1-500", "allow all:443", "deny all"]);
        assert_eq!(ask(&r, to(Kind::Dns, "10.0.0.3", Some((Proto::Udp, 53)))), Some(true));
        assert_eq!(ask(&r, to(Kind::Host, "10.0.0.2", web)), Some(false));
        assert_eq!(ask(&r, to(Kind::Other, "192.168.1.7", web)), Some(false), "the host in its own network");
        assert_eq!(ask(&r, to(Kind::Other, "192.168.1.8", web)), Some(true));
        assert_eq!(ask(&r, to(Kind::Other, "192.168.1.8", None)), Some(false));
    }

    #[test]
    fn this_computer_is_known_by_its_addresses() {
        assert!(os::is_our_address(Ipv4Addr::LOCALHOST.into()));
        assert!(!os::is_our_address(Ipv4Addr::new(192, 0, 2, 1).into()));
    }
}
