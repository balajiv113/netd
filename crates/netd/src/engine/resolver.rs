//! Where the guests' DNS queries go.

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// How long an answer about the host's nameserver holds.
const FRESH: Duration = Duration::from_secs(1);

/// A nameserver that was asked for, or the host's first one. That one changes
/// while netd runs, with another Wi-Fi or a VPN.
pub struct Resolver {
    fixed: Option<SocketAddr>,
    conf: PathBuf,
    last: Cell<Option<(SocketAddr, Instant)>>,
}

impl Resolver {
    pub fn new(fixed: Option<SocketAddr>) -> Self {
        Self::of(fixed, "/etc/resolv.conf".into())
    }

    fn of(fixed: Option<SocketAddr>, conf: PathBuf) -> Self {
        Resolver { fixed, conf, last: Cell::new(None) }
    }

    pub fn get(&self, now: Instant) -> SocketAddr {
        if let Some(a) = self.fixed {
            return a;
        }
        if let Some((a, _)) = self.last.get().filter(|(_, at)| now.saturating_duration_since(*at) < FRESH) {
            return a;
        }
        // Without one, as while the host has no network, the last one stays.
        let a = self.read().or(self.last.get().map(|l| l.0)).unwrap_or((Ipv4Addr::LOCALHOST, 53).into());
        self.last.set(Some((a, now)));
        a
    }

    fn read(&self) -> Option<SocketAddr> {
        let conf = std::fs::read_to_string(&self.conf).ok()?;
        let ip = conf.lines().find_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("nameserver")).then(|| w.next()?.parse::<IpAddr>().ok()).flatten()
        })?;
        Some(SocketAddr::new(ip, 53))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_host() {
        let conf = std::env::temp_dir().join(format!("netd-resolv-{}", std::process::id()));
        let write = |s: &str| std::fs::write(&conf, s).unwrap();
        let r = Resolver::of(None, conf.clone());
        let t = Instant::now();
        let at = |secs| r.get(t + Duration::from_secs(secs)).to_string();
        assert_eq!(at(0), "127.0.0.1:53");
        write("# home\nsearch lan\nnameserver 10.0.0.1\nnameserver 10.0.0.2\n");
        assert_eq!(at(2), "10.0.0.1:53");
        write("nameserver fd00::1\n");
        assert_eq!(at(2), "10.0.0.1:53");
        assert_eq!(at(4), "[fd00::1]:53");
        write("");
        assert_eq!(at(6), "[fd00::1]:53");
        std::fs::remove_file(&conf).unwrap();
        assert_eq!(at(8), "[fd00::1]:53");
        let fixed = "1.1.1.1:5353".parse().unwrap();
        assert_eq!(Resolver::of(Some(fixed), conf.clone()).get(t), fixed);
    }
}
