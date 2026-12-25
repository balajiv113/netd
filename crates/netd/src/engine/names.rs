//! The host names that netd itself answers for.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use super::ports::Port;
use super::switch::Attached;
use crate::protocol::dns::DOMAIN;

/// All in lower case and without a final dot.
#[derive(Default)]
pub struct Names {
    /// Those that were added. They come first.
    added: RwLock<HashMap<String, IpAddr>>,
    guests: RwLock<HashMap<String, Arc<Port>>>,
}

impl Names {
    pub fn add(&self, name: String, ip: IpAddr) {
        self.added.write().unwrap().insert(name, ip);
    }

    pub fn remove(&self, name: &str) -> bool {
        self.added.write().unwrap().remove(name).is_some()
    }

    pub fn added(&self) -> BTreeMap<String, IpAddr> {
        self.added.read().unwrap().iter().map(|(n, ip)| (n.clone(), *ip)).collect()
    }

    /// All guests that there are; the first of two that only differ in case.
    pub fn set_guests<'a>(&self, guests: impl DoubleEndedIterator<Item = (&'a str, &'a Attached)>) {
        *self.guests.write().unwrap() = guests.rev().map(|(n, g)| (n.to_ascii_lowercase(), g.port.clone())).collect();
    }

    /// A guest `web` is `web.internal`, and also `web` for clients that do not
    /// add the domain they get over DHCP.
    pub fn find(&self, name: &str) -> Option<Vec<IpAddr>> {
        if let Some(ip) = self.added.read().unwrap().get(name) {
            return Some(vec![*ip]);
        }
        let guest = match name.strip_suffix(DOMAIN).and_then(|n| n.strip_suffix('.')) {
            Some(n) => n,
            // One with dots may be that of somebody else.
            None if name.contains('.') => return None,
            None => name,
        };
        let port = self.guests.read().unwrap().get(guest)?.clone();
        let ip6 = *port.guest6.lock().unwrap();
        Some([Some(IpAddr::V4(port.ip)), ip6.map(IpAddr::V6)].into_iter().flatten().collect())
    }
}
