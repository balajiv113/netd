//! The virtual network that connects guests: one port per guest, MAC
//! learning, and access to each port's RX queue for the other ports.
//!
//! Every port has its own worker thread. A worker holds its own TX queue and
//! at most one RX queue (its own or another port's) at a time, so workers
//! that send to each other cannot deadlock.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use vhost_user_backend::VringRwLock;
use vm_memory::{GuestMemoryAtomic, GuestMemoryMmap};

use super::OUR_MAC;
use super::wire::Mac;

/// A guest with many bridged interfaces must not fill the table for others.
const MAX_MACS: usize = 1024;

/// What it takes to put packets into a guest's RX queue.
#[derive(Default)]
pub struct RxSide {
    pub vring: Option<VringRwLock>,
    pub mem: Option<GuestMemoryAtomic<GuestMemoryMmap>>,
    pub features: u64,
    /// Used index when the guest was last considered for an interrupt.
    pub signalled: Option<u16>,
}

pub struct Port {
    pub index: usize,
    pub ip: Ipv4Addr,
    pub rx: Mutex<RxSide>,
    /// Workers waiting for the guest to add RX buffers.
    waiters: Mutex<Vec<Arc<OwnedFd>>>,
    waiting: AtomicBool,
}

impl Port {
    /// Has `fd` written when the guest next kicks its RX queue.
    pub fn wait(&self, fd: &Arc<OwnedFd>) {
        let mut w = self.waiters.lock().unwrap();
        if !w.iter().any(|x| Arc::ptr_eq(x, fd)) {
            w.push(fd.clone());
        }
        self.waiting.store(true, Ordering::Release);
    }

    pub fn wake_waiters(&self) {
        if !self.waiting.load(Ordering::Acquire) {
            return;
        }
        let mut w = self.waiters.lock().unwrap();
        self.waiting.store(false, Ordering::Release);
        for fd in w.drain(..) {
            unsafe { libc::eventfd_write(fd.as_raw_fd(), 1) };
        }
    }
}

pub struct Net {
    pub ports: Vec<Arc<Port>>,
    macs: RwLock<HashMap<Mac, usize>>,
}

impl Net {
    pub fn new(ips: impl IntoIterator<Item = Ipv4Addr>) -> Arc<Self> {
        let port = |(index, ip)| {
            Arc::new(Port { index, ip, rx: Mutex::default(), waiters: Mutex::default(), waiting: AtomicBool::new(false) })
        };
        Arc::new(Net { ports: ips.into_iter().enumerate().map(port).collect(), macs: RwLock::default() })
    }

    /// Records where a MAC address lives. Addresses in use at another port,
    /// and netd's own, cannot be taken over.
    pub fn learn(&self, mac: Mac, port: usize) -> bool {
        if mac == OUR_MAC {
            return false;
        }
        let mut m = self.macs.write().unwrap();
        if let Some(&p) = m.get(&mac) {
            return p == port;
        }
        if m.len() >= MAX_MACS {
            return false;
        }
        m.insert(mac, port);
        true
    }

    pub fn find(&self, mac: &Mac) -> Option<usize> {
        self.macs.read().unwrap().get(mac).copied()
    }

    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.ports.iter().any(|p| p.ip == ip)
    }

    /// The guest is gone: forget its addresses and its memory.
    pub fn detach(&self, port: usize) {
        self.macs.write().unwrap().retain(|_, p| *p != port);
        *self.ports[port].rx.lock().unwrap() = RxSide::default();
        self.ports[port].wake_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_stay_with_their_port() {
        let n = Net::new([Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]);
        let mac = [2, 0, 0, 0, 0, 9];
        assert!(n.learn(mac, 0) && n.learn(mac, 0));
        assert!(!n.learn(mac, 1), "another guest must not hijack the address");
        assert!(!n.learn(OUR_MAC, 1));
        n.detach(0);
        assert_eq!(n.find(&mac), None);
        assert!(n.learn(mac, 1));
    }
}
