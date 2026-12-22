//! The virtual network that connects guests: one port per guest, MAC
//! learning, and access to each port's RX queues for the other ports.
//!
//! Every queue pair of a port has its own worker thread. A worker holds its
//! own TX queue and at most one RX queue (its own or another's) at a time, so
//! workers that send to each other cannot deadlock. The locks for flows and
//! inboxes are only held for a moment, with nothing else taken under them but
//! an inbox under the flows.
//!
//! A flow belongs to the worker listed in its port's `flows`. Packets that
//! arrive on another queue are passed to that worker's inbox.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, RwLock};

use vhost_user_backend::{VringRwLock, VringT};
use virtio_queue::QueueT;
use vm_memory::{GuestAddressSpace, GuestMemoryAtomic, GuestMemoryMmap};

use super::{Key, MAX_PAIRS, OUR_MAC, Tcp, Udp};
use super::wire::Mac;

/// A guest with many bridged interfaces must not fill the table for others.
const MAX_MACS: usize = 1024;
/// Packets waiting in an inbox; beyond that they are lost.
const MAX_INBOX: usize = 1024;

/// What it takes to put packets into a guest's RX queue.
#[derive(Default)]
pub struct RxSide {
    pub vring: Option<VringRwLock>,
    pub mem: Option<GuestMemoryAtomic<GuestMemoryMmap>>,
    pub features: u64,
    /// Used index when the guest was last considered for an interrupt.
    pub signalled: Option<u16>,
}

/// Something for another worker of the same guest.
pub enum Msg {
    /// A packet, virtio-net header included, that arrived on queue pair `from`.
    Packet { from: usize, data: Box<[u8]> },
    /// Flows that move there for good.
    Tcp(Box<Tcp>),
    Udp(Udp),
}

// SAFETY: a connection's raw pointers refer to memory it owns by the time it
// is sent (see Dev::migrate).
unsafe impl Send for Msg {}

pub struct Inbox {
    msgs: Mutex<VecDeque<Msg>>,
    pending: AtomicBool,
    asleep: AtomicBool,
    wake: Mutex<Option<Arc<OwnedFd>>>,
}

impl Inbox {
    fn new() -> Self {
        Inbox { msgs: Mutex::default(), pending: AtomicBool::new(false), asleep: AtomicBool::new(true), wake: Mutex::default() }
    }

    /// Starts over for a new worker, which is woken through `wake`.
    pub fn reset(&self, wake: Option<Arc<OwnedFd>>) {
        self.msgs.lock().unwrap().clear();
        self.pending.store(false, Ordering::SeqCst);
        self.asleep.store(true, Ordering::SeqCst);
        *self.wake.lock().unwrap() = wake;
    }

    /// Returns false if the message was lost.
    pub fn send(&self, m: Msg) -> bool {
        {
            let mut q = self.msgs.lock().unwrap();
            if q.len() >= MAX_INBOX && matches!(m, Msg::Packet { .. }) {
                return false;
            }
            q.push_back(m);
            self.pending.store(true, Ordering::SeqCst);
        }
        fence(Ordering::SeqCst);
        if self.asleep.load(Ordering::SeqCst) && self.asleep.swap(false, Ordering::SeqCst)
            && let Some(fd) = &*self.wake.lock().unwrap()
        {
            unsafe { libc::eventfd_write(fd.as_raw_fd(), 1) };
        }
        true
    }

    pub fn take(&self) -> VecDeque<Msg> {
        if !self.pending.load(Ordering::Acquire) {
            return VecDeque::new();
        }
        let mut q = self.msgs.lock().unwrap();
        self.pending.store(false, Ordering::SeqCst);
        std::mem::take(&mut *q)
    }

    /// Takes only the flows, leaving packets for later.
    pub fn take_flows(&self) -> Vec<Msg> {
        let mut q = self.msgs.lock().unwrap();
        let (packets, flows): (VecDeque<_>, Vec<_>) = {
            let mut packets = VecDeque::new();
            let mut flows = Vec::new();
            for m in q.drain(..) {
                if matches!(m, Msg::Packet { .. }) { packets.push_back(m) } else { flows.push(m) }
            }
            (packets, flows)
        };
        *q = packets;
        flows
    }

    pub fn awake(&self) {
        self.asleep.store(false, Ordering::SeqCst);
    }

    /// Announces that messages need a wakeup from now on; false if there are
    /// some already.
    pub fn sleep(&self) -> bool {
        self.asleep.store(true, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        if self.pending.load(Ordering::SeqCst) {
            self.awake();
            return false;
        }
        true
    }
}

/// One queue pair, and the worker that serves it.
pub struct Pair {
    pub rx: Mutex<RxSide>,
    /// Workers waiting for the guest to add RX buffers.
    waiters: Mutex<Vec<Arc<OwnedFd>>>,
    waiting: AtomicBool,
    pub inbox: Inbox,
    /// Connections that are moving much data.
    pub load: AtomicUsize,
}

/// Protocol (UDP or not) and addresses.
pub type Flow = (bool, Key);

pub struct Port {
    pub index: usize,
    pub ip: Ipv4Addr,
    pub pairs: Vec<Pair>,
    /// The guest's own addresses as last seen.
    pub guest: Mutex<(Mac, Ipv4Addr)>,
    /// The queue pair in charge of each flow.
    flows: Mutex<HashMap<Flow, usize>>,
}

impl Port {
    fn new(index: usize, ip: Ipv4Addr) -> Self {
        let pair = |_| Pair { rx: Mutex::default(), waiters: Mutex::default(), waiting: AtomicBool::new(false), inbox: Inbox::new(), load: AtomicUsize::new(0) };
        Port { index, ip, pairs: (0..MAX_PAIRS).map(pair).collect(), guest: Mutex::new(([0xff; 6], ip)), flows: Mutex::default() }
    }

    /// Who is in charge of a flow; with `claim`, `pair` is from now on if
    /// nobody was.
    pub fn owner(&self, flow: &Flow, pair: usize, claim: bool) -> Option<usize> {
        let mut f = self.flows.lock().unwrap();
        let o = f.get(flow).copied();
        if o.is_none() && claim {
            f.insert(*flow, pair);
        }
        o
    }

    pub fn release(&self, flow: &Flow, pair: usize) {
        let mut f = self.flows.lock().unwrap();
        if f.get(flow) == Some(&pair) {
            f.remove(flow);
        }
    }

    pub fn release_all(&self, pair: usize) {
        self.flows.lock().unwrap().retain(|_, p| *p != pair);
    }

    /// Gives a flow to another worker. Whoever learns of the new owner sends
    /// it packets only after the flow itself.
    pub fn hand_over(&self, flow: Flow, to: usize, m: Msg) {
        let mut f = self.flows.lock().unwrap();
        f.insert(flow, to);
        self.pairs[to].inbox.send(m);
    }
}

impl Pair {
    /// Whether the guest uses this queue pair: Linux leaves those beyond its
    /// number of CPUs without buffers.
    pub fn active(&self) -> bool {
        let side = self.rx.lock().unwrap();
        let (Some(v), Some(mem)) = (&side.vring, &side.mem) else { return false };
        let v = v.get_ref();
        v.is_enabled() && in_use(v.get_queue(), &mem.memory())
    }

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

/// Whether a queue is running and has been given buffers.
pub fn in_use(q: &virtio_queue::Queue, mem: &GuestMemoryMmap) -> bool {
    q.ready() && q.avail_idx(mem, Ordering::Relaxed).is_ok_and(|i| i.0 != 0)
}

pub struct Net {
    pub ports: Vec<Arc<Port>>,
    macs: RwLock<HashMap<Mac, usize>>,
}

impl Net {
    pub fn new(ips: impl IntoIterator<Item = Ipv4Addr>) -> Arc<Self> {
        let port = |(index, ip)| Arc::new(Port::new(index, ip));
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
        let p = &self.ports[port];
        for q in &p.pairs {
            *q.rx.lock().unwrap() = RxSide::default();
            q.wake_waiters();
            q.inbox.reset(None);
        }
        p.flows.lock().unwrap().clear();
        *p.guest.lock().unwrap() = ([0xff; 6], p.ip);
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
