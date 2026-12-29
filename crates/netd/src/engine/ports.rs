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

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use super::{Flow, MAX_PAIRS, OUR_MAC, Proto, Rule, Tcp, UNKNOWN, Udp};
use crate::protocol::ethernet::Mac;
use crate::protocol::fragments::Pieces;
use crate::system::Waker;
use crate::vm::memory::Mem;
use crate::vm::ring::{Head, Vring};
use crate::vm::seg::{Seg, segs_len, segs_read};
use crate::vm::virtio::Features;

/// A guest with many bridged interfaces must not fill the table for others.
const MAX_MACS: usize = 1024;
/// Packets waiting in an inbox; beyond that they are lost.
const MAX_INBOX: usize = 1024;

/// What it takes to put packets into a guest's RX queue.
#[derive(Default)]
pub struct RxSide {
    pub vring: Option<Arc<Mutex<Vring>>>,
    pub mem: Option<Arc<Mem>>,
    pub features: Features,
    /// Used index when the guest was last considered for an interrupt.
    pub signalled: Option<u16>,
    pub turn: Turn,
}

/// How long packets wait for another guest that takes none.
pub const FORWARD_WAIT: Duration = Duration::from_millis(100);

/// Whom new RX buffers are for when several want them. Without it, whoever is
/// busiest gets all, and the packets of the others wait until they are dropped.
#[derive(Default)]
pub struct Turn {
    of: Option<(PortId, Instant)>,
    /// Somebody went without buffers for it.
    waited: bool,
}

impl Turn {
    /// At most: packets do not wait for longer.
    const LASTS: Duration = FORWARD_WAIT;

    fn is_free(&self, me: PortId, now: Instant) -> bool {
        self.of.is_none_or(|(p, at)| p == me || now.saturating_duration_since(at) >= Self::LASTS)
    }

    /// How many of a queue's `size` buffers `me` has to leave: enough for a
    /// packet of any size.
    pub fn leave(&mut self, me: PortId, now: Instant, size: u16) -> u16 {
        if self.is_free(me, now) {
            return 0;
        }
        self.waited = true;
        (size / 4).max(48).min(size / 2)
    }

    /// `me` found no buffers, and has the next turn unless someone else does.
    pub fn take(&mut self, me: PortId, now: Instant) {
        if self.is_free(me, now) {
            self.of = Some((me, now));
        }
    }

    /// `me` has got what it needs. Returns whether others wait for the rest.
    pub fn end(&mut self, me: PortId) -> bool {
        self.of.take_if(|(p, _)| *p == me).is_some() && std::mem::take(&mut self.waited)
    }
}

/// Something for another worker of the same guest.
pub enum Msg {
    /// A packet, virtio-net header included, that arrived on queue pair `from`.
    Packet {
        from: usize,
        data: Data,
    },
    /// Flows that move there for good.
    Tcp(Box<Tcp>),
    Udp(Udp),
}

pub enum Data {
    Copy(Box<[u8]>),
    Loan(Box<Loan>),
}

/// A packet that is still where the guest has put it. The TX descriptor goes
/// back to the worker of its queue when this is dropped, wherever that happens.
pub struct Loan {
    pub segs: Vec<Seg>,
    pub head: Head,
    pub port: Arc<Port>,
    pub pair: usize,
    /// As told by `Inbox::term`.
    pub term: u32,
    /// Only to keep the memory mapped.
    pub _mem: Arc<Mem>,
}

impl Loan {
    pub fn copy(&self) -> Box<[u8]> {
        let mut data = vec![0u8; segs_len(&self.segs)].into_boxed_slice();
        segs_read(&self.segs, 0, &mut data);
        data
    }
}

impl Drop for Loan {
    fn drop(&mut self) {
        self.port.pairs[self.pair].inbox.give_back(self.term, self.head);
    }
}

// SAFETY: a connection's raw pointers refer to memory it owns by the time it
// is sent (see Dev::migrate), and a loan's to memory that it keeps mapped.
unsafe impl Send for Msg {}

pub struct Inbox {
    msgs: Mutex<VecDeque<Msg>>,
    /// Descriptors of loans that have ended, and the term of the present ones.
    /// The queue has started over since those of other terms.
    back: Mutex<(u32, Vec<Head>)>,
    pending: AtomicBool,
    asleep: AtomicBool,
    wake: Mutex<Option<Arc<Waker>>>,
}

impl Inbox {
    fn new() -> Self {
        Inbox {
            msgs: Mutex::default(),
            back: Mutex::default(),
            pending: AtomicBool::new(false),
            asleep: AtomicBool::new(true),
            wake: Mutex::default(),
        }
    }

    /// Starts over for a new worker, which is woken through `wake`.
    pub fn reset(&self, wake: Option<Arc<Waker>>) {
        self.msgs.lock().unwrap().clear();
        self.end_term();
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
        self.rouse();
        true
    }

    fn give_back(&self, term: u32, head: Head) {
        {
            let mut b = self.back.lock().unwrap();
            if b.0 != term {
                return;
            }
            b.1.push(head);
            self.pending.store(true, Ordering::SeqCst);
        }
        self.rouse();
    }

    pub fn term(&self) -> u32 {
        self.back.lock().unwrap().0
    }

    /// Descriptors that are still out are not to come back.
    pub fn end_term(&self) {
        let mut b = self.back.lock().unwrap();
        b.0 = b.0.wrapping_add(1);
        b.1.clear();
    }

    /// Descriptors that have come back.
    pub fn returned(&self) -> Vec<Head> {
        std::mem::take(&mut self.back.lock().unwrap().1)
    }

    /// Copies the packets that are on loan from a queue pair.
    pub fn end_loans(&self, pair: usize) {
        for m in self.msgs.lock().unwrap().iter_mut() {
            if let Msg::Packet { data, .. } = m
                && let Data::Loan(l) = data
                && l.pair == pair
            {
                *data = Data::Copy(l.copy());
            }
        }
    }

    pub fn rouse(&self) {
        fence(Ordering::SeqCst);
        if self.asleep.load(Ordering::SeqCst)
            && self.asleep.swap(false, Ordering::SeqCst)
            && let Some(w) = &*self.wake.lock().unwrap()
        {
            w.wake();
        }
    }

    /// Messages, and descriptors that have come back.
    pub fn take(&self) -> (VecDeque<Msg>, Vec<Head>) {
        if !self.pending.load(Ordering::Acquire) {
            return Default::default();
        }
        let msgs = {
            let mut q = self.msgs.lock().unwrap();
            self.pending.store(false, Ordering::SeqCst);
            std::mem::take(&mut *q)
        };
        (msgs, self.returned())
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
    waiters: Mutex<Vec<Arc<Waker>>>,
    waiting: AtomicBool,
    pub inbox: Inbox,
    /// Connections that are moving much data.
    pub load: AtomicUsize,
}

/// Of TCP and UDP together; pings count as UDP.
type AnyFlow = (Proto, Flow);

/// Names a guest's port. No other guest gets the same later.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PortId(pub(in crate::engine) usize);

#[cfg(test)]
impl PortId {
    pub const FIRST: Self = PortId(0);
}

pub struct Port {
    pub id: PortId,
    pub ip: Ipv4Addr,
    pub pairs: Vec<Pair>,
    /// The guest's own addresses as last seen.
    pub guest: Mutex<(Mac, Ipv4Addr)>,
    /// And its IPv6 address, once it is known.
    pub guest6: Mutex<Option<Ipv6Addr>>,
    /// The queue pair in charge of each flow.
    flows: Mutex<HashMap<AnyFlow, usize>>,
    /// Of packets from the guest.
    pub pieces: Mutex<Pieces>,
    /// For what the guest opens; these go before those of the network.
    pub rules: RwLock<Vec<Rule>>,
}

impl Port {
    fn new(id: PortId, ip: Ipv4Addr) -> Self {
        let pair = |_| Pair {
            rx: Mutex::default(),
            waiters: Mutex::default(),
            waiting: AtomicBool::new(false),
            inbox: Inbox::new(),
            load: AtomicUsize::new(0),
        };
        Port {
            id,
            ip,
            pairs: (0..MAX_PAIRS).map(pair).collect(),
            guest: Mutex::new((UNKNOWN, ip)),
            guest6: Mutex::default(),
            flows: Mutex::default(),
            pieces: Mutex::default(),
            rules: RwLock::default(),
        }
    }

    /// Who is in charge of a flow; with `claim`, `pair` is from now on if
    /// nobody was.
    pub fn owner(&self, flow: &AnyFlow, pair: usize, claim: bool) -> Option<usize> {
        let mut f = self.flows.lock().unwrap();
        let o = f.get(flow).copied();
        if o.is_none() && claim {
            f.insert(*flow, pair);
        }
        o
    }

    pub fn release(&self, flow: &AnyFlow, pair: usize) {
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
    pub fn hand_over(&self, flow: AnyFlow, to: usize, m: Msg) {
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
        v.lock().unwrap().in_use(mem)
    }

    /// Has `waker` used when the guest next kicks its RX queue.
    pub fn wait(&self, waker: &Arc<Waker>) {
        let mut w = self.waiters.lock().unwrap();
        if !w.iter().any(|x| Arc::ptr_eq(x, waker)) {
            w.push(waker.clone());
        }
        self.waiting.store(true, Ordering::Release);
    }

    pub fn wake_waiters(&self) {
        if !self.waiting.load(Ordering::Acquire) {
            return;
        }
        let mut w = self.waiters.lock().unwrap();
        self.waiting.store(false, Ordering::Release);
        for x in w.drain(..) {
            x.wake();
        }
    }
}

pub struct Net {
    ports: RwLock<BTreeMap<PortId, Arc<Port>>>,
    last: AtomicUsize,
    macs: RwLock<HashMap<Mac, PortId>>,
    /// For what all guests open.
    pub rules: RwLock<Vec<Rule>>,
}

impl Net {
    pub fn new(ips: impl IntoIterator<Item = Ipv4Addr>) -> Arc<Self> {
        let net = Arc::new(Net {
            ports: RwLock::default(),
            last: AtomicUsize::new(0),
            macs: RwLock::default(),
            rules: RwLock::default(),
        });
        ips.into_iter().for_each(|ip| drop(net.add(ip, vec![])));
        net
    }

    pub fn add(&self, ip: Ipv4Addr, rules: Vec<Rule>) -> Arc<Port> {
        let p = Arc::new(Port::new(PortId(self.last.fetch_add(1, Ordering::Relaxed)), ip));
        *p.rules.write().unwrap() = rules;
        self.ports.write().unwrap().insert(p.id, p.clone());
        p
    }

    /// The guest is gone for good.
    pub fn remove(&self, port: PortId) {
        self.detach(port);
        self.ports.write().unwrap().remove(&port);
    }

    pub fn port(&self, port: PortId) -> Option<Arc<Port>> {
        self.ports.read().unwrap().get(&port).cloned()
    }

    /// All ports but one.
    pub fn others(&self, port: PortId) -> Vec<Arc<Port>> {
        self.ports.read().unwrap().values().filter(|p| p.id != port).cloned().collect()
    }

    /// Records where a MAC address lives. Addresses in use at another port,
    /// and netd's own, cannot be taken over.
    pub fn learn(&self, mac: Mac, port: PortId) -> bool {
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

    pub fn find(&self, mac: &Mac) -> Option<PortId> {
        self.macs.read().unwrap().get(mac).copied()
    }

    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.ports.read().unwrap().values().any(|p| p.ip == ip)
    }

    /// The guest is gone: forget its addresses and its memory.
    pub fn detach(&self, port: PortId) {
        self.macs.write().unwrap().retain(|_, p| *p != port);
        let Some(p) = self.port(port) else { return };
        for q in &p.pairs {
            *q.rx.lock().unwrap() = RxSide::default();
            q.wake_waiters();
            q.inbox.reset(None);
        }
        p.flows.lock().unwrap().clear();
        *p.pieces.lock().unwrap() = Pieces::default();
        *p.guest.lock().unwrap() = (UNKNOWN, p.ip);
        *p.guest6.lock().unwrap() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_stay_with_their_port() {
        let n = Net::new([Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]);
        let mac = Mac([2, 0, 0, 0, 0, 9]);
        assert!(n.learn(mac, PortId(0)) && n.learn(mac, PortId(0)));
        assert!(!n.learn(mac, PortId(1)), "another guest must not hijack the address");
        assert!(!n.learn(OUR_MAC, PortId(1)));
        n.detach(PortId(0));
        assert_eq!(n.find(&mac), None);
        assert!(n.learn(mac, PortId(1)));
        n.remove(PortId(1));
        assert_eq!((n.find(&mac), n.owns_ip(Ipv4Addr::new(10, 0, 0, 2))), (None, false));
        assert_eq!(n.add(Ipv4Addr::new(10, 0, 0, 2), vec![]).id, PortId(2));
        assert_eq!(n.others(PortId(2)).iter().map(|p| p.id).collect::<Vec<_>>(), [PortId(0)]);
    }
}
