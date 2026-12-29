//! Packets for other guests, and what the workers of one guest pass to each other.

use std::ops::Range;

use super::packets::SMALL_MTU;
use super::*;
use crate::engine::ports::{FORWARD_WAIT, Turn};
use crate::protocol::cut::Cut;

/// Bytes copied to another guest between updates of its RX ring.
pub const FORWARD_BATCH: usize = 128 << 10;
/// Smaller packets are copied for another worker: that costs less than getting
/// the descriptor back from there.
pub const LEND_MIN: usize = 4096;

/// A guest's packet on its way to another port, still in its TX buffers.
pub struct Passing {
    pub port: PortId,
    pub head: Head,
    pub segs: Vec<Seg>,
}

impl Dev {
    /// Copies a broadcast to all other guests that have room for it.
    pub fn flood(&mut self, segs: &[Seg]) {
        for p in self.net.others(self.port.id) {
            let _ = self.with_port(&p, |s, q, features, _, _| {
                if s.deliver(q, features, segs) == Some(true) {
                    q.signal();
                }
            });
        }
    }

    /// Runs `f` on an RX queue of another port; None while it has none. Each
    /// worker keeps to one queue, so packets stay in order.
    fn with_port<T>(
        &mut self,
        p: &Port,
        f: impl FnOnce(&mut Self, &mut Virtqueue, Features, &Pair, &mut Turn) -> T,
    ) -> Option<T> {
        for i in [self.pair, 0] {
            let pair = &p.pairs[i];
            let side = &mut *pair.rx.lock().unwrap();
            let (Some(mem), Some(vring)) = (&side.mem, &side.vring) else { continue };
            if i > 0 && !vring.lock().unwrap().in_use(mem) {
                continue;
            }
            let mut q = Virtqueue::new(vring, mem, &mut side.signalled);
            q.leave = side.turn.leave(self.port.id, self.now, q.st.size);
            return q.ready().then(|| f(self, &mut q, side.features, pair, &mut side.turn));
        }
        None
    }

    /// Copies one packet into another guest's RX buffers. Returns whether it
    /// was delivered, or None if it has to wait for buffers.
    fn deliver(&mut self, q: &mut Virtqueue, features: Features, src: &[Seg]) -> Option<bool> {
        let merge = features.has(Features::MERGE);
        let len = segs_len(src);
        let mut h = [0u8; VNET];
        segs_read(src, 0, &mut h);
        let mut h = VirtioHeader::parse(&h);
        let cut = match h.gso {
            VirtioHeader::GSO_TCP4 => !features.has(Features::GUEST_TSO4),
            VirtioHeader::GSO_TCP6 => !features.has(Features::GUEST_TSO6),
            _ => false,
        };
        if cut {
            return self.deliver_cut(q, merge, usize::from(h.gso_size), src);
        }
        // As for what netd itself sends; see `push_ip`.
        let small = !merge && !features.has(Features::GUEST_TSO4);
        if small && len > VNET + ETH + SMALL_MTU && h.gso == VirtioHeader::GSO_NONE && Self::is_datagram(src) {
            return self.deliver_split(q, &h, src);
        }
        let start = q.st.next_avail;
        let (mut segs, mut chains) = (Vec::with_capacity(24), Vec::with_capacity(24));
        let got = q.take(len, merge, &mut segs, &mut chains);
        let fits = got >= len;
        if !fits && (merge || chains.is_empty()) {
            q.st.next_avail = start;
            return None;
        }
        let csum = h.flags & VirtioHeader::NEEDS_CSUM != 0;
        // Linux guests take everything the sender may produce; a receiver
        // that does not is only given what it can digest.
        // Checksums can be completed on the way, as sockets carry no metadata.
        let (from, at) = (VNET + usize::from(h.csum_start), usize::from(h.csum_offset));
        let complete = csum && h.gso == VirtioHeader::GSO_NONE && !features.has(Features::GUEST_CSUM);
        let gso = matches!(h.gso, VirtioHeader::GSO_NONE | VirtioHeader::GSO_TCP4 | VirtioHeader::GSO_TCP6);
        let digestible =
            if complete { from + at + 2 <= len } else { gso && (!csum || features.has(Features::GUEST_CSUM)) };
        if !fits || !digestible {
            q.st.next_avail = start;
            self.stats.fwd_dropped += 1;
            return Some(false);
        }
        segs_copy(src, &segs, len);
        if complete {
            // The field holds the sum of the pseudo header. For UDP, zero
            // would mean that there is none.
            let sum = udp::never_zero(segs_sum(&segs, from, len - from).checksum());
            segs_write(&segs, from + at, &sum.to_be_bytes());
            h = VirtioHeader::default();
        }
        h.buffers = chains.len() as u16;
        segs_write(&segs, 0, &h.bytes());
        q.publish(&fill(&chains, len));
        self.stats.fwd_pkts += 1;
        self.stats.fwd_bytes += len as u64;
        Some(true)
    }

    /// Copies a large TCP packet as several with `size` bytes of data and
    /// complete checksums. All of them have to fit, or it waits.
    fn deliver_cut(&mut self, q: &mut Virtqueue, merge: bool, size: usize, src: &[Seg]) -> Option<bool> {
        let len = segs_len(src);
        let mut b = [0u8; ETH + 60 + 60];
        let n = (len - VNET).min(b.len());
        segs_read(src, VNET, &mut b[..n]);
        let Some(cut) = Cut::new(&b[..n], len - VNET, size).filter(|c| c.count() <= usize::from(q.st.size)) else {
            self.stats.fwd_dropped += 1;
            return Some(false);
        };
        self.deliver_all(q, merge, cut.count(), src, |i| {
            let data = cut.data(i);
            let data = VNET + data.start..VNET + data.end;
            (cut.head(i, segs_sum(src, data.start, data.len())), data)
        })
    }

    /// Whether a packet is of anything but TCP, which knows how much the
    /// receiver takes.
    fn is_datagram(src: &[Seg]) -> bool {
        let mut b = [0u8; ETH + IP6 + 8];
        segs_read(src, VNET, &mut b);
        let p = &b[ETH..];
        match ethernet::read(&b).1 {
            EtherType::IP4 => p[0] == 0x45 && p[9] != Protocol::TCP.0,
            EtherType::IP6 => p[6] != Protocol::TCP.0 && (p[6] != Protocol::FRAGMENT.0 || p[IP6] != Protocol::TCP.0),
            _ => false,
        }
    }

    /// Copies a datagram to a guest whose MTU may be the usual one, in pieces.
    fn deliver_split(&mut self, q: &mut Virtqueue, h: &VirtioHeader, src: &[Seg]) -> Option<bool> {
        let mut f = vec![0u8; segs_len(src) - VNET];
        segs_read(src, VNET, &mut f);
        if h.flags & VirtioHeader::NEEDS_CSUM != 0 {
            let (from, at) = (usize::from(h.csum_start), usize::from(h.csum_offset));
            if from + at + 2 > f.len() {
                self.stats.fwd_dropped += 1;
                return Some(false);
            }
            let sum = udp::never_zero(Sum::of(&f[from..]).checksum());
            f[from + at..from + at + 2].copy_from_slice(&sum.to_be_bytes());
        }
        self.ip_id = self.ip_id.wrapping_add(1);
        let mut frames = fragments::split(f, SMALL_MTU, self.ip_id);
        self.deliver_all(q, false, frames.len(), src, |i| (std::mem::take(&mut frames[i]), 0..0))
    }

    /// Copies `n` packets, each of its own bytes and some of `src`. All of
    /// them have to fit, or they wait.
    fn deliver_all(
        &mut self,
        q: &mut Virtqueue,
        merge: bool,
        n: usize,
        src: &[Seg],
        mut part: impl FnMut(usize) -> (Vec<u8>, Range<usize>),
    ) -> Option<bool> {
        let start = q.st.next_avail;
        let mut used = Vec::with_capacity(n);
        for i in 0..n {
            let (head, data) = part(i);
            let len = VNET + head.len() + data.len();
            let (mut segs, mut chains) = (Vec::new(), Vec::new());
            if q.take(len, merge, &mut segs, &mut chains) < len {
                q.st.next_avail = start;
                if merge || chains.is_empty() {
                    return None;
                }
                self.stats.fwd_dropped += 1;
                return Some(false);
            }
            segs_write(&segs, 0, &VirtioHeader { buffers: chains.len() as u16, ..Default::default() }.bytes());
            segs_write(&segs, VNET, &head);
            let mut at = VNET + head.len();
            segs_range(src, data.start, data.len(), |p, n| {
                // SAFETY: segs_range stays inside mapped guest memory of the sender.
                segs_write(&segs, at, unsafe { std::slice::from_raw_parts(p, n) });
                at += n;
            });
            used.extend(fill(&chains, len));
        }
        q.publish(&used);
        self.stats.fwd_pkts += n as u64;
        self.stats.fwd_bytes += segs_len(src) as u64;
        Some(true)
    }

    /// Moves waiting packets to the other guests. With `idle`, asks for a
    /// wakeup where buffers are missing; returns true if some have appeared.
    pub fn forward(&mut self, txq: &mut Virtqueue, idle: bool) -> bool {
        if self.fwd.is_empty() {
            return false;
        }
        let net = self.net.clone();
        let mut waiting = VecDeque::new();
        let mut done = Vec::new();
        let mut more = false;
        while let Some(first) = self.fwd.front() {
            let id = first.port;
            let (mut batch, rest): (VecDeque<_>, VecDeque<_>) = self.fwd.drain(..).partition(|f| f.port == id);
            self.fwd = rest;
            let waited = batch.len();
            let ready = net.port(id).and_then(|port| {
                self.with_port(&port, |s, q, features, pair, turn| {
                    let mut bytes = 0;
                    while let Some(f) = batch.front() {
                        if s.deliver(q, features, &f.segs).is_none() {
                            turn.take(s.port.id, s.now);
                            if idle {
                                s.stats.fwd_waits += 1;
                                pair.wait(&s.waker);
                                more |= q.arm_dry();
                            }
                            break;
                        }
                        bytes += segs_len(&f.segs);
                        done.push(f.head.into());
                        batch.pop_front();
                        if bytes >= FORWARD_BATCH {
                            // Both guests can go on while the rest is copied.
                            bytes = 0;
                            q.signal();
                            s.held -= done.len();
                            txq.publish(&done);
                            done.clear();
                        }
                    }
                    q.signal();
                    if batch.is_empty() && turn.end(s.port.id) {
                        pair.inbox.rouse();
                    }
                })
            });
            if ready.is_none() {
                self.stats.fwd_dropped += batch.len() as u64;
                done.extend(batch.drain(..).map(|f| Used::from(f.head)));
            }
            if batch.is_empty() {
                self.full.remove(&id);
                continue;
            }
            let now = self.now;
            let since = self.full.entry(id).or_insert(now);
            if batch.len() < waited {
                *since = now;
            }
            if now.saturating_duration_since(*since) < FORWARD_WAIT {
                waiting.extend(batch);
            } else {
                // It has stopped. Until it goes on, others need not wait too.
                self.stats.fwd_dropped += batch.len() as u64;
                done.extend(batch.drain(..).map(|f| Used::from(f.head)));
            }
        }
        self.fwd = waiting;
        self.fwd_at = Some(self.now);
        self.held -= done.len();
        txq.publish(&done);
        if txq.signal() {
            self.stats.tx_irqs += 1;
        }
        more
    }

    /// Finds the flow of a packet, passing the packet on if another worker is
    /// in charge (Err: whether `head` stays in use). With `claim`, a flow that
    /// nobody has is now ours. `known` finds it among ours.
    pub fn lookup<T>(
        &mut self,
        proto: Proto,
        flow: Flow,
        segs: &[Seg],
        claim: bool,
        head: Option<Head>,
        known: impl Fn(&Self) -> Option<T>,
    ) -> Result<Option<T>, bool> {
        if let Some(tok) = known(self) {
            return Ok(Some(tok));
        }
        match self.port.owner(&(proto, flow), self.pair, claim) {
            None => Ok(None),
            Some(p) if p == self.pair => {
                // On its way here.
                for m in self.me().inbox.take_flows() {
                    self.adopt(m);
                }
                Ok(known(self))
            }
            Some(p) => {
                let lent = head.filter(|_| segs_len(segs) >= LEND_MIN).zip(self.mem.clone());
                let held = lent.is_some();
                let data = if let Some(mut l) = self.loan.take() {
                    l.segs = segs.to_vec();
                    Data::Loan(l)
                } else if let Some((head, mem)) = lent {
                    let term = self.me().inbox.term();
                    self.stats.lent += 1;
                    Data::Loan(Box::new(Loan {
                        segs: segs.to_vec(),
                        head,
                        port: self.port.clone(),
                        pair: self.pair,
                        term,
                        _mem: mem,
                    }))
                } else {
                    let mut d = vec![0u8; segs_len(segs)].into_boxed_slice();
                    segs_read(segs, 0, &mut d);
                    Data::Copy(d)
                };
                self.stats.relayed += 1;
                self.fwd_at = Some(self.now);
                self.port.pairs[p].inbox.send(Msg::Packet { from: self.pair, data });
                Err(held)
            }
        }
    }

    /// Handles what other workers have sent.
    pub fn receive(&mut self) {
        // Flows first: one that has left and come back follows packets for it.
        let (msgs, returned) = self.me().inbox.take();
        self.orphans.extend(returned.into_iter().map(Used::from));
        let (packets, flows): (VecDeque<_>, VecDeque<_>) =
            msgs.into_iter().partition(|m| matches!(m, Msg::Packet { .. }));
        flows.into_iter().for_each(|m| self.adopt(m));
        for m in packets {
            let Msg::Packet { from, data } = m else { unreachable!("only packets are left") };
            self.stats.tx_pkts += 1;
            self.from = Some(from);
            match data {
                Data::Copy(mut d) => {
                    self.on_packet(&[Seg { ptr: d.as_mut_ptr(), len: d.len() }], None);
                }
                Data::Loan(mut l) => {
                    let segs = std::mem::take(&mut l.segs);
                    self.loan = Some(l);
                    self.on_packet(&segs, None);
                    self.loan = None;
                }
            }
            self.from = None;
            if let Some(what) = self.moving.take() {
                self.migrate(what, from);
            }
        }
    }

    fn adopt(&mut self, m: Msg) {
        self.stats.moved += 1;
        match m {
            Msg::Tcp(c) => match self.add_tcp(*c) {
                Ok(tok) => self.mark(tok),
                Err(e) => eprintln!("netd: watching a socket: {e}"),
            },
            Msg::Udp(u) => {
                self.add_udp(u);
            }
            Msg::Packet { .. } => unreachable!("not a flow"),
        }
    }

    /// Hands a flow to another worker.
    pub fn migrate(&mut self, what: Moving, to: usize) {
        match what {
            Moving::Tcp(tok) => self.migrate_tcp(tok, to),
            Moving::Udp(tok) => self.migrate_udp(tok, to),
        }
    }

    fn migrate_udp(&mut self, tok: UdpId, to: usize) {
        if let Some(u) = self.udp.remove(&tok) {
            if let Some(s) = u.sock.own() {
                self.poller.remove(s.as_raw_fd());
            }
            self.udp_flows.remove(&u.flow);
            self.port.hand_over((Proto::Udp, u.flow), to, Msg::Udp(Udp { foreign: 0, ..u }));
        }
    }

    fn migrate_tcp(&mut self, tok: TcpId, to: usize) {
        self.settle(tok);
        if let Some(mut c) = self.tcp.remove(&tok) {
            self.poller.remove(c.fd.as_raw_fd());
            self.tcp_flows.remove(&c.flow);
            // The descriptors belong to this worker's queue.
            c.unhold(&mut self.orphans);
            c.queued = false;
            c.later = false;
            c.foreign = 0;
            c.settled_at = self.now;
            self.port.hand_over((Proto::Tcp, c.flow), to, Msg::Tcp(Box::new(c)));
        }
    }
}
