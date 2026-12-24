//! Packets for other guests, and what the workers of one guest pass to each other.

use super::*;

/// How long packets wait for another guest's RX buffers.
pub(super) const FORWARD_WAIT: Duration = Duration::from_millis(100);
/// Bytes copied to another guest between updates of its RX ring.
pub(super) const FORWARD_BATCH: usize = 128 << 10;
/// Smaller packets are copied for another worker: that costs less than getting
/// the descriptor back from there.
pub(super) const LEND_MIN: usize = 4096;

/// A guest's packet on its way to another port, still in its TX buffers.
pub(super) struct Passing {
    pub port: usize,
    pub head: u16,
    pub segs: Vec<Seg>,
    pub since: Instant,
}

impl Dev {
    /// Copies a broadcast to all other guests that have room for it.
    pub(in crate::engine) fn flood(&mut self, segs: &[Seg]) {
        for p in self.net.others(self.port.index) {
            let _ = self.with_port(&p, |s, q, features, _| {
                if s.deliver(q, features, segs) == Some(true) {
                    q.signal();
                }
            });
        }
    }

    /// Runs `f` on an RX queue of another port; None while it has none. Each
    /// worker keeps to one queue, so packets stay in order.
    fn with_port<T>(&mut self, p: &Port, f: impl FnOnce(&mut Self, &mut Queue, u64, &Pair) -> T) -> Option<T> {
        for i in [self.pair, 0] {
            let pair = &p.pairs[i];
            let side = &mut *pair.rx.lock().unwrap();
            let (Some(mem), Some(vring)) = (&side.mem, &side.vring) else { continue };
            if i > 0 && !vring.lock().unwrap().in_use(mem) {
                continue;
            }
            let mut q = Queue::new(vring, mem, &mut side.signalled);
            return q.ready().then(|| f(self, &mut q, side.features, pair));
        }
        None
    }

    /// Copies one packet into another guest's RX buffers. Returns whether it
    /// was delivered, or None if it has to wait for buffers.
    fn deliver(&mut self, q: &mut Queue, features: u64, src: &[Seg]) -> Option<bool> {
        let has = |f: u32| features & (1 << f) != 0;
        let merge = has(vn::F_MRG_RXBUF);
        let len = segs_len(src);
        let mut h = [0u8; VNET];
        segs_read(src, 0, &mut h);
        let start = q.st.next_avail;
        let (mut segs, mut chains) = (Vec::with_capacity(24), Vec::with_capacity(24));
        let got = q.take(len, merge, &mut segs, &mut chains);
        let fits = got >= len;
        if !fits && (merge || chains.is_empty()) {
            q.st.next_avail = start;
            return None;
        }
        let csum = h[0] & vn::HDR_F_NEEDS_CSUM != 0;
        // Linux guests take everything the sender may produce; a receiver
        // that does not is only given what it can digest.
        // Checksums can be completed on the way, as sockets carry no metadata.
        let (from, at) = (VNET + usize::from(u16::from_le_bytes([h[6], h[7]])), usize::from(u16::from_le_bytes([h[8], h[9]])));
        let complete = csum && h[1] == 0 && !has(vn::F_GUEST_CSUM);
        let gso = match h[1] {
            0 => true,
            vn::HDR_GSO_TCPV4 => has(vn::F_GUEST_TSO4),
            vn::HDR_GSO_TCPV6 => has(vn::F_GUEST_TSO6),
            _ => false,
        };
        let digestible = if complete { from + at + 2 <= len } else { gso && (!csum || has(vn::F_GUEST_CSUM)) };
        if !fits || !digestible {
            q.st.next_avail = start;
            self.stats.fwd_dropped += 1;
            return Some(false);
        }
        h[10..12].copy_from_slice(&(chains.len() as u16).to_le_bytes());
        segs_copy(src, &segs, len);
        if complete {
            // The field holds the sum of the pseudo header. For UDP, zero
            // would mean that there is none.
            let sum = !wire::fold(wire::segs_sum(&segs, from, len - from));
            segs_write(&segs, from + at, &(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
            h[..10].fill(0);
        }
        segs_write(&segs, 0, &h);
        q.publish(&fill(&chains, len));
        self.stats.fwd_pkts += 1;
        self.stats.fwd_bytes += len as u64;
        Some(true)
    }

    /// Moves waiting packets to the other guests. With `idle`, asks for a
    /// wakeup where buffers are missing; returns true if some have appeared.
    pub(in crate::engine) fn forward(&mut self, txq: &mut Queue, idle: bool) -> bool {
        if self.fwd.is_empty() {
            return false;
        }
        let net = self.net.clone();
        let mut waiting = VecDeque::new();
        let mut done = Vec::new();
        let mut more = false;
        while let Some(first) = self.fwd.front() {
            let index = first.port;
            let (mut batch, rest): (VecDeque<_>, VecDeque<_>) = self.fwd.drain(..).partition(|f| f.port == index);
            self.fwd = rest;
            let ready = net.port(index).and_then(|port| self.with_port(&port, |s, q, features, pair| {
                let mut bytes = 0;
                while let Some(f) = batch.front() {
                    if s.deliver(q, features, &f.segs).is_none() {
                        if idle {
                            s.stats.fwd_waits += 1;
                            pair.wait(&s.waker);
                            more |= q.arm_dry();
                        }
                        break;
                    }
                    bytes += segs_len(&f.segs);
                    done.push((f.head, 0));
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
            }));
            if ready.is_none() {
                self.stats.fwd_dropped += batch.len() as u64;
                done.extend(batch.drain(..).map(|f| (f.head, 0)));
            }
            if !batch.is_empty() {
                let now = self.now;
                batch.retain(|f| {
                    let keep = now.saturating_duration_since(f.since) < FORWARD_WAIT;
                    if !keep {
                        self.stats.fwd_dropped += 1;
                        done.push((f.head, 0));
                    }
                    keep
                });
                waiting.extend(batch);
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
    /// nobody has is now ours.
    pub(in crate::engine) fn lookup(&mut self, udp: bool, key: Key, segs: &[Seg], claim: bool, head: Option<u16>) -> Result<Option<u64>, bool> {
        let get = |s: &Self| if udp { &s.udp_keys } else { &s.keys }.get(&key).copied();
        if let Some(tok) = get(self) {
            return Ok(Some(tok));
        }
        match self.port.owner(&(udp, key), self.pair, claim) {
            None => Ok(None),
            Some(p) if p == self.pair => {
                // On its way here.
                for m in self.me().inbox.take_flows() {
                    self.adopt(m);
                }
                Ok(get(self))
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
                    Data::Loan(Box::new(Loan { segs: segs.to_vec(), head, port: self.port.clone(), pair: self.pair, term, _mem: mem }))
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
    pub(in crate::engine) fn receive(&mut self) {
        // Flows first: one that has left and come back follows packets for it.
        let (msgs, returned) = self.me().inbox.take();
        self.orphans.extend(returned.into_iter().map(|h| (h, 0)));
        let (packets, flows): (VecDeque<_>, VecDeque<_>) = msgs.into_iter().partition(|m| matches!(m, Msg::Packet { .. }));
        flows.into_iter().for_each(|m| self.adopt(m));
        for m in packets {
            let Msg::Packet { from, data } = m else { unreachable!("only packets are left") };
            self.stats.tx_pkts += 1;
            self.from = Some(from);
            match data {
                Data::Copy(mut d) => {
                    self.on_packet(&[Seg { ptr: d.as_mut_ptr(), len: d.len() }], 0, false);
                }
                Data::Loan(mut l) => {
                    let segs = std::mem::take(&mut l.segs);
                    self.loan = Some(l);
                    self.on_packet(&segs, 0, false);
                    self.loan = None;
                }
            }
            self.from = None;
            if let Some(tok) = self.moving.take() {
                self.migrate(tok, from);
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
    pub(in crate::engine) fn migrate(&mut self, tok: u64, to: usize) {
        self.settle(tok);
        let poller = self.poller.clone();
        let forget = |fd: RawFd| poller.remove(fd);
        if let Some(u) = self.udp.remove(&tok) {
            if let Some(s) = u.sock.own() {
                forget(s.as_raw_fd());
            }
            self.udp_keys.remove(&u.key);
            self.port.hand_over((true, u.key), to, Msg::Udp(Udp { foreign: 0, ..u }));
        } else if let Some(mut c) = self.tcp.remove(&tok) {
            forget(c.fd.as_raw_fd());
            self.keys.remove(&c.key);
            // The descriptors belong to this worker's queue.
            c.unhold(&mut self.orphans);
            c.queued = false;
            c.later = false;
            c.foreign = 0;
            c.settled_at = self.now;
            self.port.hand_over((false, c.key), to, Msg::Tcp(Box::new(c)));
        }
    }
}
