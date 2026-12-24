//! TCP to the guest: from the host's socket straight into the guest's buffers.

use super::*;

/// Guest payload submitted in one socket write.
pub(super) const TX_BATCH: usize = 1 << 20;
/// Host payload received with one call, across several packets.
pub(super) const RX_BATCH: usize = 16 * OUR_MSS as usize;
/// Threads that help a worker with several uploads, and the backlog from which
/// one is used.
pub(super) const WRITERS: usize = 2;
pub(super) const OFFLOAD: usize = 64 << 10;
/// Acknowledgments from the guest to take before interrupting it for them.
pub(super) const MAX_QUIET: u16 = 64;

/// What to put into a TCP packet for the guest.
pub(super) struct Out {
    pub seq: u32,
    pub flags: u8,
    pub payload: usize,
    pub gso: usize,
    pub bufs: usize,
}

impl Dev {
    /// Services all marked connections. With `idle`, asks for kicks if RX
    /// buffers are missing and returns true if some have appeared since.
    /// Interrupts the guest for completed packets. It does not wait for those
    /// of acknowledgments, so they are collected.
    fn signal_tx(&mut self, txq: &mut Queue, idle: bool) {
        if !txq.ready() {
            return;
        }
        let done = txq.unsignalled();
        if !idle && done == Some(self.quiet) && self.quiet < self.max_quiet {
            return;
        }
        self.quiet = 0;
        if txq.signal() {
            self.stats.tx_irqs += 1;
        }
    }

    pub(in crate::engine) fn service_all(&mut self, rx: &Mutex<Vring>, txq: &mut Queue, idle: bool) -> bool {
        let nothing = self.work.is_empty() && self.starved.is_empty() && self.frames.is_empty() && self.orphans.is_empty();
        if nothing {
            self.signal_tx(txq, idle);
            return false;
        }
        let port = self.port.clone();
        let mut side = port.pairs[self.pair].rx.lock().unwrap();
        let rxq = &mut Queue::new(rx, txq.mem, &mut side.signalled);
        if rxq.ready() {
            self.requeue_starved();
        }
        let mut done = std::mem::take(&mut self.orphans);
        let work = std::mem::take(&mut self.work);
        for (i, &tok) in work.iter().enumerate() {
            if i + 1 < work.len() {
                self.reap(false);
                self.offload(&work[i + 1..]);
            }
            self.service(tok, rxq, &mut done, idle);
            // Give the guest its packets while the next ones are copied.
            if !self.late_irq && rxq.signal() {
                self.stats.rx_irqs += 1;
            }
            if !done.is_empty() {
                self.held -= done.len();
                txq.publish(&done);
                done.clear();
            }
        }
        if !self.orphans.is_empty() {
            self.held -= self.orphans.len();
            txq.publish(&self.orphans);
            self.orphans.clear();
        }
        if !done.is_empty() {
            self.held -= done.len();
            txq.publish(&done);
        }
        if rxq.ready() {
            let merge = self.has(vn::F_MRG_RXBUF);
            while let Some(f) = self.frames.front() {
                if !rxq.send_frame(f, merge) {
                    break;
                }
                self.stats.rx_pkts += 1;
                self.frames.pop_front();
            }
            if rxq.signal() {
                self.stats.rx_irqs += 1;
            }
        }
        self.signal_tx(txq, idle);
        if idle && rxq.ready() && !(self.starved.is_empty() && self.frames.is_empty()) {
            self.stats.rx_starved += 1;
            return rxq.arm_dry();
        }
        false
    }

    /// Has other threads write for connections that would wait for their turn.
    pub(in crate::engine) fn offload(&mut self, waiting: &[u64]) {
        for i in 0..self.max_writers {
            if self.writers.get(i).is_some_and(Writer::busy) {
                continue;
            }
            // From the back: the front is next in line here.
            let ready = |c: &Tcp| c.writable && !c.writing && c.txq_bytes >= self.offload && c.state != State::Connecting;
            let Some(&tok) = waiting.iter().rev().find(|t| self.tcp.get(t).is_some_and(ready)) else { return };
            if i == self.writers.len() {
                match Writer::new(self.lent) {
                    Ok(w) => self.writers.push(w),
                    Err(e) => {
                        eprintln!("netd: vhost-user-net: writer thread: {e}");
                        self.max_writers = i;
                        return;
                    }
                }
            }
            let c = self.tcp.get_mut(&tok).unwrap();
            c.writing = true;
            c.drained = false;
            // SAFETY: the pieces and the socket stay until `reap` has seen the
            // result; see `settle` and `release_held`.
            unsafe { self.writers[i].start(tok, c.fd.as_raw_fd(), |iov| c.gather(self.tx_batch, iov)) };
            self.stats.tx_offloaded += 1;
        }
    }

    /// Takes the results of other threads' writes. Returns true if some are
    /// still at work.
    pub(in crate::engine) fn reap(&mut self, wait: bool) -> bool {
        let mut failed = Vec::new();
        for w in &mut self.writers {
            let Some((tok, want, res)) = w.finished(wait) else { continue };
            let c = self.tcp.get_mut(&tok).expect("connection outlives its writes");
            c.writing = false;
            let done = c.written(want, res, &mut self.orphans, &mut self.stats);
            // The event may be newer than the write that filled the socket,
            // and there will not be another.
            c.writable |= c.drained;
            if done.is_err() {
                failed.push(tok);
            } else {
                mark(&mut self.work, tok, c);
            }
        }
        for tok in failed {
            self.abort(tok, true);
        }
        self.writers.iter().any(Writer::busy)
    }

    /// Waits until no other thread uses the connection.
    pub(in crate::engine) fn settle(&mut self, tok: u64) {
        if self.tcp.get(&tok).is_some_and(|c| c.writing) {
            self.reap(true);
        }
    }

    fn service(&mut self, tok: u64, rxq: &mut Queue, done: &mut Vec<(u16, u32)>, idle: bool) {
        let Some(c) = self.tcp.get_mut(&tok) else { return };
        c.queued = false;
        if c.state == State::Connecting {
            return;
        }
        if c.state != State::SynSent
            && c.flush(self.tx_batch, &mut self.iov, done, &mut self.stats).and_then(|()| c.sync_socket(idle, self.peek_off, self.discard, &mut self.junk, &mut self.spare)).is_err()
        {
            self.abort(tok, true);
            return;
        }
        if !rxq.ready() {
            self.starved.push(tok);
            return;
        }
        match self.send(tok, rxq, idle) {
            Ok(true) => {}
            Ok(false) => self.starved.push(tok),
            Err(_) => self.abort(tok, true),
        }
        let Some(c) = self.tcp.get_mut(&tok) else { return };
        if c.fin_acked && c.wr_shut && c.acked == c.rcv_nxt {
            // Closing a socket with unread data would reset the peer.
            let _ = c.sync_socket(true, self.peek_off, 0, &mut self.junk, &mut self.spare);
            self.remove(tok);
        } else if !c.later && (c.acked != c.rcv_nxt || c.discard > 0) {
            c.later = true;
            self.later.push(tok);
        }
    }

    /// Sends whatever the connection has for the guest; false when out of RX
    /// buffers.
    fn send(&mut self, tok: u64, rxq: &mut Queue, idle: bool) -> io::Result<bool> {
        let c = self.tcp.get_mut(&tok).unwrap();
        if c.need & NEED_SYN != 0 {
            let first = c.state == State::SynSent;
            let scale = (first || c.our_scale > 0).then_some(WSCALE);
            let opts = wire::syn_options(our_mss(&c.key), scale);
            let flags = if first { SYN } else { SYN | ACK };
            let seq = c.snd_una;
            if first {
                let (mac, ip) = *self.port.guest.lock().unwrap();
                c.mac = mac; // the guest may have shown up since
                if c.mac == UNKNOWN {
                    // It may have been there before netd, and have nothing to
                    // say. It would ignore a packet for an address not its own.
                    c.need &= !NEED_SYN;
                    let ask = wire::arp_request((OUR_MAC, self.lease.gateway), ip);
                    self.push_frame(ask);
                    return Ok(true);
                }
            }
            if !self.send_ctl(tok, rxq, seq, flags, &opts) {
                return Ok(false);
            }
            let c = self.tcp.get_mut(&tok).unwrap();
            c.need &= !NEED_SYN;
            c.snd_nxt = seq.wrapping_add(1);
            c.snd_max = c.snd_nxt;
        }
        if self.tcp[&tok].state == State::Open && !self.send_data(tok, rxq)? {
            return Ok(false);
        }
        let c = self.tcp.get_mut(&tok).unwrap();
        if c.state != State::Open && c.need & NEED_ACK == 0 {
            return Ok(true);
        }
        if c.state == State::Open && c.eof && !c.fin_sent && !c.fin_acked {
            let seq = c.snd_nxt;
            if !self.send_ctl(tok, rxq, seq, FIN | ACK, &[]) {
                return Ok(false);
            }
            let now = self.now;
            let c = self.tcp.get_mut(&tok).unwrap();
            if c.snd_una == c.snd_max {
                c.sent_at = now;
            }
            c.fin_sent = true;
            c.fin_seq = Some(seq);
            c.snd_nxt = seq.wrapping_add(1);
            c.snd_max = c.snd_nxt;
        }
        let c = &self.tcp[&tok];
        let unacked = c.rcv_nxt.wrapping_sub(c.acked) as usize;
        let left = c.right.wrapping_sub(c.rcv_nxt);
        // The window on the SYN is small, but the first acknowledgment is soon
        // enough to open it.
        let started = c.rcv_nxt != c.irs.wrapping_add(1);
        let max = c.max_window();
        let reopened = started && left < max / 2 && c.window() >= left + max / 4;
        if c.need & (NEED_ACK | NEED_PROBE) != 0 || unacked >= self.ack_bytes.max(2 * c.mss) || (idle && unacked > 0) || reopened {
            let seq = if c.need & NEED_PROBE != 0 { c.snd_una.wrapping_sub(1) } else { c.snd_nxt };
            if !self.send_ctl(tok, rxq, seq, ACK, &[]) {
                return Ok(false);
            }
            self.stats.rx_acks += 1;
            self.tcp.get_mut(&tok).unwrap().need &= !(NEED_ACK | NEED_PROBE);
        }
        Ok(true)
    }

    /// Sends a TCP packet without payload.
    fn send_ctl(&mut self, tok: u64, rxq: &mut Queue, seq: u32, flags: u8, opts: &[u8]) -> bool {
        let start = rxq.st.next_avail;
        let (mut segs, mut chains) = (Vec::new(), Vec::new());
        let need = hdrs(&self.tcp[&tok].key) + opts.len();
        if rxq.take(need, self.has(vn::F_MRG_RXBUF), &mut segs, &mut chains) < need {
            rxq.st.next_avail = start;
            return false;
        }
        self.write_headers(tok, &segs, opts, &Out { seq, flags, payload: 0, gso: 0, bufs: chains.len() });
        rxq.publish(&fill(&chains, need));
        self.stats.rx_pkts += 1;
        true
    }

    /// Fills in all headers of a packet whose payload is already in place.
    fn write_headers(&mut self, tok: u64, segs: &[Seg], opts: &[u8], o: &Out) {
        let partial = self.has(vn::F_GUEST_CSUM);
        let c = self.tcp.get_mut(&tok).unwrap();
        let (src, dst) = (c.key.2, c.key.0);
        let l4_len = TCP + opts.len() + o.payload;
        let mut b = [0u8; HDRS - IP4 + IP6 + 16];
        let hlen = hdrs(&c.key) + opts.len();
        if partial {
            b[0] = vn::HDR_F_NEEDS_CSUM;
            b[6..8].copy_from_slice(&((ETH + wire::ip_len(&src)) as u16).to_le_bytes());
            b[8..10].copy_from_slice(&16u16.to_le_bytes());
        }
        if o.gso > 0 {
            b[1] = if src.is_ipv4() { vn::HDR_GSO_TCPV4 } else { vn::HDR_GSO_TCPV6 };
            b[2..4].copy_from_slice(&((hlen - VNET) as u16).to_le_bytes());
            b[4..6].copy_from_slice(&(o.gso as u16).to_le_bytes());
        }
        b[10..12].copy_from_slice(&(o.bufs as u16).to_le_bytes());
        let p = &mut b[VNET..];
        let at = wire::eth_ip(p, (c.mac, OUR_MAC), src, dst, wire::PROTO_TCP, l4_len);
        let t = &mut p[at..];
        let syn = o.flags & SYN != 0;
        let scale = if syn { 0 } else { c.our_scale };
        // Rounded up: rounding down would take back part of the offered window.
        let wnd = (c.window().div_ceil(1 << scale)).min(65535);
        let ack = if o.flags & ACK != 0 { c.rcv_nxt } else { 0 };
        wire::tcp(t, c.key.3, c.key.1, o.seq, ack, o.flags, wnd as u16);
        t[12] = (((TCP + opts.len()) / 4) as u8) << 4;
        t[TCP..TCP + opts.len()].copy_from_slice(opts);
        if o.flags & ACK != 0 {
            c.acked = c.rcv_nxt;
            c.right = c.rcv_nxt.wrapping_add(wnd << scale);
        }
        let mut sum = wire::pseudo(src, dst, wire::PROTO_TCP, l4_len);
        if !partial {
            sum = segs_sum(segs, hlen, o.payload, wire::sum(sum, &t[..TCP + opts.len()]));
        }
        let csum = if partial { wire::fold(sum) } else { !wire::fold(sum) };
        t[16..18].copy_from_slice(&csum.to_be_bytes());
        segs_write(segs, 0, &b[..hlen]);
    }

    /// Moves one batch of payload from the host socket into the guest's RX
    /// buffers; false when out of buffers.
    fn send_data(&mut self, tok: u64, rxq: &mut Queue) -> io::Result<bool> {
        let merge = self.has(vn::F_MRG_RXBUF);
        let (tso4, tso6) = (self.has(vn::F_GUEST_TSO4), self.has(vn::F_GUEST_TSO6));
        let csum = self.has(vn::F_GUEST_CSUM);
        let c = self.tcp.get_mut(&tok).unwrap();
        let tso = csum && if c.key.0.is_ipv4() { tso4 } else { tso6 };
        let hdrs = hdrs(&c.key);
        if !c.readable && c.unsent() == 0 || c.eof || c.fin_acked {
            return Ok(true);
        }
        let inflight = c.inflight() as usize;
        let mss = c.mss;
        let packet = if tso { (65535 - wire::ip_len(&c.key.0) - TCP) / mss * mss } else { mss };
        let wnd = c.snd_wnd as usize;
        // The reserve never holds back the only packet: a guest short of memory
        // shrinks its window below it, and would have no reason to report.
        let least = if inflight == 0 { packet.min(wnd) } else { 0 };
        let room = wnd.saturating_sub(c.reserve as usize).min(self.max_inflight).saturating_sub(inflight).max(least);
        if room == 0 || (room < mss && inflight > 0) {
            self.stats.window_full += 1;
            return Ok(true); // the next acknowledgment brings it back
        }
        // Not all of a small window at once: the guest would only begin when
        // everything is there, and we would then wait for it. As it sizes the
        // window by its speed, that would stay so.
        let mut want = room.min(self.rx_batch);
        if wnd >= 4 * packet {
            want = want.min((wnd / 4).next_multiple_of(packet));
        }
        if c.recover.is_some() {
            want = want.min(c.burst.saturating_mul(packet).saturating_sub(inflight));
            if want == 0 {
                return Ok(true);
            }
        }

        let mut segs = std::mem::take(&mut self.segs);
        let mut iov = std::mem::take(&mut self.iov);
        segs.clear();
        iov.clear();
        // Sent before, and lost.
        let at = c.discard + inflight;
        let again = c.unsent();
        if again > 0 {
            want = want.min(again);
        }

        // Lay out packets over the available buffers, then fill them all with
        // one call.
        let start = rxq.st.next_avail;
        let mut chains: Vec<(u16, usize)> = Vec::new();
        let mut packets: Vec<(usize, usize, usize, usize)> = Vec::new(); // seg, chain range, payload
        let mut total = 0;
        let mut dry = false;
        while total < want && iov.len() < 900 {
            let need = hdrs + packet.min(want - total);
            let (s0, c0) = (segs.len(), chains.len());
            let got = rxq.take(need, merge, &mut segs, &mut chains);
            dry = got < need && (merge || chains.len() == c0);
            if got <= hdrs {
                segs.truncate(s0);
                chains.truncate(c0);
                break;
            }
            let payload = got.min(need) - hdrs;
            segs_iov(&segs[s0..], hdrs, payload, &mut iov);
            packets.push((s0, c0, chains.len(), payload));
            total += payload;
            if dry {
                break;
            }
        }
        let mut res = Ok(!packets.is_empty());
        let mut used = Vec::with_capacity(chains.len());
        if !packets.is_empty() {
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            // What is to be kept is read into blocks and copied from there to
            // the guest's scattered pages; that is faster than the other way
            // round, unless the buffers had better be left in the caches.
            let direct = self.peek_off || self.bounce;
            let to = if direct { &mut iov } else { &mut self.room };
            if !direct && again == 0 {
                c.kept.room(total, to, &mut self.spare);
            }
            msg.msg_iov = to.as_mut_ptr();
            msg.msg_iovlen = to.len().min(1024) as _;
            let peek = if self.peek_off { libc::MSG_PEEK } else { 0 };
            let n = loop {
                if again > 0 {
                    break total as isize;
                }
                let n = unsafe { libc::recvmsg(c.fd.as_raw_fd(), &mut msg, peek | libc::MSG_DONTWAIT) };
                if n >= 0 || errno() != libc::EINTR {
                    break n;
                }
            };
            self.stats.rx_reads += 1;
            let mut left = 0;
            if n < 0 {
                match errno() {
                    libc::EAGAIN => c.readable = false,
                    e => res = Err(io::Error::from_raw_os_error(e)),
                }
            } else if n > 0 {
                left = n as usize;
                // Edge-triggered: a short read drained the socket, unless the
                // end of the stream is still to be read.
                if again == 0 {
                    c.readable = left == total || c.hup;
                }
                // SAFETY: the buffers taken above, with `left` bytes in them if
                // they were read into.
                unsafe {
                    if again == 0 && !self.peek_off && self.bounce {
                        c.kept.save(left, &iov, &mut self.room, &mut self.spare);
                    } else if !self.peek_off {
                        if again == 0 {
                            c.kept.add(left);
                        }
                        c.kept.copy(at, &iov);
                    }
                }
            } else {
                c.eof = true;
                c.readable = false;
            }
            self.stats.rx_bytes += left as u64;
            if left > 0 && c.snd_una == c.snd_max {
                c.sent_at = self.now;
            }
            if left > 0 && (c.readable || again > left) {
                mark(&mut self.work, tok, c);
            }
            for &(s0, c0, c1, cap) in &packets {
                if left == 0 {
                    break;
                }
                let payload = cap.min(left);
                left -= payload;
                let filled = fill(&chains[c0..c1], hdrs + payload);
                let c = self.tcp.get_mut(&tok).unwrap();
                let seq = c.snd_nxt;
                c.snd_nxt = seq.wrapping_add(payload as u32);
                if c.snd_nxt.wrapping_sub(c.snd_una) > c.snd_max.wrapping_sub(c.snd_una) {
                    c.snd_max = c.snd_nxt;
                }
                let flags = if left == 0 { ACK | PSH } else { ACK };
                let gso = if payload > mss { mss } else { 0 };
                self.write_headers(tok, &segs[s0..], &[], &Out { seq, flags, payload, gso, bufs: filled.len() });
                used.extend(filled);
                self.stats.rx_pkts += 1;
                self.stats.rx_data += 1;
            }
        }
        // Hand unused buffers back to the queue.
        rxq.st.next_avail = start.wrapping_add(used.len() as u16);
        rxq.publish(&used);
        if dry && res.is_ok() && (self.tcp[&tok].readable || self.tcp[&tok].unsent() > 0) {
            res = Ok(false);
        }
        self.segs = segs;
        self.iov = iov;
        res
    }
}
