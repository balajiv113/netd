//! TCP to the guest: from the host's socket straight into the guest's buffers.

use super::*;

/// Guest payload submitted in one socket write.
pub const TX_BATCH: usize = 1 << 20;
/// Host payload received with one call, across several packets.
pub const RX_BATCH: usize = 16 * OUR_MSS as usize;
/// After a read that brought no more than `GATHER_BYTES`, the next one waits
/// this long while the guest still has data to take: each disturbs the program
/// that sends, so few large ones are faster. Longer than 40 us was slower on an
/// M1, where nothing was gained either.
pub const GATHER_US: usize = if cfg!(target_os = "linux") { 80 } else { 0 };
pub const GATHER_BYTES: usize = 256 << 10;
/// Reads that bring less belong to small messages, which should not wait.
pub const GATHER_FROM: usize = 16 << 10;
/// Threads that help a worker with several uploads, and the backlog from which
/// one is used.
pub const WRITERS: usize = 2;
pub const OFFLOAD: usize = 64 << 10;
/// Acknowledgments from the guest to take before interrupting it for them.
pub const MAX_QUIET: u16 = 64;

/// What to put into a TCP packet for the guest.
pub struct Out {
    pub seq: Seq,
    pub flags: Flags,
    pub payload: usize,
    pub gso: usize,
    pub bufs: usize,
}

/// A packet that is to be filled from the socket: where its buffers begin, its
/// chains, and the room for payload.
struct Packet {
    segs: usize,
    chains: std::ops::Range<usize>,
    room: usize,
}

impl Dev {
    /// Interrupts the guest for completed packets. It does not wait for those
    /// of acknowledgments, so they are collected.
    fn signal_tx(&mut self, txq: &mut Virtqueue, idle: bool) {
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

    /// Services all marked connections. With `idle`, asks for kicks if RX
    /// buffers are missing and returns true if some have appeared since.
    pub fn service_all(&mut self, rx: &Mutex<Vring>, txq: &mut Virtqueue, idle: bool) -> bool {
        let nothing =
            self.work.is_empty() && self.starved.is_empty() && self.frames.is_empty() && self.orphans.is_empty();
        if nothing {
            self.signal_tx(txq, idle);
            return false;
        }
        let port = self.port.clone();
        let mut side = port.pairs[self.pair].rx.lock().unwrap();
        let side = &mut *side;
        let rxq = &mut Virtqueue::new(rx, txq.mem, &mut side.signalled);
        rxq.leave = side.turn.leave(port.id, self.now, rxq.st.size);
        self.leaves = rxq.leave > 0;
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
            let merge = self.has(Features::MERGE);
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
    pub fn offload(&mut self, waiting: &[TcpId]) {
        for i in 0..self.max_writers {
            if self.writers.get(i).is_some_and(Writer::busy) {
                continue;
            }
            // From the back: the front is next in line here.
            let ready =
                |c: &Tcp| c.writable && !c.writing && c.txq_bytes >= self.offload && c.state != State::Connecting;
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
    pub fn reap(&mut self, wait: bool) -> bool {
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
    pub fn settle(&mut self, tok: TcpId) {
        if self.tcp.get(&tok).is_some_and(|c| c.writing) {
            self.reap(true);
        }
    }

    fn service(&mut self, tok: TcpId, rxq: &mut Virtqueue, done: &mut Vec<Used>, idle: bool) {
        let Some(c) = self.tcp.get_mut(&tok) else { return };
        c.queued = false;
        if c.state == State::Connecting {
            return;
        }
        if c.state != State::SynSent
            && c.flush(self.tx_batch, &mut self.iov, done, &mut self.stats)
                .and_then(|()| c.sync_socket(idle, self.peek_off, self.discard, &mut self.junk, &mut self.spare))
                .is_err()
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
    fn send(&mut self, tok: TcpId, rxq: &mut Virtqueue, idle: bool) -> io::Result<bool> {
        let c = self.tcp.get_mut(&tok).unwrap();
        if c.need.syn {
            let first = c.state == State::SynSent;
            let scale = (first || c.our_scale > 0).then_some(WSCALE);
            let opts = tcp::syn_options(our_mss(&c.flow), scale, first || c.sack);
            let flags = if first { SYN } else { SYN | ACK };
            let seq = c.snd_una;
            if first {
                let (mac, ip) = *self.port.guest.lock().unwrap();
                c.mac = mac; // the guest may have shown up since
                if c.mac == UNKNOWN {
                    // It may have been there before netd, and have nothing to
                    // say. It would ignore a packet for an address not its own.
                    c.need.syn = false;
                    let ask = ethernet::arp_request(OUR_MAC, self.lease.gateway, ip);
                    self.push_frame(ask);
                    return Ok(true);
                }
            }
            if !self.send_ctl(tok, rxq, seq, flags, &opts) {
                return Ok(false);
            }
            let c = self.tcp.get_mut(&tok).unwrap();
            c.need.syn = false;
            c.snd_nxt = seq + 1;
            c.snd_max = c.snd_nxt;
        }
        if self.tcp[&tok].state == State::Open && !self.send_data(tok, rxq)? {
            return Ok(false);
        }
        let c = self.tcp.get_mut(&tok).unwrap();
        if c.state != State::Open && !c.need.ack {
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
            c.snd_nxt = seq + 1;
            c.snd_max = c.snd_nxt;
        }
        let c = &self.tcp[&tok];
        let unacked = (c.rcv_nxt - c.acked) as usize;
        let left = c.right - c.rcv_nxt;
        // The window on the SYN is small, but the first acknowledgment is soon
        // enough to open it.
        let started = c.rcv_nxt != (c.irs + 1);
        let max = c.max_window();
        let reopened = started && left < max / 2 && c.window() >= left + max / 4;
        if c.need.ack || c.need.probe || unacked >= self.ack_bytes.max(2 * c.mss) || (idle && unacked > 0) || reopened {
            let seq = if c.need.probe { c.snd_una - 1 } else { c.snd_nxt };
            let opts = c.sack_options();
            if !self.send_ctl(tok, rxq, seq, ACK, &opts) {
                return Ok(false);
            }
            self.stats.rx_acks += 1;
            let c = self.tcp.get_mut(&tok).unwrap();
            (c.need.ack, c.need.probe) = (false, false);
        }
        Ok(true)
    }

    /// Sends a TCP packet without payload.
    fn send_ctl(&mut self, tok: TcpId, rxq: &mut Virtqueue, seq: Seq, flags: Flags, opts: &[u8]) -> bool {
        let start = rxq.st.next_avail;
        let (mut segs, mut chains) = (Vec::new(), Vec::new());
        let need = hdrs(&self.tcp[&tok].flow) + opts.len();
        if rxq.take(need, self.has(Features::MERGE), &mut segs, &mut chains) < need {
            rxq.st.next_avail = start;
            return false;
        }
        self.write_headers(tok, &segs, opts, &Out { seq, flags, payload: 0, gso: 0, bufs: chains.len() });
        rxq.publish(&fill(&chains, need));
        self.stats.rx_pkts += 1;
        true
    }

    /// Fills in all headers of a packet whose payload is already in place.
    fn write_headers(&mut self, tok: TcpId, segs: &[Seg], opts: &[u8], o: &Out) {
        let partial = self.has(Features::GUEST_CSUM);
        let c = self.tcp.get_mut(&tok).unwrap();
        let (src, dst) = (c.flow.remote.ip, c.flow.guest.ip);
        let l4_len = TCP + opts.len() + o.payload;
        let mut b = [0u8; HDRS - IP4 + IP6 + 40];
        let hlen = hdrs(&c.flow) + opts.len();
        let mut v = VirtioHeader { buffers: o.bufs as u16, ..VirtioHeader::default() };
        if partial {
            v.flags = VirtioHeader::NEEDS_CSUM;
            v.csum_start = (ETH + ip::len(&src)) as u16;
            v.csum_offset = tcp::CHECKSUM as u16;
        }
        if o.gso > 0 {
            v.gso = if src.is_ipv4() { VirtioHeader::GSO_TCP4 } else { VirtioHeader::GSO_TCP6 };
            v.hdr_len = (hlen - VNET) as u16;
            v.gso_size = o.gso as u16;
        }
        b[..VNET].copy_from_slice(&v.bytes());
        let p = &mut b[VNET..];
        let at = ip::write(p, Macs { to: c.mac, from: OUR_MAC }, src, dst, Protocol::TCP, l4_len);
        let t = &mut p[at..];
        let syn = o.flags.has(SYN);
        let scale = if syn { 0 } else { c.our_scale };
        // Rounded up: rounding down would take back part of the offered window.
        let wnd = (c.window().div_ceil(1 << scale)).min(65535);
        let ack = if o.flags.has(ACK) { c.rcv_nxt } else { Seq(0) };
        tcp::Header {
            sport: c.flow.remote.port,
            dport: c.flow.guest.port,
            seq: o.seq,
            ack,
            hlen: TCP + opts.len(),
            flags: o.flags,
            wnd: wnd as u16,
            ..Default::default()
        }
        .write(t);
        t[TCP..TCP + opts.len()].copy_from_slice(opts);
        if o.flags.has(ACK) {
            c.acked = c.rcv_nxt;
            c.right = c.rcv_nxt + (wnd << scale);
        }
        let sum = Sum::pseudo(src, dst, Protocol::TCP, l4_len);
        let csum = if partial {
            sum.fold()
        } else {
            // The options are a multiple of 4 bytes.
            sum.with(&t[..TCP + opts.len()]).with_part(segs_sum(segs, hlen, o.payload), false).checksum()
        };
        tcp::set_checksum(t, csum);
        segs_write(segs, 0, &b[..hlen]);
    }

    /// Moves one batch of payload from the host socket into the guest's RX
    /// buffers; false when out of buffers.
    fn send_data(&mut self, tok: TcpId, rxq: &mut Virtqueue) -> io::Result<bool> {
        let merge = self.has(Features::MERGE);
        let (tso4, tso6) = (self.has(Features::GUEST_TSO4), self.has(Features::GUEST_TSO6));
        let csum = self.has(Features::GUEST_CSUM);
        let c = self.tcp.get_mut(&tok).unwrap();
        let tso = csum && if c.flow.guest.ip.is_ipv4() { tso4 } else { tso6 };
        let hdrs = hdrs(&c.flow);
        if !c.readable && c.unsent() == 0 || c.eof || c.fin_acked {
            return Ok(true);
        }
        let inflight = c.inflight() as usize;
        let mss = c.mss;
        // Not in whole segments: Linux's loopback delivers 65483 bytes at once,
        // of which 3 would need a packet of their own.
        let packet = if tso { 65535 - ip::len(&c.flow.guest.ip) - TCP } else { mss };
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
        } else if inflight > 0 && self.now < c.gather {
            // The guest has something to do meanwhile.
            self.segs = segs;
            self.iov = iov;
            mark(&mut self.work, tok, c);
            return Ok(true);
        }

        // Lay out packets over the available buffers, then fill them all with
        // one call.
        let start = rxq.st.next_avail;
        let mut chains: Vec<Chain> = Vec::new();
        let mut packets: Vec<Packet> = Vec::new();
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
            packets.push(Packet { segs: s0, chains: c0..chains.len(), room: payload });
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
                    if (GATHER_FROM..self.gather_bytes).contains(&left) {
                        c.gather = self.now + self.gather;
                    }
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
            for p in &packets {
                if left == 0 {
                    break;
                }
                let payload = p.room.min(left);
                left -= payload;
                let filled = fill(&chains[p.chains.clone()], hdrs + payload);
                let c = self.tcp.get_mut(&tok).unwrap();
                let seq = c.snd_nxt;
                c.snd_nxt = seq + payload as u32;
                if (c.snd_nxt - c.snd_una) > (c.snd_max - c.snd_una) {
                    c.snd_max = c.snd_nxt;
                }
                let flags = if left == 0 { ACK | PSH } else { ACK };
                let gso = if payload > mss { mss } else { 0 };
                self.write_headers(tok, &segs[p.segs..], &[], &Out { seq, flags, payload, gso, bufs: filled.len() });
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
