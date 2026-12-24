//! TCP from the guest: into the host's socket, or kept until that has room.

use super::*;


impl Dev {
    pub(in crate::engine) fn tcp_in(&mut self, key: Key, s: &wire::Seg, segs: &[Seg], mut off: usize, mut len: usize, head: Option<u16>) -> bool {
        let fin = s.flags & FIN != 0;
        let opening = s.flags & (SYN | ACK | RST) == SYN;
        let found = match self.lookup(false, key, segs, opening, head) {
            Ok(f) => f,
            Err(held) => return held,
        };
        let Some(tok) = found else {
            if opening {
                match key.0 {
                    IpAddr::V4(ip) => self.port.guest.lock().unwrap().1 = ip,
                    IpAddr::V6(ip) => self.uses6(ip),
                }
                self.open(key, s);
            } else {
                self.refuse(key, s, len as u32 + u32::from(fin));
            }
            return false;
        };
        if s.flags & RST != 0 {
            self.abort(tok, false);
            return false;
        }
        let now = self.now;
        let c = self.tcp.get_mut(&tok).unwrap();
        match (s.flags & (SYN | ACK), c.state) {
            (SYN, State::SynSent) => return false,
            (SYN, _) if s.seq == c.irs => {
                // A repeated SYN: ours may have been lost.
                if c.state == State::SynAckSent {
                    c.need |= NEED_SYN;
                    mark(&mut self.work, tok, c);
                }
                return false;
            }
            (SYN, _) => {
                // The guest forgot the old connection and reuses its port.
                self.abort(tok, false);
                self.open(key, s);
                return false;
            }
            (0, _) | (_, State::Connecting) => return false,
            (f, State::SynSent) => {
                if c.snd_nxt == c.snd_una {
                    return false;
                }
                if s.ack != c.snd_nxt {
                    // The guest still has a connection of an earlier netd.
                    // Once that is reset, the repeated SYN gets through.
                    self.refuse(key, s, len as u32 + u32::from(fin));
                    return false;
                }
                if f & SYN == 0 {
                    return false;
                }
                c.syn(s);
                c.snd_una = s.ack;
                c.state = State::Open;
                if let Some(o) = c.opened.take() {
                    let _ = o.try_send(());
                }
                c.readable = true;
                c.writable = true;
                c.need = NEED_ACK;
                c.rto = RTO;
                mark(&mut self.work, tok, c);
                return false;
            }
            (f, _) if f & SYN != 0 => {
                c.need |= NEED_ACK;
                mark(&mut self.work, tok, c);
                return false;
            }
            _ => {}
        }
        if self.from.is_none() {
            c.foreign = c.foreign.saturating_sub(u32::from(len > 0));
        } else {
            c.mixed = true;
            c.foreign += u32::from(len > 0);
            if c.foreign >= MOVE_AFTER {
                // The guest tends to run all senders on the CPU that gets the
                // interrupts; following all of them would leave it that way.
                let load = |p: usize| self.port.pairs[p].load.load(Ordering::Relaxed);
                if !c.busy || self.from.is_some_and(|p| load(p) < load(self.pair)) {
                    self.moving = Some(tok);
                }
                c.foreign = 0;
            }
        }
        if c.on_ack(s, len, now) {
            self.stats.refused += 1;
            if self.no_reserve {
                c.reserve = 0;
            }
        }
        mark(&mut self.work, tok, c);
        if len == 0 && !fin {
            // Keepalives sit just below the window and want an answer.
            if s.seq != c.rcv_nxt {
                c.need |= NEED_ACK;
            }
            return false;
        }
        let behind = c.rcv_nxt.wrapping_sub(s.seq);
        if behind > 1 << 30 || c.guest_fin {
            // Beyond a gap, or after the FIN. Either the guest dropped a packet
            // itself, or that one is still on its way through another queue.
            // Duplicate acknowledgments would make the guest slow down.
            let kept = c.mixed && !c.guest_fin && {
                let mut d = vec![0u8; len];
                segs_read(segs, off, &mut d);
                c.keep_ahead(s.seq, d, fin, now)
            };
            if !kept {
                c.need |= NEED_ACK;
            }
            return false;
        }
        let old = behind as usize;
        if old >= len + usize::from(fin) {
            c.need |= NEED_ACK;
            return false;
        }
        let old = old.min(len);
        off += old;
        len -= old;
        if c.txq_bytes + len > 2 * c.widest as usize {
            c.need |= NEED_ACK;
            return false;
        }
        let mut held = false;
        if len > 0 {
            let loan = if c.slow { None } else { self.loan.take() };
            if loan.is_some() || (head.is_some() && !c.slow) {
                segs_range(segs, off, len, |ptr, len| c.txq.push_back(Piece { ptr, len, head: None, loan: None, own: None }));
                let last = c.txq.back_mut().unwrap();
                held = head.is_some();
                (last.head, last.loan) = (head, loan);
            } else {
                let mut d = vec![0u8; len];
                segs_read(segs, off, &mut d);
                c.txq.push_back(Piece::copied(d));
                self.stats.tx_copied += 1;
            }
            c.txq_bytes += len;
            c.rcv_nxt = c.rcv_nxt.wrapping_add(len as u32);
        }
        if fin || c.catch_up(now) {
            c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
            c.guest_fin = true;
            c.need |= NEED_ACK;
        }
        held
    }
}
