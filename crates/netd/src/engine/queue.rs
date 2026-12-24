//! One of a guest's virtqueues while a worker uses it: takes buffers, gives them back, and
//! decides when the guest is told.

use super::*;

/// A locked virtqueue. Used entries are published in batches with a single
/// index update: the guest must never see part of a packet that spans
/// several RX buffers.
pub(super) struct Queue<'a> {
    pub st: MutexGuard<'a, Vring>,
    pub mem: &'a Mem,
    /// Set when first needed.
    ring: Option<Ring>,
    /// Used index when the guest was last considered for an interrupt.
    signalled: &'a mut Option<u16>,
    /// Available index at which the last packet ran out of buffers.
    dry: Option<u16>,
}

impl<'a> Queue<'a> {
    pub(in crate::engine) fn new(vring: &'a Mutex<Vring>, mem: &'a Mem, signalled: &'a mut Option<u16>) -> Self {
        Queue { st: vring.lock().unwrap(), mem, ring: None, signalled, dry: None }
    }

    pub(in crate::engine) fn ready(&self) -> bool {
        self.st.ready
    }

    fn ring(&mut self) -> Option<Ring> {
        if self.ring.is_none() {
            self.ring = self.st.ring(self.mem);
            if self.ring.is_none() {
                eprintln!("netd: vhost-user-net: queue is not in guest memory");
            }
        }
        self.ring
    }

    /// Takes the next chain, appending its buffers to `segs`.
    pub(in crate::engine) fn pop(&mut self, writable: bool, segs: &mut Vec<Seg>) -> Option<u16> {
        self.ring()?;
        let ring = self.ring.as_mut()?;
        let q = &mut *self.st;
        loop {
            let popped = ring.pop(self.mem, q.next_avail, writable, segs);
            if let Popped::Empty = popped {
                return None;
            }
            q.next_avail = q.next_avail.wrapping_add(1);
            match popped {
                Popped::Chain(head) => return Some(head),
                Popped::Malformed(head) => {
                    eprintln!("netd: vhost-user-net: dropping malformed descriptor chain");
                    if let Some(head) = head {
                        q.next_used = ring.publish(q.next_used, &[(head, 0)]);
                    }
                }
                Popped::Empty => unreachable!(),
            }
        }
    }

    pub(in crate::engine) fn publish(&mut self, used: &[(u16, u32)]) {
        if used.is_empty() {
            return;
        }
        let Some(ring) = self.ring() else { return };
        self.st.next_used = ring.publish(self.st.next_used, used);
    }

    /// Interrupts the guest if it asked to hear about what was published.
    pub(in crate::engine) fn signal(&mut self) -> bool {
        let new = self.st.next_used;
        if *self.signalled == Some(new) {
            return false;
        }
        let old = self.signalled.replace(new);
        if self.ring().is_some_and(|r| !r.wants_interrupt(self.st.event_idx, old, new)) {
            return false;
        }
        self.st.interrupt();
        true
    }

    /// Completions published since the last call of `signal`.
    pub(in crate::engine) fn unsignalled(&self) -> Option<u16> {
        self.signalled.map(|s| self.st.next_used.wrapping_sub(s))
    }

    /// Asks for kicks; returns true if the guest added buffers meanwhile.
    pub(in crate::engine) fn arm(&mut self) -> bool {
        self.ask_for_kick(self.st.next_avail)
    }

    /// Asks for a kick when more buffers arrive than were there when the last
    /// packet did not fit; returns true if that has happened already. (The
    /// few that are left would make `arm` return true every time.)
    pub(in crate::engine) fn arm_dry(&mut self) -> bool {
        self.ask_for_kick(self.dry.unwrap_or(self.st.next_avail))
    }

    fn ask_for_kick(&mut self, at: u16) -> bool {
        self.ring().is_some_and(|r| r.ask_for_kick(self.st.event_idx, at))
    }

    /// Takes RX buffers for `need` bytes, appending to `segs` and `chains`.
    /// Returns the room found, which is short when the ring runs dry.
    pub(in crate::engine) fn take(&mut self, need: usize, merge: bool, segs: &mut Vec<Seg>, chains: &mut Vec<(u16, usize)>) -> usize {
        let mut got = 0;
        while got < need {
            let s0 = segs.len();
            let Some(head) = self.pop(true, segs) else {
                self.dry = Some(self.st.next_avail);
                break;
            };
            let n = segs_len(&segs[s0..]);
            chains.push((head, n));
            got += n;
            if !merge {
                break;
            }
        }
        got
    }

    /// Sends one complete frame; false if there are not enough buffers.
    pub(in crate::engine) fn send_frame(&mut self, frame: &[u8], merge: bool) -> bool {
        let start = self.st.next_avail;
        let (mut segs, mut chains) = (Vec::new(), Vec::new());
        let need = VNET + frame.len();
        if self.take(need, merge, &mut segs, &mut chains) < need {
            if merge || chains.is_empty() {
                self.st.next_avail = start;
                return false;
            }
            // Larger than the guest's buffers: hand the buffer back unused.
            self.publish(&[(chains[0].0, 0)]);
            return true;
        }
        let mut h = [0u8; VNET];
        h[10..12].copy_from_slice(&(chains.len() as u16).to_le_bytes());
        segs_write(&segs, 0, &h);
        segs_write(&segs, VNET, frame);
        self.publish(&fill(&chains, need));
        true
    }
}

/// Adds the checksum of a part of `segs` to `acc`.
pub(super) fn segs_sum(segs: &[Seg], off: usize, len: usize, mut acc: u64) -> u64 {
    let mut odd = false;
    segs_range(segs, off, len, |p, n| {
        // SAFETY: mapped; at worst the guest changes it and spoils its sum.
        let part = wire::fold(wire::sum(0, unsafe { std::slice::from_raw_parts(p, n) }));
        // A piece at an odd offset has its bytes the other way round.
        acc += u64::from(if odd { part.swap_bytes() } else { part });
        odd ^= n % 2 == 1;
    });
    acc
}

/// Distributes `len` written bytes over the buffers of a packet.
pub(super) fn fill(chains: &[(u16, usize)], mut len: usize) -> Vec<(u16, u32)> {
    let mut used = Vec::with_capacity(chains.len());
    for &(head, cap) in chains {
        if len == 0 {
            break;
        }
        let n = cap.min(len);
        used.push((head, n as u32));
        len -= n;
    }
    used
}

/// Copies the first `len` bytes of `src` to `dst`.
pub(super) fn segs_copy(src: &[Seg], dst: &[Seg], len: usize) {
    let mut off = 0;
    segs_range(src, 0, len, |p, n| {
        // SAFETY: segs_range stays inside mapped guest memory of the sender.
        segs_write(dst, off, unsafe { std::slice::from_raw_parts(p, n) });
        off += n;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_bytes_fill_buffers_in_order() {
        let chains = [(3, 100), (5, 100), (4, 100)];
        assert_eq!(fill(&chains, 150), [(3, 100), (5, 50)]);
        assert_eq!(fill(&chains, 300), [(3, 100), (5, 100), (4, 100)]);
        assert_eq!(fill(&chains, 0), []);
    }
}
