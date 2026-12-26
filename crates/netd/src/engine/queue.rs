//! One of a guest's virtqueues while a worker uses it: takes buffers, gives them back, and
//! decides when the guest is told.

use super::*;

/// A locked virtqueue. Used entries are published in batches with a single
/// index update: the guest must never see part of a packet that spans
/// several RX buffers.
pub struct Virtqueue<'a> {
    pub st: MutexGuard<'a, Vring>,
    pub mem: &'a Mem,
    /// Set when first needed.
    ring: Option<Ring>,
    /// Used index when the guest was last considered for an interrupt.
    signalled: &'a mut Option<u16>,
    /// Available index at which the last packet ran out of buffers.
    dry: Option<u16>,
    /// How many RX buffers are to be left for others.
    pub leave: u16,
}

impl<'a> Virtqueue<'a> {
    pub fn new(vring: &'a Mutex<Vring>, mem: &'a Mem, signalled: &'a mut Option<u16>) -> Self {
        Virtqueue { st: vring.lock().unwrap(), mem, ring: None, signalled, dry: None, leave: 0 }
    }

    pub fn ready(&self) -> bool {
        self.st.ready
    }

    fn ring(&mut self) -> Option<Ring> {
        if self.ring.is_none() {
            self.ring = self.st.ring(self.mem);
            if self.ring.is_none() {
                self.st.warn("queue is not in guest memory");
            }
        }
        self.ring
    }

    /// Takes the next chain, appending its buffers to `segs`.
    pub fn pop(&mut self, writable: bool, segs: &mut Vec<Seg>) -> Option<Head> {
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
                    q.warn("dropping malformed descriptor chain");
                    if let Some(head) = head {
                        q.next_used = ring.publish(q.next_used, &[head.into()]);
                    }
                }
                Popped::Empty => unreachable!(),
            }
        }
    }

    pub fn publish(&mut self, used: &[Used]) {
        if used.is_empty() {
            return;
        }
        let Some(ring) = self.ring() else { return };
        self.st.next_used = ring.publish(self.st.next_used, used);
    }

    /// Interrupts the guest if it asked to hear about what was published.
    pub fn signal(&mut self) -> bool {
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
    pub fn unsignalled(&self) -> Option<u16> {
        self.signalled.map(|s| self.st.next_used.wrapping_sub(s))
    }

    /// Asks for kicks; returns true if the guest added buffers meanwhile.
    pub fn arm(&mut self) -> bool {
        self.ask_for_kick(self.st.next_avail)
    }

    /// Asks for a kick when more buffers arrive than were there when the last
    /// packet did not fit; returns true if that has happened already. (The
    /// few that are left would make `arm` return true every time.)
    pub fn arm_dry(&mut self) -> bool {
        self.ask_for_kick(self.dry.unwrap_or(self.st.next_avail))
    }

    fn ask_for_kick(&mut self, at: u16) -> bool {
        self.ring().is_some_and(|r| r.ask_for_kick(self.st.event_idx, at))
    }

    /// Takes RX buffers for `need` bytes, appending to `segs` and `chains`.
    /// Returns the room found, which is short when the ring runs dry.
    pub fn take(&mut self, need: usize, merge: bool, segs: &mut Vec<Seg>, chains: &mut Vec<Chain>) -> usize {
        let mut got = 0;
        while got < need {
            let s0 = segs.len();
            if self.leave > 0
                && let Some(end) = self.ring().map(|r| r.avail_idx())
                && end.wrapping_sub(self.st.next_avail) <= self.leave
            {
                self.dry = Some(end);
                break;
            }
            let Some(head) = self.pop(true, segs) else {
                self.dry = Some(self.st.next_avail);
                break;
            };
            let n = segs_len(&segs[s0..]);
            chains.push(Chain { head, room: n });
            got += n;
            if !merge {
                break;
            }
        }
        got
    }

    /// Sends one complete frame; false if there are not enough buffers.
    pub fn send_frame(&mut self, frame: &[u8], merge: bool) -> bool {
        let start = self.st.next_avail;
        let (mut segs, mut chains) = (Vec::new(), Vec::new());
        let need = VNET + frame.len();
        if self.take(need, merge, &mut segs, &mut chains) < need {
            if merge || chains.is_empty() {
                self.st.next_avail = start;
                return false;
            }
            // Larger than the guest's buffers: hand the buffer back unused.
            self.publish(&[chains[0].head.into()]);
            return true;
        }
        segs_write(&segs, 0, &VirtioHeader { buffers: chains.len() as u16, ..Default::default() }.bytes());
        segs_write(&segs, VNET, frame);
        self.publish(&fill(&chains, need));
        true
    }
}

/// Distributes `len` written bytes over the buffers of a packet.
pub fn fill(chains: &[Chain], mut len: usize) -> Vec<Used> {
    let mut used = Vec::with_capacity(chains.len());
    for &Chain { head, room } in chains {
        if len == 0 {
            break;
        }
        let n = room.min(len);
        used.push(Used { head, len: n as u32 });
        len -= n;
    }
    used
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_bytes_fill_buffers_in_order() {
        let chains = [3, 5, 4].map(|n| Chain { head: Head(n), room: 100 });
        let used = |all: &[(u16, u32)]| all.iter().map(|&(n, len)| Used { head: Head(n), len }).collect::<Vec<_>>();
        assert_eq!(fill(&chains, 150), used(&[(3, 100), (5, 50)]));
        assert_eq!(fill(&chains, 300), used(&[(3, 100), (5, 100), (4, 100)]));
        assert_eq!(fill(&chains, 0), used(&[]));
    }
}
