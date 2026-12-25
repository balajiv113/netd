//! Access to virtqueues (split rings) in guest memory.
//!
//! Works on plain pointers, independent of the host OS and of how the memory
//! came to be mapped. The guest can change everything at any time: each field
//! is read once, and checked after it has been read.

use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU16, Ordering, fence};

use super::memory::Mem;
use super::seg::Seg;
use super::virtio::{Desc, INDIRECT, NEXT, WRITE};
use crate::system as os;

/// The first descriptor of a chain, which stands for all of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Head(pub u16);

/// A chain to be given back, and how much was written to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Used {
    pub head: Head,
    pub len: u32,
}

/// One that nothing was written to.
impl From<Head> for Used {
    fn from(head: Head) -> Self {
        Used { head, len: 0 }
    }
}

/// A chain to be written to, with room for so many bytes.
#[derive(Clone, Copy, Debug)]
pub struct Chain {
    pub head: Head,
    pub room: usize,
}

/// State of a virtqueue as set up by the hypervisor.
#[derive(Default)]
pub struct Vring {
    pub size: u16,
    /// Guest-physical addresses.
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    pub next_avail: u16,
    pub next_used: u16,
    pub event_idx: bool,
    /// Between the hypervisor's start and stop.
    pub ready: bool,
    pub enabled: bool,
    /// Interrupts the guest.
    pub call: Option<OwnedFd>,
    /// Something wrong with it has been reported.
    pub warned: bool,
}

impl Vring {
    /// Once only: a guest could fill the host's log.
    pub fn warn(&mut self, what: &str) {
        if !std::mem::replace(&mut self.warned, true) {
            eprintln!("netd: vhost-user-net: {what}; more of this is not reported");
        }
    }

    pub fn ring(&self, mem: &Mem) -> Option<Ring> {
        Ring::new(mem, self.size, self.desc, self.avail, self.used)
    }

    /// Whether the queue is running and has been given buffers.
    pub fn in_use(&self, mem: &Mem) -> bool {
        self.ready && self.enabled && self.ring(mem).is_some_and(|r| r.avail_idx() != 0)
    }

    pub fn interrupt(&self) {
        if let Some(fd) = &self.call {
            os::notify(fd.as_raw_fd());
        }
    }
}

const DESC: u64 = size_of::<Desc>() as u64;

/// The parts of one queue, checked to be mapped and aligned.
#[derive(Clone, Copy)]
pub struct Ring {
    size: u16,
    desc: *const Desc,
    avail: *const u16,
    used: *mut u32,
    /// Available index when last read.
    seen: Option<u16>,
}

pub enum Popped {
    Empty,
    Chain(Head),
    /// To be given back unused, if it can be named at all.
    Malformed(Option<Head>),
}

impl Ring {
    pub fn new(map: &Mem, size: u16, desc: u64, avail: u64, used: u64) -> Option<Self> {
        let n = u64::from(size);
        if n == 0 || !desc.is_multiple_of(16) || !avail.is_multiple_of(2) || !used.is_multiple_of(4) {
            return None;
        }
        Some(Ring {
            size,
            desc: map.get(desc, DESC * n)?.cast(),
            avail: map.get(avail, 6 + 2 * n)?.cast(),
            used: map.get(used, 6 + 8 * n)?.cast(),
            seen: None,
        })
    }

    // SAFETY, here and below: the parts are mapped and aligned, see `new`.
    fn avail(&self, i: usize) -> &AtomicU16 {
        unsafe { &*self.avail.add(i).cast() }
    }

    fn used(&self, i: usize) -> &AtomicU16 {
        unsafe { &*self.used.cast::<AtomicU16>().add(i) }
    }

    pub fn avail_idx(&self) -> u16 {
        u16::from_le(self.avail(1).load(Ordering::Acquire))
    }

    pub fn used_idx(&self) -> u16 {
        u16::from_le(self.used(1).load(Ordering::Relaxed))
    }

    /// Whether the guest wants an interrupt for what was used from `old` to
    /// `new`.
    pub fn wants_interrupt(&self, event_idx: bool, old: Option<u16>, new: u16) -> bool {
        fence(Ordering::SeqCst);
        if !event_idx {
            return u16::from_le(self.avail(0).load(Ordering::Relaxed)) & 1 == 0;
        }
        let event = u16::from_le(self.avail(2 + usize::from(self.size)).load(Ordering::Relaxed));
        old.is_none_or(|old| new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old))
    }

    /// Asks for a kick once there is more than `at`; returns true if that is
    /// the case already.
    pub fn ask_for_kick(&self, event_idx: bool, at: u16) -> bool {
        if event_idx {
            self.used(2 + 4 * usize::from(self.size)).store(at.to_le(), Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
        // One that cannot be is nothing to come back for: `pop` takes nothing then.
        (1..=self.size).contains(&self.avail_idx().wrapping_sub(at))
    }

    /// Takes the chain at `next`, appending its buffers to `segs`. They must
    /// all be `writable`, or none.
    pub fn pop(&mut self, map: &Mem, next: u16, writable: bool, segs: &mut Vec<Seg>) -> Popped {
        if self.seen.is_none_or(|s| s == next) {
            let idx = self.avail_idx();
            // More than fit: nothing in the ring can be trusted.
            if idx == next || idx.wrapping_sub(next) > self.size {
                return Popped::Empty;
            }
            self.seen = Some(idx);
        }
        let head = u16::from_le(unsafe { self.avail.add(2 + usize::from(next % self.size)).read_volatile() });
        if head >= self.size {
            return Popped::Malformed(None);
        }
        let start = segs.len();
        let head = Head(head);
        if self.walk(map, head, writable, segs).is_none() {
            segs.truncate(start);
            return Popped::Malformed(Some(head));
        }
        Popped::Chain(head)
    }

    fn walk(&self, map: &Mem, head: Head, writable: bool, segs: &mut Vec<Seg>) -> Option<()> {
        let (mut table, mut size, mut at) = (self.desc, u32::from(self.size), u32::from(head.0));
        let mut left = size;
        let mut indirect = false;
        loop {
            // A chain longer than its table is a loop.
            left = left.checked_sub(1)?;
            if at >= size {
                return None;
            }
            // Tables within tables may be unaligned; the main one is not.
            let d = unsafe { table.add(at as usize).read_unaligned() };
            let (addr, len, flags) = (u64::from_le(d.addr), u32::from_le(d.len), u16::from_le(d.flags));
            if flags & INDIRECT != 0 {
                if indirect || flags & NEXT != 0 || len == 0 || !u64::from(len).is_multiple_of(DESC) {
                    return None;
                }
                table = map.get(addr, u64::from(len))?.cast_const().cast();
                size = len / DESC as u32;
                (at, left, indirect) = (0, size, true);
                continue;
            }
            if (flags & WRITE != 0) != writable {
                return None;
            }
            if len > 0 {
                segs.push(Seg { ptr: map.get(addr, u64::from(len))?, len: len as usize });
            }
            if flags & NEXT == 0 {
                return Some(());
            }
            at = u32::from(u16::from_le(d.next));
        }
    }

    /// Gives chains back, all at once. Returns the new used index.
    pub fn publish(&self, mut idx: u16, used: &[Used]) -> u16 {
        for &Used { head, len } in used {
            unsafe {
                let e = self.used.add(1 + 2 * usize::from(idx % self.size));
                e.write_volatile(u32::from(head.0).to_le());
                e.add(1).write_volatile(len.to_le());
            }
            idx = idx.wrapping_add(1);
        }
        self.used(1).store(idx.to_le(), Ordering::Release);
        idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: u16 = 4;
    const AVAIL: u64 = 0x1000;
    const USED: u64 = 0x2000;
    const TABLE: u64 = 0x3000;

    struct Q(Mem, Ring);

    /// Two regions with a hole between 0x10000 and 0x20000.
    fn queue() -> Q {
        let mem = Mem::anonymous(&[(0, 0x1_0000), (0x2_0000, 0x1_0000)]).unwrap();
        let ring = Ring::new(&mem, SIZE, 0, AVAIL, USED).unwrap();
        Q(mem, ring)
    }

    impl Q {
        fn desc(&self, table: u64, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
            let at = table + 16 * i;
            self.0.write_obj(addr, at);
            self.0.write_obj(len, at + 8);
            self.0.write_obj(flags, at + 12);
            self.0.write_obj(next, at + 14);
        }

        /// Offers one chain and takes it: the lengths found, or None.
        fn take(&mut self, head: u16, writable: bool) -> Option<Vec<usize>> {
            self.0.write_obj(head, AVAIL + 4);
            self.0.write_obj(1u16, AVAIL + 2);
            let mut segs = Vec::new();
            match self.1.pop(&self.0, 0, writable, &mut segs) {
                Popped::Chain(h) => {
                    assert_eq!(h, Head(head));
                    Some(segs.iter().map(|s| s.len).collect())
                }
                Popped::Malformed(h) => {
                    assert_eq!(h, (head < SIZE).then_some(Head(head)));
                    assert!(segs.is_empty());
                    None
                }
                Popped::Empty => panic!("not empty"),
            }
        }
    }

    #[test]
    fn follows_chains() {
        let mut q = queue();
        q.desc(0, 1, 0x4000, 10, NEXT, 3);
        q.desc(0, 3, 0x2_0000, 0x1_0000, 0, 0);
        assert_eq!(q.take(1, false), Some(vec![10, 0x1_0000]));
        let mut q = queue();
        q.desc(TABLE + 8, 0, 0x4000, 10, NEXT | WRITE, 1);
        q.desc(TABLE + 8, 1, 0x5000, 0, NEXT | WRITE, 2);
        q.desc(TABLE + 8, 2, 0x6000, 7, WRITE, 0);
        q.desc(0, 0, TABLE + 8, 48, INDIRECT, 0);
        assert_eq!(q.take(0, true), Some(vec![10, 7]));
    }

    #[test]
    fn rejects_malformed_chains() {
        let bad = |f: &dyn Fn(&Q), head| {
            let mut q = queue();
            f(&q);
            assert_eq!(q.take(head, false), None);
        };
        bad(&|_| {}, SIZE);
        // Loops, and a next descriptor beyond the table.
        bad(&|q| q.desc(0, 0, 0x4000, 1, NEXT, 0), 0);
        bad(&|q| q.desc(0, 0, 0x4000, 1, NEXT, SIZE), 0);
        // Wrong direction.
        bad(&|q| q.desc(0, 0, 0x4000, 1, WRITE, 0), 0);
        // In the hole, across the end, wrapping around.
        bad(&|q| q.desc(0, 0, 0x1_0000, 1, 0, 0), 0);
        bad(&|q| q.desc(0, 0, 0xffff, 2, 0, 0), 0);
        bad(&|q| q.desc(0, 0, u64::MAX, 2, 0, 0), 0);
        // Indirect tables: nested, odd size, empty, unmapped.
        let nested = |q: &Q| {
            q.desc(0, 0, TABLE, 16, INDIRECT, 0);
            q.desc(TABLE, 0, TABLE, 16, INDIRECT, 0);
        };
        bad(&nested, 0);
        bad(&|q| q.desc(0, 0, TABLE, 17, INDIRECT, 0), 0);
        bad(&|q| q.desc(0, 0, TABLE, 0, INDIRECT, 0), 0);
        bad(&|q| q.desc(0, 0, 0xfff8, 16, INDIRECT, 0), 0);
    }

    #[test]
    fn ignores_an_impossible_index_and_wraps() {
        let mut q = queue();
        q.0.write_obj(SIZE + 1, AVAIL + 2);
        assert!(matches!(q.1.pop(&q.0, 0, false, &mut Vec::new()), Popped::Empty));
        assert!(!q.1.ask_for_kick(true, 0) && q.1.ask_for_kick(true, 1) && !q.1.ask_for_kick(true, SIZE + 1));
        assert_eq!(q.1.publish(u16::MAX, &[Used { head: Head(2), len: 7 }, Used { head: Head(3), len: 8 }]), 1);
        assert_eq!(q.0.read_obj::<u16>(USED + 2), 1);
        assert_eq!(q.0.read_obj::<[u32; 2]>(USED + 4 + 24), [2, 7]);
        assert_eq!(q.0.read_obj::<[u32; 2]>(USED + 4), [3, 8]);
        assert!(Ring::new(&q.0, SIZE, 8, AVAIL, USED).is_none());
        assert!(Ring::new(&q.0, SIZE, 0, 0xfffe, USED).is_none());
        assert!(Ring::new(&q.0, 0, 0, AVAIL, USED).is_none());
    }
}
