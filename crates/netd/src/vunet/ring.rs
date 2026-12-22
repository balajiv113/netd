//! Access to virtqueues (split rings) in guest memory.
//!
//! Works on plain pointers, independent of the host OS and of how the memory
//! came to be mapped. The guest can change everything at any time: each field
//! is read once, and checked after it has been read.

use std::sync::atomic::{AtomicU16, Ordering};

use vm_memory::{Address, GuestMemoryBackend, GuestMemoryRegion};

use crate::vu::{Mem, Seg};

const NEXT: u16 = 1;
const WRITE: u16 = 2;
const INDIRECT: u16 = 4;

/// Where guest memory is mapped.
pub(super) struct Map(Vec<(u64, u64, *mut u8)>);

// SAFETY: only addresses; whoever uses them keeps the memory mapped.
unsafe impl Send for Map {}
unsafe impl Sync for Map {}

impl Map {
    pub fn new(mem: &Mem) -> Self {
        let mut v: Vec<_> = mem.iter().map(|r| (r.start_addr().raw_value(), r.len(), r.as_ptr())).collect();
        v.sort_by_key(|r| std::cmp::Reverse(r.1)); // most hits first
        Map(v)
    }

    /// Host address of a range that lies within one region.
    fn get(&self, addr: u64, len: u64) -> Option<*mut u8> {
        self.0.iter().find_map(|&(start, size, host)| {
            let off = addr.checked_sub(start)?;
            // SAFETY: inside the mapping.
            (off < size && len <= size - off).then(|| unsafe { host.add(off as usize) })
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

const DESC: u64 = size_of::<Desc>() as u64;

/// The parts of one queue, checked to be mapped and aligned.
#[derive(Clone, Copy)]
pub(super) struct Ring {
    size: u16,
    desc: *const Desc,
    avail: *const u16,
    used: *mut u32,
    /// Available index when last read.
    seen: Option<u16>,
}

pub(super) enum Popped {
    Empty,
    Chain(u16),
    /// To be given back unused, if it can be named at all.
    Malformed(Option<u16>),
}

impl Ring {
    pub fn new(map: &Map, size: u16, desc: u64, avail: u64, used: u64) -> Option<Self> {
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

    /// Takes the chain at `next`, appending its buffers to `segs`. They must
    /// all be `writable`, or none.
    pub fn pop(&mut self, map: &Map, next: u16, writable: bool, segs: &mut Vec<Seg>) -> Popped {
        if self.seen.is_none_or(|s| s == next) {
            // SAFETY: mapped and aligned, see `new`; likewise below.
            let idx = u16::from_le(unsafe { &*self.avail.add(1).cast::<AtomicU16>() }.load(Ordering::Acquire));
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
        if self.walk(map, head, writable, segs).is_none() {
            segs.truncate(start);
            return Popped::Malformed(Some(head));
        }
        Popped::Chain(head)
    }

    fn walk(&self, map: &Map, head: u16, writable: bool, segs: &mut Vec<Seg>) -> Option<()> {
        let (mut table, mut size, mut at) = (self.desc, u32::from(self.size), u32::from(head));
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
    pub fn publish(&self, mut idx: u16, used: &[(u16, u32)]) -> u16 {
        for &(head, len) in used {
            unsafe {
                let e = self.used.add(1 + 2 * usize::from(idx % self.size));
                e.write_volatile(u32::from(head).to_le());
                e.add(1).write_volatile(len.to_le());
            }
            idx = idx.wrapping_add(1);
        }
        unsafe { &*self.used.cast::<AtomicU16>().add(1) }.store(idx.to_le(), Ordering::Release);
        idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_memory::{Bytes, GuestAddress};

    const SIZE: u16 = 4;
    const AVAIL: u64 = 0x1000;
    const USED: u64 = 0x2000;
    const TABLE: u64 = 0x3000;

    struct Q(Mem, Map, Ring);

    /// Two regions with a hole between 0x10000 and 0x20000.
    fn queue() -> Q {
        let mem = Mem::from_ranges(&[(GuestAddress(0), 0x1_0000), (GuestAddress(0x2_0000), 0x1_0000)]).unwrap();
        let map = Map::new(&mem);
        let ring = Ring::new(&map, SIZE, 0, AVAIL, USED).unwrap();
        Q(mem, map, ring)
    }

    impl Q {
        fn desc(&self, table: u64, i: u64, addr: u64, len: u32, flags: u16, next: u16) {
            let at = table + 16 * i;
            self.0.write_obj(addr, GuestAddress(at)).unwrap();
            self.0.write_obj(len, GuestAddress(at + 8)).unwrap();
            self.0.write_obj(flags, GuestAddress(at + 12)).unwrap();
            self.0.write_obj(next, GuestAddress(at + 14)).unwrap();
        }

        /// Offers one chain and takes it: the lengths found, or None.
        fn take(&mut self, head: u16, writable: bool) -> Option<Vec<usize>> {
            self.0.write_obj(head, GuestAddress(AVAIL + 4)).unwrap();
            self.0.write_obj(1u16, GuestAddress(AVAIL + 2)).unwrap();
            let mut segs = Vec::new();
            match self.2.pop(&self.1, 0, writable, &mut segs) {
                Popped::Chain(h) => {
                    assert_eq!(h, head);
                    Some(segs.iter().map(|s| s.len).collect())
                }
                Popped::Malformed(h) => {
                    assert_eq!(h, (head < SIZE).then_some(head));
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
        q.0.write_obj(SIZE + 1, GuestAddress(AVAIL + 2)).unwrap();
        assert!(matches!(q.2.pop(&q.1, 0, false, &mut Vec::new()), Popped::Empty));
        assert_eq!(q.2.publish(u16::MAX, &[(2, 7), (3, 8)]), 1);
        assert_eq!(q.0.read_obj::<u16>(GuestAddress(USED + 2)).unwrap(), 1);
        assert_eq!(q.0.read_obj::<[u32; 2]>(GuestAddress(USED + 4 + 24)).unwrap(), [2, 7]);
        assert_eq!(q.0.read_obj::<[u32; 2]>(GuestAddress(USED + 4)).unwrap(), [3, 8]);
        assert!(Ring::new(&q.1, SIZE, 8, AVAIL, USED).is_none());
        assert!(Ring::new(&q.1, SIZE, 0, 0xfffe, USED).is_none());
        assert!(Ring::new(&q.1, 0, 0, AVAIL, USED).is_none());
    }
}
