//! The guest's memory, and what is shared with netd.

use std::os::fd::OwnedFd;
use std::ptr::null_mut;

use super::framework::{Element, Framework, Part};
use super::layout::{PARTS, RINGS, SHARED, SLOT, SLOTS, TABLES};
use super::ring::{Name, Ring, SIZE};
use super::system;
use crate::vm::virtio::{Desc, INDIRECT, NEXT, Queue, VNET, WRITE};

/// The guest's memory as this program has it.
#[derive(Clone, Copy)]
pub(super) struct Ram {
    pub at: *mut u8,
    /// Its address for the guest.
    pub start: u64,
    pub size: u64,
}

impl Ram {
    /// PRIVATE: where the framework puts it, on arm64, and Intel below 3 GiB.
    const STARTS: [u64; 4] = [0x7000_0000, 0x4000_0000, 0x8000_0000, 0];

    /// Finds the largest piece.
    pub fn find(fw: Framework) -> Option<Self> {
        Self::STARTS.into_iter().find_map(|start| {
            let page = system::page() as u64;
            let (mut good, mut bad, mut found) = (0, (1 << 42) / page, null_mut());
            while bad - good > 1 {
                let mid = good + (bad - good) / 2;
                let p = fw.map(start, mid * page);
                if p.is_null() {
                    bad = mid;
                } else {
                    (found, good) = (p, mid);
                }
            }
            (!found.is_null()).then_some(Ram { at: found, start, size: good * page })
        })
    }

    /// Where the guest's address `addr` is, if all of `len` bytes are there.
    pub fn host(&self, addr: u64, len: u32) -> Option<*mut u8> {
        let off = addr.checked_sub(self.start)?;
        (off <= self.size && u64::from(len) <= self.size - off).then(|| unsafe { self.at.add(off as usize) })
    }

    /// The other way round.
    fn addr(&self, p: Part) -> Option<u64> {
        let off = (p.at as u64).checked_sub(self.at as u64)?;
        (off <= self.size && p.len as u64 <= self.size - off).then_some(self.start + off)
    }
}

/// Memory shared with one netd: queues, lists of the parts of packets, and
/// buffers for either direction. It ends with this.
pub(super) struct Shared {
    at: *mut u8,
    size: usize,
    /// Buffers for packets to the guest.
    slots: u32,
    pub rx: Ring,
    pub tx: Ring,
    /// Names for packets from the guest.
    pub free: Vec<Name>,
    /// Whether netd reaches the guest's memory.
    pub ram: Option<Ram>,
}

impl Shared {
    /// `memory` as netd describes it.
    pub fn new(memory: &OwnedFd, size: u64, slots: u32, rx: OwnedFd, tx: OwnedFd) -> Result<Self, &'static str> {
        if slots == 0 || slots > SIZE as u32 || size < SLOTS + (u64::from(slots) + SIZE as u64) * SLOT {
            return Err("netd has memory of another size");
        }
        let size = size as usize;
        let at = system::map(memory, size).ok_or("cannot map netd's memory")?;
        // SAFETY: there is room for them, as was just checked.
        let ring = |q: Queue, kick| unsafe { Ring::new(at.add(RINGS[q as usize] as usize), kick) };
        Ok(Shared {
            at,
            size,
            slots,
            rx: ring(Queue::Rx, rx),
            tx: ring(Queue::Tx, tx),
            free: Name::all().rev().collect(),
            ram: None,
        })
    }

    /// Of a buffer for a packet to the guest.
    pub fn slot(&self, n: u32) -> Option<*mut u8> {
        (n < self.slots).then(|| unsafe { self.at.add((SLOTS + u64::from(n) * SLOT) as usize) })
    }

    /// Tells netd that it can fill that buffer.
    pub fn offer_slot(&mut self, n: u32) {
        if let Some(name) = Name::new(n) {
            self.rx.offer(
                name,
                Desc { addr: SHARED + SLOTS + u64::from(n) * SLOT, len: SLOT as u32, flags: WRITE, next: 0 },
            );
        }
    }

    /// All of them. Netd's queue of buffers is empty so far.
    pub fn offer_slots(&mut self) {
        for n in 0..self.slots {
            self.offer_slot(n);
        }
        self.rx.publish();
    }

    /// Begins the list of a packet's parts.
    pub fn list(&self, name: Name) -> List {
        let off = TABLES + (name.index() * PARTS * size_of::<Desc>()) as u64;
        List { at: unsafe { self.at.add(off as usize) }.cast(), off, n: 0, total: 0 }
    }

    /// Passes a packet to netd by the places of its parts.
    pub fn offer_list(&mut self, name: Name, l: List) {
        debug_assert!(l.n > 0);
        unsafe { (*l.at.add(l.n - 1)).flags = 0 };
        self.tx.offer(
            name,
            Desc { addr: SHARED + l.off, len: (l.n * size_of::<Desc>()) as u32, flags: INDIRECT, next: 0 },
        );
    }

    /// Passes a copy of a packet to netd, and returns where that is.
    pub fn offer_copy(&mut self, fw: Framework, name: Name, e: &Element) -> Option<&[u8]> {
        let total = fw.readable(e);
        let off = SLOTS + (u64::from(self.slots) + name.index() as u64) * SLOT;
        let to = unsafe { self.at.add(off as usize) };
        if total == 0 || total > SLOT as usize || !fw.read(e, to, total) {
            return None;
        }
        self.tx.offer(name, Desc { addr: SHARED + off, len: total as u32, flags: 0, next: 0 });
        // Netd only reads it.
        Some(unsafe { std::slice::from_raw_parts(to, total) })
    }

    /// The list of a packet of the framework's.
    pub fn list_of(&self, fw: Framework, name: Name, e: &Element) -> Option<List> {
        let ram = self.ram?;
        let mut l = self.list(name);
        for p in fw.parts(e, &mut [Part::NONE; PARTS]) {
            l.push(ram.addr(*p)?, p.len as u32).ok()?;
        }
        (l.n > 0).then_some(l)
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        system::unmap(self.at, self.size);
    }
}

/// The parts of a packet, by their addresses for the guest.
pub(super) struct List {
    at: *mut Desc,
    off: u64,
    n: usize,
    pub total: usize,
}

pub(super) struct TooMany;

impl List {
    pub fn push(&mut self, addr: u64, len: u32) -> Result<(), TooMany> {
        if self.n == PARTS {
            return Err(TooMany);
        }
        unsafe { *self.at.add(self.n) = Desc { addr, len, flags: NEXT, next: self.n as u16 + 1 } };
        self.n += 1;
        self.total += len as usize;
        Ok(())
    }

    /// Whether this can be a packet.
    pub fn plausible(&self) -> bool {
        self.n > 0 && (VNET + 1..=SLOT as usize).contains(&self.total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_have_to_be_the_guests() {
        let mut memory = [0u8; 100];
        let ram = Ram { at: memory.as_mut_ptr(), start: 0x4000_0000, size: 100 };
        assert_eq!(ram.host(0x4000_0000, 100), Some(ram.at));
        assert_eq!(ram.host(0x4000_0064, 0), Some(unsafe { ram.at.add(100) }));
        for (addr, len) in [(0x4000_0001, 100), (0x3fff_ffff, 2), (0x4000_0065, 0), (u64::MAX, 1), (0, 0)] {
            assert_eq!(ram.host(addr, len), None, "{addr:#x} {len}");
        }
        assert_eq!(ram.addr(Part { at: unsafe { ram.at.add(10) }, len: 90 }), Some(0x4000_000a));
        assert_eq!(ram.addr(Part { at: unsafe { ram.at.add(10) }, len: 91 }), None);
    }
}
