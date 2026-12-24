//! The queues shared with netd, seen as their guest, and the layout of the
//! guest's own ones.

use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicU16, Ordering, fence};

use crate::engine::vz::{AVAIL as AVAIL_AT, QUEUE, USED as USED_AT};

pub(super) const NEXT: u16 = 1;
pub(super) const WRITE: u16 = 2;
pub(super) const INDIRECT: u16 = 4;

/// Descriptors per queue.
pub(super) const SIZE: usize = QUEUE as usize;

/// What netd calls a packet from the guest, or a place in one of its queues.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Name(u8);

impl Name {
    /// Of a number from netd, which may be wrong.
    pub fn new(n: u32) -> Option<Self> {
        u8::try_from(n).ok().map(Name)
    }

    pub fn all() -> impl DoubleEndedIterator<Item = Self> {
        (0..=u8::MAX).map(Name)
    }

    pub fn index(self) -> usize {
        usize::from(self.0)
    }
}

const _: () = assert!(SIZE == 256);

/// A descriptor of a split queue.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// The guest's side of a split queue in the memory shared with netd.
pub(super) struct Ring {
    desc: *mut Desc,
    avail: *mut u16,
    used: *mut u16,
    next: u16,
    published: u16,
    /// Of the used ones.
    seen: u16,
    kick: OwnedFd,
}

impl Ring {
    /// # Safety
    /// There has to be room for a queue at `at`, for as long as this is used.
    pub unsafe fn new(at: *mut u8, kick: OwnedFd) -> Self {
        let part = |n: u64| unsafe { at.add(n as usize) };
        Ring { desc: at.cast(), avail: part(AVAIL_AT).cast(), used: part(USED_AT).cast(), next: 0, published: 0, seen: 0, kick }
    }

    fn avail(&self, i: usize) -> &AtomicU16 {
        unsafe { AtomicU16::from_ptr(self.avail.add(i)) }
    }

    fn used(&self, i: usize) -> &AtomicU16 {
        unsafe { AtomicU16::from_ptr(self.used.add(i)) }
    }

    pub fn offer(&mut self, name: Name, d: Desc) {
        unsafe { *self.desc.add(name.index()) = d };
        self.avail(2 + usize::from(self.next) % SIZE).store(u16::from(name.0), Ordering::Relaxed);
        self.next = self.next.wrapping_add(1);
    }

    pub fn publish(&mut self) {
        if self.published == self.next {
            return;
        }
        self.avail(1).store(self.next, Ordering::Release);
        fence(Ordering::SeqCst);
        let event = self.used(2 + 4 * SIZE).load(Ordering::Relaxed);
        let old = std::mem::replace(&mut self.published, self.next);
        if self.next.wrapping_sub(event).wrapping_sub(1) < self.next.wrapping_sub(old) {
            self.kick();
        }
    }

    pub fn kick(&self) {
        let one = 1u64;
        // Full: notified already.
        unsafe { libc::write(self.kick.as_raw_fd(), (&raw const one).cast(), 8) };
    }

    /// How many netd is done with.
    pub fn ready(&self) -> u16 {
        self.used(1).load(Ordering::Acquire).wrapping_sub(self.seen)
    }

    /// The oldest that netd is done with, and its length; it stays until `done`.
    pub fn first(&self) -> Option<(u32, u32)> {
        if self.ready() == 0 {
            return None;
        }
        let e = unsafe { self.used.add(2).cast::<u32>().add(2 * (usize::from(self.seen) % SIZE)) };
        Some(unsafe { (*e, *e.add(1)) })
    }

    pub fn done(&mut self) {
        self.seen = self.seen.wrapping_add(1);
    }

    /// Asks to be notified of the next one; true if there is one already.
    pub fn ask(&self) -> bool {
        self.avail(2 + SIZE).store(self.seen, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        self.ready() != 0
    }
}

/// A descriptor of a packed queue, as the guest has them.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Packed {
    pub addr: u64,
    pub len: u32,
    pub id: u16,
    pub flags: u16,
}

pub(super) const AVAIL: u16 = 1 << 7;
pub(super) const USED: u16 = 1 << 15;

/// Whether the guest has put a descriptor with these flags there; `wrap` changes
/// each time the queue starts over.
pub(super) fn offered(flags: u16, wrap: bool) -> bool {
    (flags & AVAIL != 0) == wrap && (flags & USED != 0) != wrap
}

/// The flags of one that is used.
pub(super) fn used(wrap: bool) -> u16 {
    if wrap { AVAIL | USED } else { 0 }
}

/// Where someone is in a packed queue.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Place {
    pub slot: u16,
    pub wrap: bool,
}

impl Place {
    pub fn step(&mut self, size: u16) {
        self.slot += 1;
        if self.slot == size {
            *self = Place { slot: 0, wrap: !self.wrap };
        }
    }
}

/// One of the guest's packed queues, in its memory.
#[derive(Clone, Copy)]
pub(super) struct PackedRing {
    at: *mut Packed,
    pub size: u16,
}

impl PackedRing {
    /// # Safety
    /// All of the queue has to be in the guest's memory, while this is used.
    pub unsafe fn new(at: *mut Packed, size: u16) -> Self {
        PackedRing { at, size }
    }

    /// Slots that are too high start over.
    fn slot(&self, slot: u16) -> *mut Packed {
        unsafe { self.at.add(usize::from(slot % self.size)) }
    }

    /// What the guest offers there, if it does. Read once, as it may change it.
    pub fn offered(&self, p: Place) -> Option<Packed> {
        let flags = self.flags(p.slot);
        offered(flags, p.wrap).then(|| Packed { flags, ..self.read(p.slot) })
    }

    pub fn flags(&self, slot: u16) -> u16 {
        unsafe { AtomicU16::from_ptr(&raw mut (*self.slot(slot)).flags) }.load(Ordering::Acquire)
    }

    pub fn read(&self, slot: u16) -> Packed {
        unsafe { self.slot(slot).read_volatile() }
    }

    pub fn change_flags(&self, slot: u16, f: impl FnOnce(u16) -> u16) {
        unsafe { (*self.slot(slot)).flags = f((*self.slot(slot)).flags) };
    }

    pub fn set_id(&self, slot: u16, id: u16) {
        unsafe { (*self.slot(slot)).id = id };
    }

    /// Marks one as used.
    pub fn set_used(&self, p: Place, id: u16, len: u32) {
        unsafe {
            let d = self.slot(p.slot);
            ((*d).id, (*d).len) = (id, len);
            (*d).flags = used(p.wrap);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd;

    use super::*;

    #[test]
    fn flags_tell_whose_turn_it_is() {
        let mut memory = [Packed { addr: 7, len: 1, id: 2, flags: 0 }; 2];
        let ring = unsafe { PackedRing::new(memory.as_mut_ptr(), 2) };
        let mut p = Place { slot: 1, wrap: true };
        for new in [AVAIL, USED] {
            assert!(ring.offered(p).is_none(), "nothing there yet, or used in the round before");
            ring.change_flags(p.slot, |_| new | WRITE);
            assert_eq!(ring.offered(p).map(|d| (d.addr, d.flags)), Some((7, new | WRITE)));
            ring.set_used(p, 3, 4);
            assert!(ring.offered(p).is_none(), "used now");
            assert_eq!((ring.read(1).id, ring.read(1).len), (3, 4));
            p.step(2);
            p.step(2);
        }
        assert_eq!(p, Place { slot: 1, wrap: true });
    }

    #[test]
    fn netd_is_kicked_only_if_it_asked() {
        let mut memory = vec![0u64; 0x4000 / 8];
        let at = memory.as_mut_ptr().cast::<u8>();
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let [ours, kick] = fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        let kicks = || unsafe { libc::read(ours.as_raw_fd(), [0u8; 64].as_mut_ptr().cast(), 64) }.max(0) / 8;
        let mut r = unsafe { Ring::new(at, kick) };
        let d = Desc { addr: 0, len: 0, flags: 0, next: 0 };
        r.offer(Name(5), d);
        r.publish();
        assert_eq!(kicks(), 1); // it waits for the first one
        r.offer(Name(6), d);
        r.publish();
        r.publish();
        assert_eq!(kicks(), 0);
        assert!(!r.ask());
        // Netd is done with 5.
        unsafe {
            let used = at.add(USED_AT as usize).cast::<u16>();
            used.add(2).cast::<u32>().write(5);
            used.add(2).cast::<u32>().add(1).write(77);
            used.add(1).write(1);
        }
        assert!(r.ask());
        assert_eq!((r.ready(), r.first()), (1, Some((5, 77))));
        r.done();
        assert_eq!(r.first(), None);
    }
}
