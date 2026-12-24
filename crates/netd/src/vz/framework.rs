//! What the device needs of the framework, whoever provides it.

use std::ffi::c_void;
use std::ptr::NonNull;

use crate::engine::virtio;

/// An element of one of the guest's queues: a packet, or a buffer for one. It is
/// valid until it is given back, or forgotten after the guest has stopped.
#[repr(transparent)]
pub struct Element(NonNull<c_void>);

/// The guest's queues, by their numbers.
#[repr(i32)]
#[derive(Clone, Copy)]
pub enum Queue {
    /// Packets to the guest.
    Rx = 0,
    /// Those from it.
    Tx = 1,
}

/// A part of a packet.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Part {
    pub at: *const u8,
    pub len: usize,
}

impl Part {
    pub const NONE: Self = Part { at: std::ptr::null(), len: 0 };
}

/// These functions are called on the device's queue. Go's order of them has to
/// be the same (go/vz_fallback_darwin.go).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ops {
    pub next: unsafe extern "C" fn(*mut c_void, Queue) -> Option<Element>,
    pub give_back: unsafe extern "C" fn(*mut c_void, Element),
    pub forget: unsafe extern "C" fn(*mut c_void, Element),
    pub readable: unsafe extern "C" fn(*mut c_void, &Element) -> usize,
    pub writable: unsafe extern "C" fn(*mut c_void, &Element) -> usize,
    pub read: unsafe extern "C" fn(*mut c_void, &Element, *mut u8, usize) -> bool,
    pub write: unsafe extern "C" fn(*mut c_void, &Element, *const u8, usize) -> bool,
    /// Optional.
    pub parts: Option<unsafe extern "C" fn(*mut c_void, &Element, *mut Part, usize) -> usize>,
    pub map: unsafe extern "C" fn(*mut c_void, u64, u64) -> *mut u8,
}

#[derive(Clone, Copy)]
pub(super) struct Framework {
    ops: Ops,
    ctx: *mut c_void,
}

impl Framework {
    /// # Safety
    /// They have to do what is said below, with `ctx`.
    pub unsafe fn new(ops: Ops, ctx: *mut c_void) -> Self {
        Framework { ops, ctx }
    }

    pub fn next(self, queue: Queue) -> Option<Element> {
        unsafe { (self.ops.next)(self.ctx, queue) }
    }

    pub fn give_back(self, e: Element) {
        unsafe { (self.ops.give_back)(self.ctx, e) }
    }

    /// Once the guest has stopped.
    pub fn forget(self, e: Element) {
        unsafe { (self.ops.forget)(self.ctx, e) }
    }

    /// Bytes that we may read.
    pub fn readable(self, e: &Element) -> usize {
        unsafe { (self.ops.readable)(self.ctx, e) }
    }

    /// Bytes that we may write.
    pub fn writable(self, e: &Element) -> usize {
        unsafe { (self.ops.writable)(self.ctx, e) }
    }

    /// Copies exactly `len` bytes.
    pub fn read(self, e: &Element, to: *mut u8, len: usize) -> bool {
        unsafe { (self.ops.read)(self.ctx, e, to, len) }
    }

    pub fn write(self, e: &Element, from: *const u8, len: usize) -> bool {
        unsafe { (self.ops.write)(self.ctx, e, from, len) }
    }

    /// Where the readable buffers are; none if that is unknown.
    pub fn parts<'a>(self, e: &Element, room: &'a mut [Part]) -> &'a [Part] {
        let n = self.ops.parts.map_or(0, |f| unsafe { f(self.ctx, e, room.as_mut_ptr(), room.len()) });
        &room[..n]
    }

    /// Where the guest's memory from `start` on is in this program, or null. The
    /// last one stays valid until the guest stops.
    pub fn map(self, start: u64, len: u64) -> *mut u8 {
        unsafe { (self.ops.map)(self.ctx, start, len) }
    }
}

/// Of virtio-net and virtio.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Features(pub u64);

impl Features {
    /// A packet to the guest may take several buffers.
    pub const MERGE: Self = Self::of(&[virtio::F_MRG_RXBUF]);
    pub const PACKED: Self = Self::of(&[34]);
    const OFFLOADS: Self = Self::of(&[
        virtio::F_CSUM,
        virtio::F_GUEST_CSUM,
        virtio::F_GUEST_TSO4,
        virtio::F_GUEST_TSO6,
        virtio::F_HOST_TSO4,
        virtio::F_HOST_TSO6,
        virtio::F_MRG_RXBUF,
    ]);
    /// What the device has; MTU, MAC and STATUS too.
    pub const OFFERED: Self = Self(Self::OFFLOADS.0 | Self::of(&[3, 5, 16]).0);
    /// What netd has to know of.
    pub const NET: Self = Self(Self::OFFLOADS.0 | Self::of(&[virtio::F_VERSION_1]).0);

    const fn of(bits: &[u32]) -> Self {
        let (mut all, mut i) = (0, 0);
        while i < bits.len() {
            all |= 1 << bits[i];
            i += 1;
        }
        Features(all)
    }

    pub fn has(self, all: Self) -> bool {
        self.0 & all.0 == all.0
    }

    pub fn only(self, some: Self) -> Self {
        Features(self.0 & some.0)
    }
}
