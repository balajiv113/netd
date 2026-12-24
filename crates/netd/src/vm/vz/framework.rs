//! What the device needs of the framework, whoever provides it.

use std::ffi::c_void;
use std::ptr::NonNull;

use crate::vm::virtio::Queue;

/// An element of one of the guest's queues: a packet, or a buffer for one. It is
/// valid until it is given back, or forgotten after the guest has stopped.
pub struct Element(Handle);

/// The name that whoever provides the framework has for an element.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct Handle(pub NonNull<c_void>);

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
    pub next: unsafe extern "C" fn(*mut c_void, Queue) -> Option<Handle>,
    pub give_back: unsafe extern "C" fn(*mut c_void, Handle),
    pub forget: unsafe extern "C" fn(*mut c_void, Handle),
    pub readable: unsafe extern "C" fn(*mut c_void, Handle) -> usize,
    pub writable: unsafe extern "C" fn(*mut c_void, Handle) -> usize,
    pub read: unsafe extern "C" fn(*mut c_void, Handle, *mut u8, usize) -> bool,
    pub write: unsafe extern "C" fn(*mut c_void, Handle, *const u8, usize) -> bool,
    /// Optional.
    pub parts: Option<unsafe extern "C" fn(*mut c_void, Handle, *mut Part, usize) -> usize>,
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
        unsafe { (self.ops.next)(self.ctx, queue) }.map(Element)
    }

    pub fn give_back(self, e: Element) {
        unsafe { (self.ops.give_back)(self.ctx, e.0) }
    }

    /// Once the guest has stopped.
    pub fn forget(self, e: Element) {
        unsafe { (self.ops.forget)(self.ctx, e.0) }
    }

    /// Bytes that we may read.
    pub fn readable(self, e: &Element) -> usize {
        unsafe { (self.ops.readable)(self.ctx, e.0) }
    }

    /// Bytes that we may write.
    pub fn writable(self, e: &Element) -> usize {
        unsafe { (self.ops.writable)(self.ctx, e.0) }
    }

    /// Copies exactly `len` bytes.
    pub fn read(self, e: &Element, to: *mut u8, len: usize) -> bool {
        unsafe { (self.ops.read)(self.ctx, e.0, to, len) }
    }

    pub fn write(self, e: &Element, from: *const u8, len: usize) -> bool {
        unsafe { (self.ops.write)(self.ctx, e.0, from, len) }
    }

    /// Where the readable buffers are; none if that is unknown.
    pub fn parts<'a>(self, e: &Element, room: &'a mut [Part]) -> &'a [Part] {
        let n = self.ops.parts.map_or(0, |f| unsafe { f(self.ctx, e.0, room.as_mut_ptr(), room.len()) });
        &room[..n]
    }

    /// Where the guest's memory from `start` on is in this program, or null. The
    /// last one stays valid until the guest stops.
    pub fn map(self, start: u64, len: u64) -> *mut u8 {
        unsafe { (self.ops.map)(self.ctx, start, len) }
    }
}
