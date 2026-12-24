//! The framework's functions, called through the Objective-C runtime: this needs
//! neither its SDK nor a compiler for Objective-C, and loads on any macOS. All of
//! them are public; see VZCustomVirtioDevice.h and VZVirtioQueue.h.

use std::ffi::{CStr, c_char, c_void};
use std::ptr::{NonNull, null_mut};
use std::sync::OnceLock;

use super::device::Device;
use super::framework::{Element, Features, Framework, Ops, Part, Queue};

type Object = *mut c_void;
type Selector = *const c_void;

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_msgSend();
    fn objc_retain(o: Object) -> Object;
    fn objc_release(o: Object);
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
    fn objc_initWeak(at: *mut Object, o: Object) -> Object;
    fn objc_loadWeakRetained(at: *mut Object) -> Object;
    fn objc_getClass(name: *const c_char) -> Object;
    fn objc_getProtocol(name: *const c_char) -> Object;
    fn objc_allocateClassPair(parent: Object, name: *const c_char, extra: usize) -> Object;
    fn objc_registerClassPair(class: Object);
    fn class_addProtocol(class: Object, protocol: Object) -> bool;
    fn class_addMethod(class: Object, name: Selector, f: *const c_void, types: *const c_char) -> bool;
    fn class_createInstance(class: Object, extra: usize) -> Object;
    fn object_getIndexedIvars(o: Object) -> *mut c_void;
    fn sel_registerName(name: *const c_char) -> Selector;
}

/// `send!(object, c"name:", value => type; result)`: the types are those of the
/// framework's headers, which nothing checks. For null, the result is 0.
macro_rules! send {
    ($o:expr, $name:literal $(, $arg:expr => $t:ty)*; $r:ty) => {{
        static NAME: OnceLock<usize> = OnceLock::new();
        let name = *NAME.get_or_init(|| sel_registerName($name.as_ptr()) as usize) as Selector;
        let f = std::mem::transmute::<*const c_void, unsafe extern "C" fn(Object, Selector $(, $t)*) -> $r>(objc_msgSend as *const c_void);
        f($o, name $(, $arg)*)
    }};
}

/// Objects that calls leave behind go with this. Netd's thread has no such pool.
struct Pool(*mut c_void);

impl Pool {
    fn new() -> Self {
        Pool(unsafe { objc_autoreleasePoolPush() })
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        unsafe { objc_autoreleasePoolPop(self.0) };
    }
}

/// An object that is kept while this is.
struct Kept(Object);

impl Kept {
    const NONE: Self = Kept(null_mut());

    unsafe fn new(o: Object) -> Self {
        Kept(unsafe { objc_retain(o) })
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        unsafe { objc_release(self.0) };
    }
}

/// What the functions below get as `ctx`; never freed.
struct Glue {
    device: Option<Device>,
    /// A VZCustomVirtioDevice, which ends with its VM.
    of: Object,
    queues: [Kept; 2],
    ram: Kept,
}

unsafe fn glue<'a>(ctx: *mut c_void) -> &'a mut Glue {
    unsafe { &mut *ctx.cast() }
}

impl Element {
    fn object(&self) -> Object {
        // SAFETY: that is what it is made of.
        unsafe { std::mem::transmute_copy(self) }
    }
}

unsafe extern "C" fn next(ctx: *mut c_void, queue: Queue) -> Option<Element> {
    let _pool = Pool::new();
    unsafe {
        let e = objc_retain(send!(glue(ctx).queues[queue as usize].0, c"nextElement"; Object));
        std::mem::transmute::<Option<NonNull<c_void>>, Option<Element>>(NonNull::new(e))
    }
}

unsafe extern "C" fn give_back(_: *mut c_void, e: Element) {
    let _pool = Pool::new();
    unsafe {
        send!(e.object(), c"returnToQueue"; ());
        objc_release(e.object());
    }
}

unsafe extern "C" fn forget(_: *mut c_void, e: Element) {
    unsafe { objc_release(e.object()) };
}

unsafe extern "C" fn readable(_: *mut c_void, e: &Element) -> usize {
    unsafe { send!(e.object(), c"readBuffersByteCount"; usize) }
}

unsafe extern "C" fn writable(_: *mut c_void, e: &Element) -> usize {
    unsafe { send!(e.object(), c"writeBuffersByteCount"; usize) }
}

unsafe extern "C" fn read(_: *mut c_void, e: &Element, to: *mut u8, len: usize) -> bool {
    let _pool = Pool::new();
    unsafe { send!(e.object(), c"readBytesIntoBuffer:exactLength:error:", to => *mut u8, len => usize, null_mut() => *mut Object; bool) }
}

unsafe extern "C" fn write(_: *mut c_void, e: &Element, from: *const u8, len: usize) -> bool {
    let _pool = Pool::new();
    unsafe { send!(e.object(), c"writeBuffer:exactLength:error:", from => *const u8, len => usize, null_mut() => *mut Object; bool) }
}

unsafe extern "C" fn parts(_: *mut c_void, e: &Element, to: *mut Part, max: usize) -> usize {
    let _pool = Pool::new();
    unsafe {
        let list = send!(e.object(), c"readBuffers"; Object);
        let n = send!(list, c"count"; usize);
        if n > max {
            return 0;
        }
        for i in 0..n {
            let data = send!(list, c"objectAtIndex:", i => usize; Object);
            *to.add(i) = Part { at: send!(data, c"bytes"; *const u8), len: send!(data, c"length"; usize) };
        }
        n
    }
}

unsafe extern "C" fn map(ctx: *mut c_void, start: u64, len: u64) -> *mut u8 {
    let _pool = Pool::new();
    unsafe {
        let g = glue(ctx);
        let device = Kept(objc_loadWeakRetained(&mut g.of));
        let m = send!(device.0, c"guestMemoryMappingAtPhysicalAddress:length:", start => u64, len as usize => usize; Object);
        if m.is_null() {
            return null_mut();
        }
        // It keeps the memory.
        g.ram = Kept::new(m);
        send!(m, c"mutableBytes"; *mut u8)
    }
}

const OPS: Ops = Ops { next, give_back, forget, readable, writable, read, write, parts: Some(parts), map };

// The delegate: an object whose extra room has the address of its `Glue`.

unsafe fn of<'a>(delegate: Object) -> (&'a mut Glue, Device) {
    unsafe {
        let g = glue(*object_getIndexedIvars(delegate).cast());
        let d = g.device.expect("set before events");
        (g, d)
    }
}

unsafe extern "C" fn driver_ok(me: Object, _: Selector, device: Object) {
    unsafe {
        let (g, d) = of(me);
        let f = send!(device, c"negotiatedFeatures"; Object);
        let features = u64::from(send!(f, c"subset1"; u32)) << 32 | u64::from(send!(f, c"subset0"; u32));
        g.queues = [0, 1].map(|i| Kept::new(send!(device, c"queueAtIndex:", i => u16; Object)));
        let [rx, tx] = [0, 1].map(|i: usize| send!(g.queues[i].0, c"queueSize"; u16));
        d.start(Features(features), rx, tx);
    }
}

unsafe extern "C" fn ends(me: Object, _: Selector, _: Object) {
    let (g, d) = unsafe { of(me) };
    d.stop();
    g.queues = [Kept::NONE; 2];
    g.ram = Kept::NONE;
}

unsafe extern "C" fn resumes(me: Object, _: Selector, _: Object) {
    unsafe { of(me) }.1.turn_soon();
}

unsafe extern "C" fn notified(me: Object, _: Selector, _: Object, _: Object) {
    unsafe { of(me) }.1.turn();
}

/// The class of our delegates.
fn class() -> Object {
    static CLASS: OnceLock<usize> = OnceLock::new();
    *CLASS.get_or_init(|| unsafe {
        // Another copy of this library may be in the program.
        let name = std::ffi::CString::new(format!("NetdVzDevice{:x}", &raw const CLASS as usize)).unwrap();
        let class = objc_allocateClassPair(objc_getClass(c"NSObject".as_ptr()), name.as_ptr(), 0);
        let one = c"v@:@".as_ptr();
        for (name, f, types) in [
            (c"customVirtioDeviceDidAcceptDriverOk:", driver_ok as *const c_void, one),
            (c"customVirtioDeviceWillReset:", ends as *const c_void, one),
            (c"customVirtioDeviceWillStop:", ends as *const c_void, one),
            (c"customVirtioDeviceWillResume:", resumes as *const c_void, one),
            (c"customVirtioDevice:didReceiveNotificationForQueue:", notified as *const c_void, c"v@:@@".as_ptr()),
        ] {
            class_addMethod(class, sel_registerName(name.as_ptr()), f, types);
        }
        let protocol = objc_getProtocol(c"VZCustomVirtioDeviceDelegate".as_ptr());
        if !protocol.is_null() {
            class_addProtocol(class, protocol);
        }
        objc_registerClassPair(class);
        class as usize
    }) as Object
}

/// Serves a VZCustomVirtioDevice from now on. To be called on its queue.
///
/// # Safety
/// `device` must be an object.
pub(super) unsafe fn attach(device: Object, path: &CStr) -> bool {
    let _pool = Pool::new();
    unsafe {
        let wanted = objc_getClass(c"VZCustomVirtioDevice".as_ptr());
        if wanted.is_null() || !send!(device, c"isKindOfClass:", wanted => Object; bool) {
            return false;
        }
        let g = Box::into_raw(Box::new(Glue { device: None, of: null_mut(), queues: [Kept::NONE; 2], ram: Kept::NONE }));
        objc_initWeak(&raw mut (*g).of, device);
        let queue = send!(device, c"deviceQueue"; Object);
        (*g).device = Some(Device::new(path, Framework::new(OPS, g.cast()), queue));
        // The framework does not keep its delegates, so this one is never freed.
        let delegate = class_createInstance(class(), size_of::<*mut Glue>());
        *object_getIndexedIvars(delegate).cast::<*mut Glue>() = g;
        send!(device, c"setDelegate:", delegate => Object; ());
        true
    }
}
