//! What the device needs of macOS: dispatch queues, a lock, and handing the
//! guest's memory to another process.

use std::cell::UnsafeCell;
use std::ffi::{CStr, c_char, c_void};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::ptr::null_mut;
use std::time::Duration;

type Function = extern "C" fn(*mut c_void);

unsafe extern "C" {
    static _dispatch_source_type_read: c_void;
    fn dispatch_retain(object: *mut c_void);
    fn dispatch_release(object: *mut c_void);
    fn dispatch_resume(object: *mut c_void);
    fn dispatch_get_current_queue() -> *mut c_void;
    fn dispatch_get_global_queue(class: isize, flags: usize) -> *mut c_void;
    fn dispatch_set_target_queue(object: *mut c_void, queue: *mut c_void);
    fn dispatch_set_context(object: *mut c_void, ctx: *mut c_void);
    fn dispatch_async_f(queue: *mut c_void, ctx: *mut c_void, f: Function);
    fn dispatch_sync_f(queue: *mut c_void, ctx: *mut c_void, f: Function);
    fn dispatch_after_f(at: u64, queue: *mut c_void, ctx: *mut c_void, f: Function);
    fn dispatch_time(base: u64, nanoseconds: i64) -> u64;
    fn dispatch_source_create(kind: *const c_void, handle: usize, mask: usize, queue: *mut c_void) -> *mut c_void;
    fn dispatch_source_set_event_handler_f(source: *mut c_void, f: Function);
    fn dispatch_source_set_cancel_handler_f(source: *mut c_void, f: Function);
    fn dispatch_source_cancel(source: *mut c_void);

    fn os_unfair_lock_lock(lock: *mut u32);
    fn os_unfair_lock_unlock(lock: *mut u32);

    static mach_task_self_: u32;
    static bootstrap_port: u32;
    fn mach_make_memory_entry_64(
        task: u32,
        size: *mut u64,
        offset: u64,
        permission: i32,
        entry: *mut u32,
        parent: u32,
    ) -> i32;
    fn mach_port_deallocate(task: u32, name: u32) -> i32;
    fn mach_msg_send(msg: *mut u32) -> i32;
    fn mach_error_string(e: i32) -> *const c_char;
    fn bootstrap_look_up(bp: u32, name: *const c_char, port: *mut u32) -> i32;
}

/// A serial dispatch queue, kept for good.
#[derive(Clone, Copy)]
pub(super) struct Dispatch(*mut c_void);

impl Dispatch {
    /// `queue`, or the current one for null.
    ///
    /// # Safety
    /// `queue` must be a dispatch queue or null.
    pub unsafe fn keep(queue: *mut c_void) -> Self {
        unsafe {
            let q = if queue.is_null() { dispatch_get_current_queue() } else { queue };
            dispatch_retain(q);
            Dispatch(q)
        }
    }

    /// Lets it run on the slow cores.
    pub fn lower_priority(self) {
        const UTILITY: isize = 0x11;
        unsafe { dispatch_set_target_queue(self.0, dispatch_get_global_queue(UTILITY, 0)) };
    }

    pub fn soon(self, ctx: *mut c_void, f: Function) {
        unsafe { dispatch_async_f(self.0, ctx, f) };
    }

    pub fn after(self, d: Duration, ctx: *mut c_void, f: Function) {
        unsafe { dispatch_after_f(dispatch_time(0, d.as_nanos() as i64), self.0, ctx, f) };
    }

    /// Enters the queue, and returns when `f` is done.
    pub fn enter<R>(self, f: impl FnOnce() -> R) -> R {
        struct Call<F, R>(Option<F>, Option<R>);
        extern "C" fn run<F: FnOnce() -> R, R>(ctx: *mut c_void) {
            // SAFETY: that of the caller, which waits.
            let c = unsafe { &mut *ctx.cast::<Call<F, R>>() };
            c.1 = c.0.take().map(|f| f());
        }
        fn runner<F: FnOnce() -> R, R>(_: &Call<F, R>) -> Function {
            run::<F, R>
        }
        let mut c = Call(Some(f), None);
        let run = runner(&c);
        unsafe { dispatch_sync_f(self.0, (&raw mut c).cast(), run) };
        c.1.unwrap()
    }
}

/// Calls a function on a queue whenever a descriptor is readable.
pub(super) struct Watch(*mut c_void);

struct Watched {
    fd: OwnedFd,
    ctx: *mut c_void,
    session: u32,
    ready: Ready,
}

type Ready = fn(*mut c_void, u32, BorrowedFd);

impl Watch {
    /// Takes the descriptor over. `ready` gets `ctx`, `session` and the descriptor.
    pub fn new(queue: Dispatch, fd: OwnedFd, ctx: *mut c_void, session: u32, ready: Ready) -> Self {
        extern "C" fn event(w: *mut c_void) {
            let w = unsafe { &*w.cast::<Watched>() };
            (w.ready)(w.ctx, w.session, w.fd.as_fd());
        }
        extern "C" fn cancelled(w: *mut c_void) {
            // SAFETY: nothing comes after this.
            drop(unsafe { Box::from_raw(w.cast::<Watched>()) });
        }
        unsafe {
            let s = dispatch_source_create(&raw const _dispatch_source_type_read, fd.as_raw_fd() as usize, 0, queue.0);
            dispatch_set_context(s, Box::into_raw(Box::new(Watched { fd, ctx, session, ready })).cast());
            dispatch_source_set_event_handler_f(s, event);
            dispatch_source_set_cancel_handler_f(s, cancelled);
            dispatch_resume(s);
            Watch(s)
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        unsafe {
            dispatch_source_cancel(self.0);
            dispatch_release(self.0);
        }
    }
}

#[derive(Default)]
pub(super) struct Lock(UnsafeCell<u32>);

impl Lock {
    pub fn with<R>(&self, f: impl FnOnce() -> R) -> R {
        unsafe { os_unfair_lock_lock(self.0.get()) };
        let r = f();
        unsafe { os_unfair_lock_unlock(self.0.get()) };
        r
    }
}

/// Which pages at `at` are in memory; all if that is unknown.
pub(super) fn resident(at: *const u8, pages: &mut [u8], page: usize) {
    unsafe extern "C" {
        fn mincore(at: *const c_void, len: usize, there: *mut c_char) -> i32;
    }
    if unsafe { mincore(at.cast(), pages.len() * page, pages.as_mut_ptr().cast()) } != 0 {
        pages.fill(1);
    }
}

/// Sends the right to use `size` bytes at `at` to who has registered `service`.
pub(super) fn send_memory(at: *mut u8, size: u64, service: &CStr) -> Result<(), String> {
    const READ_WRITE_SHARED: i32 = 3 | 0x40_0000; // VM_PROT_READ | VM_PROT_WRITE | MAP_MEM_VM_SHARE
    const FAILURE: i32 = 5;
    const COPY_SEND: u32 = 19;
    let (mut got, mut entry, mut to) = (size, 0, 0);
    let e = unsafe {
        let task = mach_task_self_;
        let mut e = mach_make_memory_entry_64(task, &mut got, at as u64, READ_WRITE_SHARED, &mut entry, 0);
        if e == 0 {
            e = if got >= size { bootstrap_look_up(bootstrap_port, service.as_ptr(), &mut to) } else { FAILURE };
        }
        if e == 0 {
            // A complex message with one descriptor, of a port; its last word has
            // the disposition and the type.
            let mut m: [u32; 10] = [COPY_SEND | 1 << 31, 40, to, 0, 0, 0, 1, entry, 0, COPY_SEND << 16];
            // It waits if the queue is full, but this is the only message there.
            e = mach_msg_send(m.as_mut_ptr());
        }
        for port in [entry, to] {
            if port != 0 {
                mach_port_deallocate(task, port);
            }
        }
        e
    };
    if e == 0 { Ok(()) } else { Err(unsafe { CStr::from_ptr(mach_error_string(e)) }.to_string_lossy().into_owned()) }
}

/// Shared memory of netd.
pub(super) fn map(fd: &OwnedFd, size: usize) -> Option<*mut u8> {
    let p = unsafe {
        libc::mmap(null_mut(), size, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd.as_raw_fd(), 0)
    };
    (p != libc::MAP_FAILED).then_some(p.cast())
}

pub(super) fn unmap(at: *mut u8, size: usize) {
    unsafe { libc::munmap(at.cast(), size) };
}

/// Whether the guest's memory at `at` has these bytes.
pub(super) fn same(at: *const u8, bytes: &[u8]) -> bool {
    unsafe { libc::memcmp(at.cast(), bytes.as_ptr().cast(), bytes.len()) == 0 }
}

pub(super) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    unsafe { libc::arc4random_buf(b.as_mut_ptr().cast(), N) };
    b
}

/// A byte from a socket, if there is one; an error if it has ended.
pub(super) fn receive_byte(fd: BorrowedFd) -> Result<Option<u8>, ()> {
    let mut b = 0u8;
    match unsafe { libc::recv(fd.as_raw_fd(), (&raw mut b).cast(), 1, libc::MSG_DONTWAIT) } {
        1 => Ok(Some(b)),
        n if n < 0 && crate::system::errno() == libc::EAGAIN => Ok(None),
        _ => Err(()),
    }
}

/// Not for programs that this one starts, and no signal if nobody reads.
pub(super) fn keep_private(fd: &OwnedFd) {
    unsafe {
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETNOSIGPIPE, 1);
    }
}

pub(super) fn page() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}
