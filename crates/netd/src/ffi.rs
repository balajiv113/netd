//! The C interface, include/netd.h: one network in the calling program.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::Mutex;

use crate::network::{self, Network};
use crate::{control, options};

/// The network of `netd_start`.
static STARTED: Mutex<Option<Network>> = Mutex::new(None);

fn started() -> Result<Network, String> {
    STARTED.lock().unwrap().clone().ok_or_else(|| "netd is not running".into())
}

fn start(lines: &str) -> Result<(), String> {
    let mut started = STARTED.lock().unwrap();
    if started.is_some() {
        return Err("netd runs already".into());
    }
    *started = Some(options::parse_lines(lines)?.start()?);
    Ok(())
}

/// See include/netd.h.
///
/// # Safety
/// `options` must be a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_start(options: *const libc::c_char) -> *const libc::c_char {
    let options = unsafe { CStr::from_ptr(options) }.to_string_lossy();
    answer(start(&options))
}

fn answer(res: Result<(), String>) -> *const libc::c_char {
    match res {
        Ok(()) => std::ptr::null(),
        Err(e) => c_string(&e),
    }
}

fn c_string(s: &str) -> *mut libc::c_char {
    CString::new(s.replace('\0', " ")).unwrap().into_raw()
}

/// See include/netd.h.
///
/// # Safety
/// `request` must be a C string, `fd` negative or a descriptor that is given
/// away, and `result_fd` null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_call(
    request: *const libc::c_char,
    fd: libc::c_int,
    result_fd: *mut libc::c_int,
) -> *mut libc::c_char {
    let mut fds = VecDeque::new();
    if fd >= 0 {
        // SAFETY: the caller gives it away.
        fds.push_back(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    let request = unsafe { CStr::from_ptr(request) }.to_string_lossy();
    let (text, fd) = match started() {
        Ok(net) => control::answer(&net, &request, &mut fds),
        Err(e) => (serde_json::json!({ "error": e }).to_string(), None),
    };
    if !result_fd.is_null() {
        unsafe { *result_fd = fd.map_or(-1, IntoRawFd::into_raw_fd) };
    }
    c_string(&text)
}

/// See include/netd.h.
///
/// # Safety
/// `answer` must be null or come from another function here, once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_free(answer: *mut libc::c_char) {
    if !answer.is_null() {
        drop(unsafe { CString::from_raw(answer) });
    }
}

fn forward(spec: &str) -> Result<(), String> {
    let ((proto, host), ip, port) = options::parse_forward(spec)?;
    started()?.forward(proto, host, &ip.map(|ip| ip.to_string()).unwrap_or_default(), port).map(drop)
}

/// See include/netd.h.
///
/// # Safety
/// `spec` must be a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_forward(spec: *const libc::c_char) -> *const libc::c_char {
    answer(forward(&unsafe { CStr::from_ptr(spec) }.to_string_lossy()))
}

/// See include/netd.h.
///
/// # Safety
/// `addr` must be a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_unforward(addr: *const libc::c_char) -> *const libc::c_char {
    let addr = unsafe { CStr::from_ptr(addr) }.to_string_lossy();
    answer(network::host_port(&addr).and_then(|(proto, a)| started()?.unforward(proto, a)))
}
