//! The network device of a guest of Apple's Virtualization framework, on macOS
//! 27: moves packets between the guest's virtio queues and netd. It runs in the
//! program that has the guest, which loads netd as a library (libnetdvz.dylib),
//! while netd itself is another process or a part of the same one. The other end
//! is `server`, and include/netd.h has the functions for programs.
//!
//! * `device`: a device's life, and its connection to netd
//! * `packets`: packets through the functions of the framework, copied
//! * `guest`: the fast way, through the guest's own queues. It relies on what
//!   Apple does not document; docs/private.md tells what happens if that changes.
//! * `memory`: the guest's, and what is shared with netd
//! * `ring`: the queues shared with netd, and the layout of the guest's
//! * `framework`: what the device needs of the framework, and `objc` its functions
//! * `layout`, `server`: what both ends know, and netd's end
//! * `system`: the parts of macOS that this needs
//!
//! Everything runs on the device's own serial queue. If netd is in this program
//! its thread enters that queue to do the work.

mod device;
mod framework;
mod guest;
mod layout;
mod memory;
mod objc;
mod packets;
mod ring;
pub mod server;
mod system;

use std::ffi::{CStr, c_char, c_void};

use crate::vm::virtio::Features;
use device::Device;
use framework::{Framework, Ops};

/// What the device has to offer; `Features::PACKED` is the framework's.
const OFFERED: Features = Features::OFFLOADS.and(Features::MTU).and(Features::MAC).and(Features::STATUS);

/// If a packet may take several buffers, the guest has many small ones: best for
/// `guest`, which fills them itself. Otherwise each is as large as a packet, of
/// which the framework's functions need far fewer calls.
fn offered(search: bool) -> Features {
    if search { OFFERED } else { Features(OFFERED.0 & !Features::MERGE.0) }
}

/// Changes when a function here does.
const ABI: u32 = 4;

#[unsafe(no_mangle)]
pub extern "C" fn netd_vz_abi() -> u32 {
    ABI
}

#[unsafe(no_mangle)]
pub extern "C" fn netd_vz_device_features() -> u32 {
    offered(guest::is_on()).0 as u32
}

/// See include/netd.h.
///
/// # Safety
/// The pointers must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_vz_device_config(mac: *const [u8; 6], config: *mut [u8; 12]) {
    let m = unsafe { *mac };
    // Link up, one pair of queues, MTU 65520.
    unsafe { *config = [m[0], m[1], m[2], m[3], m[4], m[5], 1, 0, 1, 0, 0xf0, 0xff] };
}

/// See include/netd.h.
///
/// # Safety
/// `device` must be an object and `path` a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_vz_device_attach(device: *mut c_void, path: *const c_char) -> bool {
    unsafe { objc::attach(device, CStr::from_ptr(path)) }
}

// For programs that have to reach the framework through functions of their own,
// as Go does if the package vz has changed. `ops` are these functions.

/// `queue` is the device's dispatch queue, or null if this is called on it.
/// Devices are never freed.
///
/// # Safety
/// `path` must be a C string, and `ops` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_vz_card_new(
    path: *const c_char,
    ops: *const Ops,
    ctx: *mut c_void,
    queue: *mut c_void,
) -> *mut c_void {
    unsafe { Device::new(CStr::from_ptr(path), Framework::new(*ops, ctx), queue) }.as_ptr()
}

// Events, to be reported on the device's queue.

/// The guest's driver is ready, with the features agreed on and the sizes of the queues.
///
/// # Safety
/// `device` must come from `netd_vz_card_new`, here and below.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_vz_card_start(device: *mut c_void, features: u64, rx: u16, tx: u16) {
    unsafe { Device::from_ptr(device) }.start(Features(features), rx, tx);
}

/// The device stops or is reset.
///
/// # Safety
/// See `netd_vz_card_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_vz_card_stop(device: *mut c_void) {
    unsafe { Device::from_ptr(device) }.stop();
}

/// The guest has notified a queue.
///
/// # Safety
/// See `netd_vz_card_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_vz_card_notified(device: *mut c_void) {
    unsafe { Device::from_ptr(device) }.turn();
}

/// The device runs again.
///
/// # Safety
/// See `netd_vz_card_start`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_vz_card_resumed(device: *mut c_void) {
    unsafe { Device::from_ptr(device) }.turn_soon();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_search_needs_small_buffers() {
        assert_eq!(offered(true), OFFERED);
        assert!(offered(true).has(Features::MERGE) && !offered(false).has(Features::MERGE));
        assert_eq!(offered(false).and(Features::MERGE), OFFERED);
    }
}
