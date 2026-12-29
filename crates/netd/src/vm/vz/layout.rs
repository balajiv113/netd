//! What netd and the device have to agree on: the memory that they share, which
//! begins with the queues, and the features.

use std::os::fd::{AsFd, AsRawFd};

use crate::vm::virtio::Features;

/// Begins what either end says first. Changes with anything here.
pub const MAGIC: &[u8; 8] = b"netdvz02";
/// Descriptors per queue.
pub const QUEUE: u16 = 256;
/// Packet header and the largest frame.
pub const SLOT: u64 = 0x10100;
/// Descriptors per packet.
pub const PARTS: usize = 64;
// Offsets in the shared memory: each queue's rings, the lists of parts of the
// packets from the guest, and buffers for packets in either direction.
pub const RINGS: [u64; 2] = [0, 0x4000]; // by Queue
pub const AVAIL: u64 = 0x1000;
pub const USED: u64 = 0x2000;
pub const TABLES: u64 = 0x8000;
pub const SLOTS: u64 = 0x50000;
/// Address of the shared memory in descriptors; others are the guest's.
pub const SHARED: u64 = 1 << 56;

/// What netd can make use of.
pub const NET: Features = Features::OFFLOADS.and(Features::VERSION_1);

/// Whether the other end of a socket is this program.
pub fn is_ours(s: impl AsFd) -> bool {
    let (mut pid, mut len) = (0, size_of::<libc::pid_t>() as libc::socklen_t);
    let e = unsafe {
        libc::getsockopt(s.as_fd().as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&raw mut pid).cast(), &mut len)
    };
    e == 0 && pid as u32 == std::process::id()
}
