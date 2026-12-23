//! Guests of Apple's Virtualization framework on macOS 27, whose program has
//! linked `hooks/vz`. The hook owns the guest's virtqueues, as the framework
//! keeps their addresses to itself, and plays a guest on a pair of queues in
//! memory shared with netd. Packets from the guest are named by their address
//! in the guest's memory, which is mapped here too; packets to the guest go
//! through buffers in the shared memory.
//!
//! In one program with netd the hook does its work on netd's thread (`Pump`),
//! and has netd fill the guest's own buffers if it can find out where they are.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use super::mem::{Mem, Share};
use super::ring::Vring;
use super::{Pump, RXQ, TXQ, Worker, virtio};
use crate::os;

// See hooks/vz/netd_vz.h.
const MAGIC: &[u8; 8] = b"netdvz02";
const QUEUE: u16 = 256;
const SLOT: u64 = 0x10100;
const RINGS: [u64; 2] = [0, 0x4000];
const AVAIL: u64 = 0x1000;
const USED: u64 = 0x2000;
const SLOTS: u64 = 0x50000;
const SHARED: u64 = 1 << 56;

const FEATURES: u64 = 1 << virtio::F_CSUM
    | 1 << virtio::F_GUEST_CSUM
    | 1 << virtio::F_GUEST_TSO4
    | 1 << virtio::F_HOST_TSO4
    | 1 << virtio::F_MRG_RXBUF
    | 1 << virtio::F_VERSION_1;
/// Buffers for packets to the guest; few, so that they stay in the caches.
const RX_SLOTS: usize = 24;

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("vz hook: {what}"))
}

mod mach {
    use super::*;

    type Port = u32;
    const RECEIVE: i32 = 2 | 0x100; // MACH_RCV_MSG | MACH_RCV_TIMEOUT
    const RIGHT_RECEIVE: i32 = 1;
    const READ_WRITE: i32 = 3;

    unsafe extern "C" {
        static bootstrap_port: Port;
        static mach_task_self_: Port;
        fn bootstrap_check_in(bp: Port, name: *const libc::c_char, port: *mut Port) -> i32;
        fn mach_msg(msg: *mut Message, option: i32, send: u32, rcv: u32, name: Port, timeout: u32, notify: Port) -> i32;
        fn mach_msg_destroy(msg: *mut Message);
        fn mach_port_mod_refs(task: Port, name: Port, right: i32, delta: i32) -> i32;
        fn mach_vm_map(
            task: Port, addr: *mut u64, size: u64, mask: u64, flags: i32, object: Port, offset: u64, copy: i32, cur: i32, max: i32, inherit: u32,
        ) -> i32;
    }

    /// A message with one port, and room for the trailer.
    #[repr(C)]
    struct Message {
        bits: u32,
        size: u32,
        remote: Port,
        local: Port,
        voucher: Port,
        id: i32,
        descriptors: u32,
        port: Port,
        pad1: u32,
        /// 16 bits unused, disposition, type.
        kind: u32,
        rest: [u32; 32],
    }

    /// A name under which this process takes one message.
    pub struct Service {
        port: Port,
        pub name: String,
    }

    impl Service {
        pub fn new() -> io::Result<Self> {
            let name = format!("netd.vz.{}.{:08x}{:08x}{:08x}", std::process::id(), os::random(), os::random(), os::random());
            let c = std::ffi::CString::new(name.as_str()).unwrap();
            let mut port = 0;
            match unsafe { bootstrap_check_in(bootstrap_port, c.as_ptr(), &mut port) } {
                0 => Ok(Service { port, name }),
                e => Err(io::Error::other(format!("vz hook: registering a Mach service: error {e}"))),
            }
        }

        /// Maps the memory that a message brings.
        pub fn map(&self, size: usize) -> io::Result<*mut u8> {
            let mut m: Message = unsafe { std::mem::zeroed() };
            let e = unsafe { mach_msg(&mut m, RECEIVE, 0, size_of::<Message>() as u32, self.port, 1000, 0) };
            if e != 0 {
                return Err(invalid(&format!("no message with the guest's memory: error {e:#x}")));
            }
            let mut at = 0;
            // Complex, one descriptor, of a port.
            let good = m.bits >> 31 == 1 && m.descriptors == 1 && m.kind >> 24 == 0;
            let e = if good {
                // VM_FLAGS_ANYWHERE, not copied, not inherited.
                unsafe { mach_vm_map(mach_task_self_, &mut at, size as u64, 0, 1, m.port, 0, 0, READ_WRITE, READ_WRITE, 2) }
            } else {
                -1
            };
            // The mapping keeps the memory.
            unsafe { mach_msg_destroy(&mut m) };
            if e == 0 { Ok(at as *mut u8) } else { Err(invalid(&format!("mapping the guest's memory: error {e}"))) }
        }
    }

    impl Drop for Service {
        fn drop(&mut self) {
            unsafe { mach_port_mod_refs(mach_task_self_, self.port, RIGHT_RECEIVE, -1) };
        }
    }
}

/// Memory that only those who are given the descriptor can reach.
fn shared_memory(size: u64) -> io::Result<OwnedFd> {
    let name = std::ffi::CString::new(format!("/netd{:08x}{:08x}", os::random(), os::random())).unwrap();
    let fd = unsafe { libc::shm_open(name.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, 0o600) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    unsafe { libc::shm_unlink(name.as_ptr()) };
    if unsafe { libc::ftruncate(fd.as_raw_fd(), size as i64) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn send_with_fds(s: &UnixStream, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
    let bytes = size_of_val(fds) as u32;
    let mut control = [0u64; 16];
    let mut iov = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = control.as_mut_ptr().cast();
    // SAFETY: the buffer is large enough for a few descriptors, and aligned.
    let n = unsafe {
        m.msg_controllen = libc::CMSG_SPACE(bytes) as _;
        assert!(m.msg_controllen as usize <= size_of_val(&control));
        let c = libc::CMSG_FIRSTHDR(&m);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(bytes) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), bytes as usize);
        libc::sendmsg(s.as_raw_fd(), &m, 0)
    };
    match n {
        n if n == data.len() as isize => Ok(()),
        n if n < 0 => Err(io::Error::last_os_error()),
        _ => Err(io::ErrorKind::WriteZero.into()),
    }
}

/// Whether the other end of a socket is this program.
fn is_ours(s: &UnixStream) -> bool {
    let (mut pid, mut len) = (0, size_of::<libc::pid_t>() as libc::socklen_t);
    let e = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&raw mut pid).cast(), &mut len) };
    e == 0 && pid as u32 == std::process::id()
}

/// Serves the guest until its program leaves.
pub(super) fn run(mut s: &UnixStream, w: &Worker) -> io::Result<()> {
    // Buffers for both directions; those from the guest are only used if its
    // memory cannot be shared.
    let slots = super::knob("NETD_VZ_SLOTS", RX_SLOTS).clamp(1, usize::from(QUEUE));
    let size = (SLOTS + (slots as u64 + u64::from(QUEUE)) * SLOT).next_multiple_of(1 << 14);
    let fd = shared_memory(size)?;
    let service = mach::Service::new()?;
    let (rx_kicked, rx_kick) = os::signal()?;
    let (tx_kicked, tx_kick) = os::signal()?;
    let (called, call) = os::signal()?;

    let mut hello = Vec::new();
    hello.extend(MAGIC);
    hello.extend(FEATURES.to_le_bytes());
    hello.extend(size.to_le_bytes());
    hello.extend((slots as u32).to_le_bytes());
    hello.extend([0; 4]);
    hello.extend(service.name.as_bytes());
    assert!(hello.len() < 96);
    hello.resize(96, 0);
    send_with_fds(s, &hello, &[fd.as_raw_fd(), tx_kick.as_raw_fd(), rx_kick.as_raw_fd(), called.as_raw_fd()])?;
    drop((tx_kick, rx_kick, called));

    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut ready = [0; 48];
    s.read_exact(&mut ready)?;
    s.set_read_timeout(None)?;
    let word = |i: usize| u64::from_le_bytes(ready[8 * i..8 * i + 8].try_into().unwrap());
    let (features, ram_start, ram_size) = (word(1), word(2), word(3));
    if ready[..8] != *MAGIC || features & !FEATURES != 0 {
        return Err(invalid("speaks another version"));
    }
    let mut mem = Mem::new(vec![Share { start: SHARED, len: size, user: SHARED, offset: 0, fd }])?;
    if ram_size > 0 {
        if ram_start.checked_add(ram_size).is_none_or(|end| end > SHARED) {
            return Err(invalid("bad address of the guest's memory"));
        }
        let host = service.map(ram_size as usize)?;
        // SAFETY: just mapped with that size, for `mem` alone.
        unsafe { mem.adopt(ram_start, host, ram_size as usize) };
    } else {
        eprintln!("netd: vz: the guest's memory is not shared; packets are copied");
    }
    drop(service);
    // SAFETY: addresses that this program itself has sent; the hook's cards
    // are never freed.
    let pump = (word(4) != 0 && is_ours(s)).then(|| Pump {
        run: unsafe { std::mem::transmute::<usize, extern "C" fn(*mut libc::c_void, bool) -> bool>(word(4) as usize) },
        card: word(5) as usize as *mut libc::c_void,
    });
    {
        let mut dev = w.lock();
        dev.set_memory(Arc::new(mem));
        dev.set_features(features | 1 << virtio::F_EVENT_IDX);
        dev.bounce = pump.is_none();
        dev.pump = pump;
        for (q, kicked) in [(RXQ, rx_kicked), (TXQ, tx_kicked)] {
            let ring = SHARED + RINGS[q];
            *dev.vring(q) = Vring {
                size: QUEUE,
                desc: ring,
                avail: ring + AVAIL,
                used: ring + USED,
                enabled: true,
                event_idx: true,
                call: Some(call.try_clone()?),
                ..Vring::default()
            };
            dev.start_queue(q, Some(kicked))?;
        }
    }
    w.wake();
    // Tells the hook to begin, and ends with it.
    s.write_all(&[1])?;
    match s.read(&mut [0]) {
        Err(e) if e.kind() != io::ErrorKind::ConnectionReset => Err(e),
        _ => Ok(()),
    }
}
