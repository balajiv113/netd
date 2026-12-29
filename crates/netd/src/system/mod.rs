//! What netd needs from the operating system beyond `std`: waiting for many
//! sockets, waking a thread that does, and a few socket calls.

#[cfg(all(
    target_os = "linux",
    target_env = "musl",
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod clock;
pub mod cpu;
#[cfg(target_os = "macos")]
pub mod dns_sd;

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// Takes ownership of a descriptor just returned by the system.
fn owned(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: a freshly created descriptor nobody else owns.
    cvt(fd).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Waits for one of a few descriptors to have something to read, or to be closed
/// at the other end, and says which. None of them if `until` has come.
pub fn readable<const N: usize>(fds: &[RawFd; N], until: Option<Instant>) -> [bool; N] {
    let mut p = fds.map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    loop {
        // Rounded up, so that it does not end early.
        let ms = until.map_or(-1, |t| {
            t.saturating_duration_since(Instant::now()).as_micros().div_ceil(1000).min(i32::MAX as u128) as i32
        });
        match cvt(unsafe { libc::poll(p.as_mut_ptr(), N as libc::nfds_t, ms) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            _ => return p.map(|p| p.revents != 0),
        }
    }
}

/// Whether this computer has that address on any of its interfaces.
pub fn is_our_address(ip: IpAddr) -> bool {
    let mut list = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return true; // for all we know
    }
    let (mut found, mut at) = (false, list);
    while let Some(i) = unsafe { at.as_ref() } {
        // SAFETY: an address is as long as its family says.
        found |= unsafe { i.ifa_addr.as_ref() }.is_some_and(|a| match i32::from(a.sa_family) {
            libc::AF_INET => {
                ip == IpAddr::from(
                    unsafe { i.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned() }.sin_addr.s_addr.to_ne_bytes(),
                )
            }
            libc::AF_INET6 => {
                ip == IpAddr::from(
                    unsafe { i.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned() }.sin6_addr.s6_addr,
                )
            }
            _ => false,
        });
        at = i.ifa_next;
    }
    unsafe { libc::freeifaddrs(list) };
    found
}

/// The number of a network interface.
pub fn interface(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    Some(unsafe { libc::if_nametoindex(name.as_ptr()) }).filter(|&n| n != 0)
}

/// What a file descriptor is watched for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Watch {
    /// Readable, reported as long as it is.
    Read,
    /// Became readable or writable.
    BothEdge,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Event {
    pub tok: u64,
    pub readable: bool,
    /// Can take data, or has failed.
    pub writable: bool,
    /// The peer has shut down, or the socket has failed.
    pub hup: bool,
}

pub const MAX_EVENTS: usize = 64;

/// Waits for events on many file descriptors. Closed ones drop out.
pub struct Poller(OwnedFd);

#[cfg(target_os = "linux")]
impl Poller {
    pub fn new() -> io::Result<Self> {
        owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) }).map(Poller)
    }

    pub fn add(&self, fd: RawFd, watch: Watch, tok: u64) -> io::Result<()> {
        let events = match watch {
            Watch::Read => libc::EPOLLIN,
            Watch::BothEdge => libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLET,
        };
        let mut ev = libc::epoll_event { events: events as u32, u64: tok };
        cvt(unsafe { libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut ev) }).map(drop)
    }

    pub fn remove(&self, fd: RawFd) {
        unsafe { libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut()) };
    }

    /// Fills `out`; waits for up to `timeout`, or for ever.
    pub fn wait(&self, out: &mut Vec<Event>, timeout: Option<Duration>) {
        out.clear();
        let mut evs = [libc::epoll_event { events: 0, u64: 0 }; MAX_EVENTS];
        // Rounded up: waking early would only mean waiting again.
        let ms = timeout.map_or(-1, |t| t.as_micros().div_ceil(1000).min(1 << 30) as i32);
        let n = unsafe { libc::epoll_wait(self.0.as_raw_fd(), evs.as_mut_ptr(), MAX_EVENTS as i32, ms) };
        out.extend(evs[..n.max(0) as usize].iter().map(|e| {
            let has = |f: i32| e.events & f as u32 != 0;
            let err = has(libc::EPOLLERR | libc::EPOLLHUP);
            let hup = err || has(libc::EPOLLRDHUP);
            Event { tok: e.u64, readable: hup || has(libc::EPOLLIN), writable: err || has(libc::EPOLLOUT), hup }
        }));
    }
}

#[cfg(target_os = "macos")]
impl Poller {
    pub fn new() -> io::Result<Self> {
        let fd = owned(unsafe { libc::kqueue() })?;
        cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
        Ok(Poller(fd))
    }

    fn change(&self, changes: &[libc::kevent]) -> io::Result<()> {
        cvt(unsafe {
            libc::kevent(
                self.0.as_raw_fd(),
                changes.as_ptr(),
                changes.len() as i32,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        })
        .map(drop)
    }

    pub fn add(&self, fd: RawFd, watch: Watch, tok: u64) -> io::Result<()> {
        let edge = if watch == Watch::Read { 0 } else { libc::EV_CLEAR };
        let ev = |filter| libc::kevent {
            ident: fd as usize,
            filter,
            flags: libc::EV_ADD | edge,
            fflags: 0,
            data: 0,
            udata: tok as *mut _,
        };
        if watch == Watch::BothEdge {
            self.change(&[ev(libc::EVFILT_READ), ev(libc::EVFILT_WRITE)])
        } else {
            self.change(&[ev(libc::EVFILT_READ)])
        }
    }

    pub fn remove(&self, fd: RawFd) {
        for filter in [libc::EVFILT_READ, libc::EVFILT_WRITE] {
            let ev = libc::kevent {
                ident: fd as usize,
                filter,
                flags: libc::EV_DELETE,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let _ = self.change(&[ev]); // fails if it was not watched for that
        }
    }

    /// Fills `out`; waits for up to `timeout`, or for ever.
    pub fn wait(&self, out: &mut Vec<Event>, timeout: Option<Duration>) {
        out.clear();
        let mut evs: [libc::kevent; MAX_EVENTS] = unsafe { std::mem::zeroed() };
        let ts = timeout.map(|t| libc::timespec { tv_sec: t.as_secs() as _, tv_nsec: t.subsec_nanos() as _ });
        let ts = ts.as_ref().map_or(std::ptr::null(), |t| t as *const _);
        let n =
            unsafe { libc::kevent(self.0.as_raw_fd(), std::ptr::null(), 0, evs.as_mut_ptr(), MAX_EVENTS as i32, ts) };
        out.extend(evs[..n.max(0) as usize].iter().map(|e| {
            let eof = e.flags & libc::EV_EOF != 0;
            let writable = e.filter == libc::EVFILT_WRITE;
            // On the write side EOF means that nothing can be sent any more.
            let err = e.flags & libc::EV_ERROR != 0 || eof && (writable || e.fflags != 0);
            Event { tok: e.udata as u64, readable: !writable || err, writable: writable || err, hup: eof || err }
        }));
    }
}

/// Wakes a thread that waits in a `Poller`.
pub struct Waker {
    rx: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    tx: OwnedFd,
}

impl Waker {
    /// Watched by `poller`; its events carry `tok`.
    #[cfg(target_os = "linux")]
    pub fn new(poller: &Poller, tok: u64) -> io::Result<Self> {
        let rx = owned(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
        poller.add(rx.as_raw_fd(), Watch::Read, tok)?;
        Ok(Waker { rx })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn new(poller: &Poller, tok: u64) -> io::Result<Self> {
        let (rx, tx) = signal()?;
        poller.add(rx.as_raw_fd(), Watch::Read, tok)?;
        Ok(Waker { rx, tx })
    }

    pub fn wake(&self) {
        #[cfg(target_os = "linux")]
        notify(self.rx.as_raw_fd());
        #[cfg(not(target_os = "linux"))]
        notify(self.tx.as_raw_fd());
    }

    pub fn clear(&self) {
        drain(self.rx.as_raw_fd());
    }
}

/// What a thread waits for, and what others `notify` to end that.
#[cfg(target_os = "linux")]
pub fn signal() -> io::Result<(OwnedFd, OwnedFd)> {
    let rx = owned(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
    let tx = rx.try_clone()?;
    Ok((rx, tx))
}

#[cfg(not(target_os = "linux"))]
pub fn signal() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut p = [0; 2];
    cvt(unsafe { libc::pipe(p.as_mut_ptr()) })?;
    let (rx, tx) = (owned(p[0])?, owned(p[1])?);
    for fd in [&rx, &tx] {
        set_nonblocking(fd.as_raw_fd())?;
        cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    }
    #[cfg(target_os = "macos")]
    cvt(unsafe { libc::fcntl(tx.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) })?;
    Ok((rx, tx))
}

/// A write to a socket whose other end is gone is an error and no more. By
/// default the system would end the program, which need not be ours; macOS
/// signals the whole of it, so blocking SIGPIPE in our threads is no help.
pub fn no_sigpipe(s: &impl AsRawFd) {
    #[cfg(target_os = "macos")]
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_NOSIGPIPE, (&raw const one).cast(), 4);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = s;
}

/// For all that this thread and those that it starts write. On Linux the
/// signal goes to the thread.
pub fn block_sigpipe() {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

/// A connected Unix socket that this program was started with.
pub fn inherited_socket(fd: RawFd) -> io::Result<std::os::unix::net::UnixStream> {
    if fd <= 2 || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: open, and named on the command line for this purpose.
    let s = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    s.peer_addr()?;
    Ok(s)
}

/// Keeps this thread off macOS' slow cores as far as that is possible.
/// Worth 15 % for 4 uploads from a guest that shares its memory, on an M1. With
/// sockets for links, it takes them from the VM's own threads: some % slower.
pub fn prefer_fast_cores() {
    #[cfg(target_os = "macos")]
    unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INITIATED, 0);
    }
}

/// Waits for a `signal` and resets it.
pub fn wait_signal(fd: RawFd) {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, -1) };
    drain(fd);
}

/// Signals an eventfd, or the pipe that stands in for one.
pub fn notify(fd: RawFd) {
    // Fails if it is full, and then it is signalled already.
    unsafe { libc::write(fd, (&1u64 as *const u64).cast(), 8) };
}

/// Resets an eventfd or pipe, which must not block.
pub fn drain(fd: RawFd) {
    let mut b = [0u8; 512];
    while unsafe { libc::read(fd, b.as_mut_ptr().cast(), b.len()) } == b.len() as isize {}
}

pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let f = cvt(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    cvt(unsafe { libc::fcntl(fd, libc::F_SETFL, f | libc::O_NONBLOCK) }).map(drop)
}

pub fn set_blocking(fd: RawFd) -> io::Result<()> {
    let f = cvt(unsafe { libc::fcntl(fd, libc::F_GETFL) })?;
    cvt(unsafe { libc::fcntl(fd, libc::F_SETFL, f & !libc::O_NONBLOCK) }).map(drop)
}

/// SOCK_STREAM or SOCK_DGRAM; an error if it is no socket.
pub fn socket_kind(fd: RawFd) -> io::Result<libc::c_int> {
    let (mut kind, mut len) = (0, 4);
    cvt(unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, (&raw mut kind).cast(), &mut len) })?;
    Ok(kind)
}

/// Waits until there is something to read from `fd` or `stop`; returns false
/// if that is `stop`.
pub fn wait_readable(fd: RawFd, stop: RawFd) -> io::Result<bool> {
    let mut p = [fd, stop].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    loop {
        match cvt(unsafe { libc::poll(p.as_mut_ptr(), 2, -1) }) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r.map(|_| p[1].revents == 0),
        }
    }
}

/// Two Unix sockets that are connected to each other.
pub fn socket_pair(kind: libc::c_int) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut p = [0; 2];
    cvt(unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, p.as_mut_ptr()) })?;
    let (a, b) = (owned(p[0])?, owned(p[1])?);
    for fd in [&a, &b] {
        cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    }
    Ok((a, b))
}

/// A TCP connection of this program to itself, for what takes nothing else.
pub fn tcp_pair() -> io::Result<(std::net::TcpStream, std::net::TcpStream)> {
    use std::net::{TcpListener, TcpStream};
    let l = TcpListener::bind("127.0.0.1:0")?;
    let a = TcpStream::connect(l.local_addr()?)?;
    loop {
        // Others can connect, too.
        let (b, peer) = l.accept()?;
        if peer == a.local_addr()? {
            for s in [&a, &b] {
                s.set_nodelay(true)?;
                no_sigpipe(s);
            }
            return Ok((a, b));
        }
    }
}

pub fn set_nodelay(fd: RawFd) {
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, (&one as *const libc::c_int).cast(), 4);
    }
}

/// Fixes the size of a socket's buffer (SO_RCVBUF or SO_SNDBUF); the system
/// may limit it.
pub fn set_buffer(fd: RawFd, which: libc::c_int, size: usize) {
    let v = size.min(i32::MAX as usize) as libc::c_int;
    unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, which, (&v as *const libc::c_int).cast(), 4);
    }
}

/// The largest receive buffer that a socket may ask for, where one that is
/// fixed is known to help.
pub fn max_rcvbuf() -> Option<usize> {
    if cfg!(target_os = "macos") {
        // It refuses sizes over kern.ipc.maxsockbuf instead of cutting them.
        return Some(usize::MAX);
    }
    if !cfg!(target_os = "linux") {
        return None;
    }
    std::fs::read_to_string("/proc/sys/net/core/rmem_max").ok()?.trim().parse().ok()
}

/// Makes closing the socket reset the connection.
pub fn linger_reset(fd: RawFd) {
    let l = libc::linger { l_onoff: 1, l_linger: 0 };
    unsafe {
        let p = (&l as *const libc::linger).cast();
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_LINGER, p, size_of::<libc::linger>() as u32);
    }
}

pub fn so_error(fd: RawFd) -> i32 {
    let mut e: libc::c_int = 0;
    let mut l = size_of::<libc::c_int>() as libc::socklen_t;
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, (&mut e as *mut libc::c_int).cast(), &mut l) }
        < 0
    {
        return errno();
    }
    e
}

/// Has a socket send datagrams of any size. macOS by default refuses those of
/// more than 9 KiB, or 8 KiB for pings.
pub fn large_datagrams(s: &UdpSocket) {
    if cfg!(target_vendor = "apple") {
        let size: libc::c_int = 256 << 10;
        unsafe { libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, (&raw const size).cast(), 4) };
    }
}

/// A socket for pings to one address, which needs no privileges where the
/// system allows it: macOS, and Linux within net.ipv4.ping_group_range.
pub fn ping_socket(dst: SocketAddr) -> io::Result<UdpSocket> {
    let (dom, proto) =
        if dst.is_ipv4() { (libc::AF_INET, libc::IPPROTO_ICMP) } else { (libc::AF_INET6, libc::IPPROTO_ICMPV6) };
    let fd = owned(unsafe { libc::socket(dom, libc::SOCK_DGRAM, proto) })?;
    cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    set_nonblocking(fd.as_raw_fd())?;
    let s = UdpSocket::from(fd);
    large_datagrams(&s);
    s.connect(dst)?;
    Ok(s)
}

/// The ICMP message that such a socket got, if it is for the pings with the
/// number `id`. Linux chooses that itself, and only delivers what fits.
pub fn ping_reply(mut p: &mut [u8], ip4: bool, id: u16) -> Option<&mut [u8]> {
    if ip4 && cfg!(target_vendor = "apple") {
        // The IP header comes along.
        let hlen = usize::from(p.first()? & 15) * 4;
        p = p.get_mut(hlen..)?;
    }
    let ours = cfg!(target_os = "linux") || p.get(4..6)? == id.to_be_bytes();
    (p.len() >= 8 && ours).then_some(p)
}

/// Starts a non-blocking TCP connect. Returns the socket and whether the
/// connect is still in progress.
pub fn connect_nb(dst: SocketAddr) -> io::Result<(OwnedFd, bool)> {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let (dom, len) = match dst {
        SocketAddr::V4(a) => {
            let sin = (&mut ss as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>();
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_port = a.port().to_be();
                (*sin).sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            }
            (libc::AF_INET, size_of::<libc::sockaddr_in>())
        }
        SocketAddr::V6(a) => {
            let sin6 = (&mut ss as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                (*sin6).sin6_port = a.port().to_be();
                (*sin6).sin6_addr.s6_addr = a.ip().octets();
                (*sin6).sin6_scope_id = a.scope_id();
            }
            (libc::AF_INET6, size_of::<libc::sockaddr_in6>())
        }
    };
    #[cfg(target_os = "linux")]
    let fd = owned(unsafe { libc::socket(dom, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) })?;
    #[cfg(not(target_os = "linux"))]
    let fd = {
        let fd = owned(unsafe { libc::socket(dom, libc::SOCK_STREAM, 0) })?;
        cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
        set_nonblocking(fd.as_raw_fd())?;
        fd
    };
    set_nodelay(fd.as_raw_fd());
    no_sigpipe(&fd);
    let r = unsafe { libc::connect(fd.as_raw_fd(), (&ss as *const libc::sockaddr_storage).cast(), len as u32) };
    if r == 0 {
        return Ok((fd, false));
    }
    match errno() {
        libc::EINPROGRESS => Ok((fd, true)),
        e => Err(io::Error::from_raw_os_error(e)),
    }
}

/// Sets where MSG_PEEK reads from (TCP: Linux 6.9). Unsupported elsewhere.
pub fn set_peek_off(fd: RawFd, off: i32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return cvt(unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_PEEK_OFF, (&off as *const i32).cast(), 4) })
        .map(drop);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, off);
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub fn probe_peek_off() -> bool {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| std::net::TcpStream::connect(l.local_addr()?))
        .is_ok_and(|s| set_peek_off(s.as_raw_fd(), 0).is_ok())
}

/// Takes up to `len` received bytes off the socket without looking at them.
pub fn discard(fd: RawFd, len: usize, junk: &mut Vec<u8>) -> isize {
    #[cfg(target_os = "linux")]
    {
        let _ = junk;
        unsafe { libc::recv(fd, std::ptr::null_mut(), len, libc::MSG_TRUNC | libc::MSG_DONTWAIT) }
    }
    #[cfg(not(target_os = "linux"))]
    {
        junk.resize(junk.len().max(256 << 10), 0);
        unsafe { libc::recv(fd, junk.as_mut_ptr().cast(), len.min(junk.len()), libc::MSG_DONTWAIT) }
    }
}

/// Receives at most `buf.len()` bytes and any descriptors sent with them.
pub fn recv_with_fds(s: RawFd, buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> io::Result<usize> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut ctl = [0u64; 32]; // aligned, and room for more than anyone sends
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = ctl.as_mut_ptr().cast();
    m.msg_controllen = size_of_val(&ctl) as _;
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;
    let n = loop {
        let n = unsafe { libc::recvmsg(s, &mut m, flags) };
        if n >= 0 {
            break n as usize;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    // SAFETY: walks the control messages the kernel has just written; the
    // descriptors in them are new and belong to this process.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / size_of::<RawFd>();
                let p = libc::CMSG_DATA(c).cast::<RawFd>();
                fds.extend((0..count).map(|i| OwnedFd::from_raw_fd(p.add(i).read_unaligned())));
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
    }
    #[cfg(not(target_os = "linux"))]
    for fd in fds.iter() {
        cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    }
    Ok(n)
}

/// Sends all of `data`, and with its first byte the descriptors.
pub fn send_with_fds(s: &UnixStream, data: &[u8], fds: &[BorrowedFd]) -> io::Result<()> {
    if fds.is_empty() {
        return io::Write::write_all(&mut &*s, data);
    }
    let bytes = size_of_val(fds) as u32;
    let mut control = [0u64; 16];
    let mut iov = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = control.as_mut_ptr().cast();
    // SAFETY: the buffer is large enough for a few descriptors, and aligned;
    // BorrowedFd is a descriptor.
    let n = unsafe {
        m.msg_controllen = libc::CMSG_SPACE(bytes) as _;
        assert!(m.msg_controllen as usize <= size_of_val(&control));
        let c = libc::CMSG_FIRSTHDR(&m);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(bytes) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), bytes as usize);
        loop {
            let n = libc::sendmsg(s.as_raw_fd(), &m, 0);
            if n >= 0 {
                break n as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    };
    io::Write::write_all(&mut &*s, &data[n..])
}

pub fn random() -> u32 {
    let mut b = [0u8; 4];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| io::Read::read_exact(&mut f, &mut b));
    u32::from_ne_bytes(b)
}

/// Allows as many open files as the system lets this user have.
pub fn raise_file_limit() {
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
            l.rlim_cur = l.rlim_max;
            // macOS does not take "unlimited" here.
            #[cfg(target_os = "macos")]
            {
                l.rlim_cur = l.rlim_cur.min(10240);
            }
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Instant;

    fn wait(p: &Poller) -> Vec<Event> {
        let mut v = Vec::new();
        p.wait(&mut v, Some(Duration::from_secs(2)));
        v
    }

    /// Rust's own programs ignore SIGPIPE, others that netd is a part of do not.
    #[test]
    fn closed_peers_do_not_end_the_program() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let (fd, _) = connect_nb(l.local_addr().unwrap()).unwrap();
        drop(l.accept().unwrap());
        let (rx, tx) = signal().unwrap();
        drop(rx);
        // SAFETY: the child makes nothing but system calls.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                // Copies would keep the sockets of other tests open.
                for n in (3..1024).filter(|&n| n != fd.as_raw_fd() && n != tx.as_raw_fd()) {
                    libc::close(n);
                }
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                block_sigpipe();
                for _ in 0..3 {
                    libc::write(fd.as_raw_fd(), c"x".as_ptr().cast(), 1);
                    libc::write(tx.as_raw_fd(), c"12345678".as_ptr().cast(), 8);
                    libc::usleep(10_000);
                }
                libc::_exit(0);
            }
            let mut status = -1;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert_eq!(status, 0);
        }
    }

    #[test]
    fn reports_edges_and_hangups() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let mut b = l.accept().unwrap().0;
        let p = Poller::new().unwrap();
        p.add(b.as_raw_fd(), Watch::BothEdge, 7).unwrap();
        assert!(wait(&p).iter().any(|e| e.tok == 7 && e.writable && !e.hup));
        a.write_all(b"x").unwrap();
        assert!(wait(&p).iter().any(|e| e.readable && !e.hup));
        let mut v = Vec::new();
        p.wait(&mut v, Some(Duration::ZERO));
        assert!(v.is_empty(), "nothing new");
        a.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(wait(&p).iter().any(|e| e.readable && e.hup));
        b.read_exact(&mut [0]).unwrap();
        p.remove(b.as_raw_fd());
        drop(a);
        p.wait(&mut v, Some(Duration::from_millis(20)));
        assert!(v.is_empty());
    }

    #[test]
    fn wakes_and_times_out() {
        let p = Poller::new().unwrap();
        let w = Waker::new(&p, 9).unwrap();
        let t = Instant::now();
        let mut v = Vec::new();
        p.wait(&mut v, Some(Duration::from_millis(30)));
        assert!(v.is_empty() && t.elapsed() >= Duration::from_millis(29));
        w.wake();
        w.wake();
        assert_eq!(wait(&p)[0].tok, 9);
        w.clear();
        p.wait(&mut v, Some(Duration::ZERO));
        assert!(v.is_empty());
    }

    #[test]
    fn failed_connects_are_errors() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let Ok((fd, true)) = connect_nb(addr) else { return };
        let p = Poller::new().unwrap();
        p.add(fd.as_raw_fd(), Watch::BothEdge, 1).unwrap();
        assert!(wait(&p).iter().any(|e| e.writable && e.hup));
        assert_eq!(so_error(fd.as_raw_fd()), libc::ECONNREFUSED);
    }
}
