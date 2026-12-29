//! Guests connected through a socket that carries Ethernet frames, for
//! hypervisors that do not share the guest's memory: Apple's Virtualization
//! framework, and QEMU where it has no vhost-user.
//!
//! The engine only knows virtqueues, so this plays a guest that has some: one
//! thread receives frames into its TX buffers, another sends what arrives in
//! its RX buffers. Payload moves between them and the host's sockets directly.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering, fence};
use std::time::Duration;

use super::memory::Mem;
use super::ring::Vring;
use super::virtio::{Features, Queue, VNET, WRITE};
use crate::engine::Worker;
use crate::system as os;

const SIZE: u16 = 128;
/// Room for a packet header and the largest frame, 64 KiB and its own header.
const SLOT: usize = 0x10100;
const MAX_FRAME: usize = SLOT - VNET;
/// Each queue's rings, before the buffers.
const RINGS: usize = 0x4000;
const AVAIL: usize = 0x1000;
const USED: usize = 0x2000;
/// Frames sent with one call.
const BATCH: usize = 16;
const BUFFERS: i32 = 4 << 20;
/// First datagram of vfkit and compatible programs.
const VFKIT_MAGIC: &[u8] = b"VFKT";

pub enum Carrier {
    /// Frames follow their length, 4 bytes, most significant first.
    Stream(UnixStream),
    /// One frame per datagram.
    Dgram(UnixDatagram),
}

/// A socket with a name that a hypervisor can connect to.
pub enum Listening {
    Stream(UnixListener),
    Dgram(UnixDatagram),
}

impl Listening {
    pub fn bind(path: &str, dgram: bool) -> io::Result<Self> {
        if !dgram {
            return Ok(Listening::Stream(UnixListener::bind(path)?));
        }
        let s = UnixDatagram::bind(path)?;
        // Before the first packet comes.
        set_buffers(s.as_raw_fd());
        Ok(Listening::Dgram(s))
    }

    pub fn fd(&self) -> RawFd {
        match self {
            Listening::Stream(l) => l.as_raw_fd(),
            Listening::Dgram(s) => s.as_raw_fd(),
        }
    }
}

/// The guest's side of one virtqueue with one fixed buffer per descriptor.
struct Driver {
    mem: Arc<Mem>,
    base: *mut u8,
    start: u64,
    avail: u16,
    published: u16,
    used: u16,
}

// SAFETY: points into `mem`, which it keeps.
unsafe impl Send for Driver {}

impl Driver {
    const LEN: usize = RINGS + SIZE as usize * SLOT;

    fn new(mem: &Arc<Mem>, queue: Queue) -> Self {
        let start = (queue as usize * Self::LEN) as u64;
        let base = mem.get(start, Self::LEN as u64).expect("allocated for this");
        let d = Driver { mem: mem.clone(), base, start, avail: 0, published: 0, used: 0 };
        for i in 0..SIZE {
            let at = start + 16 * u64::from(i);
            d.mem.write_obj((start + d.slot(i) as u64).to_le(), at);
            d.mem.write_obj((SLOT as u32).to_le(), at + 8);
            d.mem.write_obj((if queue == Queue::Rx { WRITE } else { 0 }).to_le(), at + 12);
        }
        d
    }

    fn vring(&self, call: OwnedFd) -> Vring {
        Vring {
            size: SIZE,
            desc: self.start,
            avail: self.start + AVAIL as u64,
            used: self.start + USED as u64,
            enabled: true,
            event_idx: true,
            call: Some(call),
            ..Vring::default()
        }
    }

    fn slot(&self, id: u16) -> usize {
        RINGS + usize::from(id) * SLOT
    }

    /// The frame in a buffer, after the packet header.
    fn frame(&self, id: u16, len: usize) -> libc::iovec {
        assert!(len <= MAX_FRAME && id < SIZE);
        // SAFETY: inside the slot.
        libc::iovec { iov_base: unsafe { self.base.add(self.slot(id) + VNET) }.cast(), iov_len: len }
    }

    fn index(&self, off: usize) -> &AtomicU16 {
        // SAFETY: inside the rings, and aligned.
        unsafe { &*self.base.add(off).cast() }
    }

    /// Hands a buffer to the engine; seen by it after `publish`.
    fn offer(&mut self, id: u16, len: usize) {
        self.mem.write_obj((len as u32).to_le(), self.start + 16 * u64::from(id) + 8);
        self.index(AVAIL + 4 + 2 * usize::from(self.avail % SIZE)).store(id.to_le(), Ordering::Relaxed);
        self.avail = self.avail.wrapping_add(1);
    }

    /// Returns whether the engine has to be woken for it.
    fn publish(&mut self) -> bool {
        self.index(AVAIL + 2).store(self.avail.to_le(), Ordering::Release);
        fence(Ordering::SeqCst);
        let event = u16::from_le(self.index(USED + 4 + 8 * usize::from(SIZE)).load(Ordering::Relaxed));
        let old = std::mem::replace(&mut self.published, self.avail);
        self.avail.wrapping_sub(event).wrapping_sub(1) < self.avail.wrapping_sub(old)
    }

    /// The next buffer the engine is done with, and what it wrote there.
    fn next(&mut self) -> Option<(u16, usize)> {
        if u16::from_le(self.index(USED + 2).load(Ordering::Acquire)) == self.used {
            return None;
        }
        let e: u64 = self.mem.read_obj(self.start + (USED + 4 + 8 * usize::from(self.used % SIZE)) as u64);
        self.used = self.used.wrapping_add(1);
        let e = u64::from_le(e);
        Some((e as u16, (e >> 32) as usize))
    }

    /// Asks to be woken for the next one; returns true if there is one now.
    fn ask(&mut self) -> bool {
        self.index(AVAIL + 4 + 2 * usize::from(SIZE)).store(self.used.to_le(), Ordering::Relaxed);
        fence(Ordering::SeqCst);
        u16::from_le(self.index(USED + 2).load(Ordering::Acquire)) != self.used
    }
}

fn retry(mut f: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        let n = f();
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => {}
            // macOS does not wait for the receiver of a datagram.
            Some(libc::ENOBUFS) => std::thread::sleep(Duration::from_micros(20)),
            _ => return Err(e),
        }
    }
}

/// Drops the first `n` bytes of `iov`.
fn advance(iov: &mut [libc::iovec], mut n: usize) -> &mut [libc::iovec] {
    let mut i = 0;
    while i < iov.len() && n >= iov[i].iov_len {
        n -= iov[i].iov_len;
        i += 1;
    }
    let rest = &mut iov[i..];
    if let Some(v) = rest.first_mut() {
        // SAFETY: n < iov_len.
        v.iov_base = unsafe { v.iov_base.cast::<u8>().add(n) }.cast();
        v.iov_len -= n;
    }
    rest
}

impl Carrier {
    /// Takes over a connected socket of either kind.
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        os::no_sigpipe(&fd);
        set_buffers(fd.as_raw_fd());
        os::set_blocking(fd.as_raw_fd())?;
        Ok(match os::socket_kind(fd.as_raw_fd())? {
            libc::SOCK_STREAM => Carrier::Stream(fd.into()),
            // Elsewhere the end of such a peer goes unnoticed.
            libc::SOCK_DGRAM if cfg!(target_os = "macos") => {
                let s = UnixDatagram::from(fd);
                s.set_read_timeout(Some(Duration::from_secs(1)))?;
                Carrier::Dgram(s)
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a socket that carries frames")),
        })
    }

    /// Waits for a hypervisor. There has to be something to receive.
    pub fn accept(at: Listening) -> io::Result<Self> {
        match at {
            Listening::Dgram(s) => {
                // The first datagram tells who is there; if it is a frame, it
                // stays for later.
                let mut b = [0; 4];
                let mut from: libc::sockaddr_un = unsafe { std::mem::zeroed() };
                let mut len = size_of_val(&from) as libc::socklen_t;
                let n = retry(|| {
                    len = size_of_val(&from) as _;
                    unsafe {
                        libc::recvfrom(
                            s.as_raw_fd(),
                            b.as_mut_ptr().cast(),
                            4,
                            libc::MSG_PEEK,
                            (&raw mut from).cast(),
                            &mut len,
                        )
                    }
                })?;
                if unsafe { libc::connect(s.as_raw_fd(), (&raw const from).cast(), len) } < 0 {
                    let e = io::Error::last_os_error();
                    return Err(io::Error::new(
                        e.kind(),
                        format!("cannot answer the hypervisor, its socket needs a name: {e}"),
                    ));
                }
                if b[..n] == *VFKIT_MAGIC {
                    s.recv(&mut b)?;
                }
                Carrier::new(s.into())
            }
            Listening::Stream(l) => Carrier::new(l.accept()?.0.into()),
        }
    }

    pub fn fd(&self) -> RawFd {
        match self {
            Carrier::Stream(s) => s.as_raw_fd(),
            Carrier::Dgram(s) => s.as_raw_fd(),
        }
    }

    fn shutdown(&self) {
        unsafe { libc::shutdown(self.fd(), libc::SHUT_RDWR) };
    }

    /// Receives one frame into `buf`; 0 if there was none to pass on, None at
    /// the end. `ahead` keeps the length of the next one between calls.
    fn recv(&self, buf: libc::iovec, ahead: &mut Option<[u8; 4]>) -> io::Result<Option<usize>> {
        if let Carrier::Dgram(s) = self {
            return loop {
                match retry(|| unsafe { libc::recv(s.as_raw_fd(), buf.iov_base, buf.iov_len, 0) }) {
                    // Nobody wakes the receiver when the peer goes away.
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if s.peer_addr().is_err() {
                            break Ok(None);
                        }
                    }
                    r => break r.map(Some),
                }
            };
        }
        // SAFETY: the iovecs are valid for the calls.
        let fill = |mut iov: &mut [libc::iovec], enough: usize| -> io::Result<Option<usize>> {
            let mut got = 0;
            while got < enough {
                let n = retry(|| unsafe { libc::readv(self.fd(), iov.as_ptr(), iov.len() as i32) })?;
                if n == 0 {
                    return Ok(None);
                }
                got += n;
                iov = advance(iov, n);
            }
            Ok(Some(got))
        };
        let head = |h: &mut [u8]| libc::iovec { iov_base: h.as_mut_ptr().cast(), iov_len: h.len() };
        let len = match ahead.take() {
            Some(h) => h,
            None => {
                let mut h = [0; 4];
                if fill(&mut [head(&mut h)], 4)?.is_none() {
                    return Ok(None);
                }
                h
            }
        };
        let len = u32::from_be_bytes(len) as usize;
        if len > buf.iov_len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame of {len} bytes")));
        }
        // Along with it, the length of the next one if that is there already.
        let mut h = [0; 4];
        let Some(got) = fill(&mut [libc::iovec { iov_len: len, ..buf }, head(&mut h)], len)? else { return Ok(None) };
        if got > len {
            let have = got - len;
            if have < 4 && fill(&mut [head(&mut h[have..])], 4 - have)?.is_none() {
                return Ok(None);
            }
            *ahead = Some(h);
        }
        Ok(Some(len))
    }

    /// Gives up once `quit` is set.
    fn send(&self, frames: &[libc::iovec], quit: &AtomicBool) -> io::Result<()> {
        if let Carrier::Dgram(s) = self {
            for f in frames {
                match retry(|| unsafe { libc::send(s.as_raw_fd(), f.iov_base, f.iov_len, 0) }) {
                    // Larger than the socket takes: lost, as on a real network.
                    Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => {}
                    r => drop(r?),
                }
            }
            return Ok(());
        }
        let mut lens: Vec<[u8; 4]> = frames.iter().map(|f| (f.iov_len as u32).to_be_bytes()).collect();
        let mut iov: Vec<_> = lens
            .iter_mut()
            .zip(frames)
            .flat_map(|(l, f)| [libc::iovec { iov_base: l.as_mut_ptr().cast(), iov_len: 4 }, *f])
            .collect();
        let mut rest = &mut iov[..];
        while !rest.is_empty() {
            match retry(|| unsafe { libc::writev(self.fd(), rest.as_ptr(), rest.len() as i32) }) {
                Ok(n) => rest = advance(rest, n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && !quit.load(Ordering::SeqCst) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Serves the guest until the hypervisor leaves, or the socket is shut
    /// down after `stopped` was set.
    pub fn run(&self, w: &Worker, stopped: &AtomicBool) -> io::Result<()> {
        if let Carrier::Stream(s) = self {
            // macOS does not end a write that waits when the socket is shut
            // down, from neither side.
            s.set_write_timeout(Some(Duration::from_secs(1)))?;
        }
        let mem = Arc::new(Mem::anonymous(&[(0, 2 * Driver::LEN)])?);
        let mut queues = Queue::BOTH.map(|q| Driver::new(&mem, q));
        let (mut kicks, mut calls) = (Vec::new(), Vec::new());
        {
            let mut dev = w.lock();
            dev.set_memory(mem);
            dev.set_features(Features::EVENT_IDX.and(Features::VERSION_1));
            for (q, d) in Queue::BOTH.into_iter().zip(&queues) {
                let (kicked, kick) = os::signal()?;
                let (called, call) = os::signal()?;
                *dev.vring(q) = d.vring(call);
                dev.start_queue(q, Some(kicked))?;
                kicks.push(kick);
                calls.push(called);
            }
        }
        let [rx, tx] = &mut queues;
        let ([rx_kick, tx_kick], [rx_call, tx_call]) = (&kicks[..], &calls[..]) else { unreachable!("two queues") };
        let quit = AtomicBool::new(false);
        std::thread::scope(|s| {
            let sender = std::thread::Builder::new().name("netd-link-rx".into()).spawn_scoped(s, || {
                let r = self.pump_rx(rx, rx_kick, rx_call, &quit);
                // Ends the other one.
                quit.store(true, Ordering::SeqCst);
                self.shutdown();
                w.dev.lock().unwrap().vring(Queue::Tx).interrupt();
                r
            })?;
            let r = self.pump_tx(tx, tx_kick, tx_call, &quit, stopped);
            let first = !quit.swap(true, Ordering::SeqCst);
            self.shutdown();
            w.lock().vring(Queue::Rx).interrupt();
            let sent = sender.join().expect("link thread");
            match if first { r } else { sent } {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
                    ) =>
                {
                    Ok(())
                }
                r => r,
            }
        })
    }

    /// Hypervisor to engine.
    fn pump_tx(
        &self,
        q: &mut Driver,
        kick: &OwnedFd,
        call: &OwnedFd,
        quit: &AtomicBool,
        stopped: &AtomicBool,
    ) -> io::Result<()> {
        // The buffer used last first: it is still in the cache.
        let mut free: Vec<u16> = (0..SIZE).collect();
        let mut ahead = None;
        while !quit.load(Ordering::SeqCst) {
            while let Some((id, _)) = q.next() {
                free.push(id);
            }
            let Some(&id) = free.last() else {
                if !q.ask() {
                    os::wait_signal(call.as_raw_fd());
                }
                continue;
            };
            match self.recv(q.frame(id, MAX_FRAME), &mut ahead)? {
                None => break,
                // Also how the end of a datagram socket looks.
                Some(0) if quit.load(Ordering::SeqCst) || stopped.load(Ordering::SeqCst) => break,
                Some(n) => {
                    free.pop();
                    q.offer(id, VNET + n);
                    if q.publish() {
                        os::notify(kick.as_raw_fd());
                    }
                }
            }
        }
        Ok(())
    }

    /// Engine to hypervisor.
    fn pump_rx(&self, q: &mut Driver, kick: &OwnedFd, call: &OwnedFd, quit: &AtomicBool) -> io::Result<()> {
        for id in 0..SIZE {
            q.offer(id, SLOT);
        }
        let (mut ids, mut frames) = (Vec::with_capacity(BATCH), Vec::with_capacity(BATCH));
        q.publish();
        os::notify(kick.as_raw_fd());
        while !quit.load(Ordering::SeqCst) {
            ids.clear();
            frames.clear();
            while ids.len() < BATCH {
                let Some((id, len)) = q.next() else { break };
                ids.push(id);
                if len > VNET {
                    frames.push(q.frame(id, len - VNET));
                }
            }
            if ids.is_empty() {
                if !q.ask() {
                    os::wait_signal(call.as_raw_fd());
                }
                continue;
            }
            self.send(&frames, quit)?;
            ids.iter().for_each(|&id| q.offer(id, SLOT));
            if q.publish() {
                os::notify(kick.as_raw_fd());
            }
        }
        Ok(())
    }
}

pub fn set_buffers(fd: RawFd) {
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        // Less if the system does not allow as much.
        let mut size = BUFFERS;
        while size > 1 << 16 {
            if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&raw const size).cast(), 4) } == 0 {
                break;
            }
            size /= 2;
        }
    }
}

/// Becomes `cmd`, a hypervisor, with a socket connected to netd's `path`;
/// `{fd}` in its arguments stands for the descriptor. Returns if that fails.
///
/// A hypervisor that connects by itself leaves the buffers at the system's
/// size. On macOS that is 8 KiB, an eighth of a packet, and QEMU waits for
/// room up to eight times per packet.
pub fn run(path: &str, cmd: &[String]) -> io::Error {
    let connected = || -> io::Result<OwnedFd> {
        match UnixStream::connect(path) {
            Ok(s) => Ok(s.into()),
            Err(e) if e.raw_os_error() == Some(libc::EPROTOTYPE) => {
                // Needs a name for netd to answer to.
                let own = format!("{path}-vm");
                match std::fs::remove_file(&own) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                let s = UnixDatagram::bind(own)?;
                s.connect(path)?;
                // Has netd connect its side now, not with the first packet.
                s.send(VFKIT_MAGIC)?;
                Ok(s.into())
            }
            Err(e) => Err(e),
        }
    };
    let fd = match connected() {
        Ok(fd) => fd,
        Err(e) => return io::Error::new(e.kind(), format!("{path}: {e}")),
    };
    set_buffers(fd.as_raw_fd());
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
        return io::Error::last_os_error();
    }
    let n = fd.as_raw_fd().to_string();
    let e = Command::new(&cmd[0]).args(cmd[1..].iter().map(|a| a.replace("{fd}", &n))).exec();
    io::Error::new(e.kind(), format!("{}: {e}", cmd[0]))
}
