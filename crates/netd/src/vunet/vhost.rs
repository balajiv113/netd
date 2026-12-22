//! The vhost-user protocol: QEMU hands over the guest's memory and queues.
//!
//! One thread per session reads messages; the queue pairs' workers run in
//! threads of their own. QEMU enables queues before it sets any features, and
//! that is taken as it comes.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use super::mem::{Mem, Share};
use super::{MAX_PAIRS, Worker, virtio};
use crate::os;

const HDR: usize = 12;
/// Message flags: protocol version 1, this is a reply, a reply is wanted.
const VERSION: u32 = 1;
const REPLY: u32 = 4;
const NEED_REPLY: u32 = 8;
const MAX_FDS: usize = 32;
const MAX_BODY: usize = 4096;
const MAX_REGIONS: usize = 8;
const MAX_RING: u32 = 1024;

const F_PROTOCOL_FEATURES: u32 = 30;
/// Protocol feature: several queue pairs.
const P_MQ: u64 = 1;
const FEATURES: u64 = 1 << virtio::F_CSUM
    | 1 << virtio::F_GUEST_CSUM
    | 1 << virtio::F_GUEST_TSO4
    | 1 << virtio::F_HOST_TSO4
    | 1 << virtio::F_MRG_RXBUF
    // QEMU serves the control queue itself.
    | 1 << virtio::F_CTRL_VQ
    | 1 << virtio::F_MQ
    | 1 << virtio::F_INDIRECT_DESC
    | 1 << virtio::F_EVENT_IDX
    | 1 << virtio::F_VERSION_1
    // QEMU cannot enable queues without it.
    | 1 << F_PROTOCOL_FEATURES;

const GET_FEATURES: u32 = 1;
const SET_FEATURES: u32 = 2;
const SET_OWNER: u32 = 3;
const RESET_OWNER: u32 = 4;
const SET_MEM_TABLE: u32 = 5;
const SET_VRING_NUM: u32 = 8;
const SET_VRING_ADDR: u32 = 9;
const SET_VRING_BASE: u32 = 10;
const GET_VRING_BASE: u32 = 11;
const SET_VRING_KICK: u32 = 12;
const SET_VRING_CALL: u32 = 13;
const SET_VRING_ERR: u32 = 14;
const GET_PROTOCOL_FEATURES: u32 = 15;
const SET_PROTOCOL_FEATURES: u32 = 16;
const GET_QUEUE_NUM: u32 = 17;
const SET_VRING_ENABLE: u32 = 18;

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("vhost-user: {what}"))
}

/// Receives at most `buf.len()` bytes and any descriptors sent with them.
fn recv(s: RawFd, buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> io::Result<usize> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut ctl = [0u64; 32]; // aligned, and room for MAX_FDS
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
    Ok(n)
}

struct Message {
    request: u32,
    flags: u32,
    body: Vec<u8>,
    fds: Vec<OwnedFd>,
}

impl Message {
    /// Reads one; None at the end of the session.
    fn read(s: RawFd) -> io::Result<Option<Self>> {
        let mut m = vec![0u8; HDR];
        let mut fds = Vec::new();
        let mut at = 0;
        let word = |m: &[u8], i: usize| u32::from_le_bytes(m[i..i + 4].try_into().unwrap());
        while at < m.len() {
            let n = recv(s, &mut m[at..], &mut fds)?;
            if n == 0 {
                return Ok(None);
            }
            at += n;
            if at == HDR && m.len() == HDR {
                let body = word(&m, 8) as usize;
                if body > MAX_BODY || fds.len() > MAX_FDS {
                    return Err(invalid("message too large"));
                }
                m.resize(HDR + body, 0);
            }
        }
        Ok(Some(Message { request: word(&m, 0), flags: word(&m, 4), body: m.split_off(HDR), fds }))
    }

    fn u32(&self, at: usize) -> io::Result<u32> {
        let b = self.body.get(at..at + 4).ok_or_else(|| invalid("message too short"))?;
        Ok(u32::from_ne_bytes(b.try_into().unwrap()))
    }

    fn u64(&self, at: usize) -> io::Result<u64> {
        let b = self.body.get(at..at + 8).ok_or_else(|| invalid("message too short"))?;
        Ok(u64::from_ne_bytes(b.try_into().unwrap()))
    }

    /// The descriptor for a queue, if there is one.
    fn take_fd(&mut self) -> io::Result<Option<OwnedFd>> {
        let fd = self.fds.pop();
        if let Some(fd) = &fd {
            os::set_nonblocking(fd.as_raw_fd())?;
        }
        Ok(fd)
    }
}

pub(super) struct Session<'a> {
    workers: &'a [Worker],
    mem: Arc<Mem>,
}

impl<'a> Session<'a> {
    pub fn new(workers: &'a [Worker]) -> Self {
        Session { workers, mem: Arc::default() }
    }

    /// Serves QEMU until it leaves.
    pub fn run(&mut self, s: &UnixStream) -> io::Result<()> {
        while let Some(mut m) = Message::read(s.as_raw_fd())? {
            let reply = self.handle(&mut m)?;
            let reply = match reply {
                None if m.flags & NEED_REPLY != 0 => Some(0u64.to_ne_bytes().to_vec()),
                r => r,
            };
            if let Some(body) = reply {
                let mut out = Vec::with_capacity(HDR + body.len());
                for w in [m.request, VERSION | REPLY, body.len() as u32] {
                    out.extend(w.to_le_bytes());
                }
                out.extend(body);
                io::Write::write_all(&mut &*s, &out)?;
            }
        }
        Ok(())
    }

    fn worker(&self, queue: u32) -> io::Result<(&'a Worker, usize)> {
        let w = self.workers.get(queue as usize / 2).ok_or_else(|| invalid("no such queue"))?;
        Ok((w, queue as usize % 2))
    }

    fn handle(&mut self, m: &mut Message) -> io::Result<Option<Vec<u8>>> {
        let number = |v: u64| Ok(Some(v.to_ne_bytes().to_vec()));
        match m.request {
            GET_FEATURES => return number(FEATURES),
            GET_PROTOCOL_FEATURES => return number(P_MQ),
            GET_QUEUE_NUM => return number(MAX_PAIRS as u64),
            SET_OWNER | RESET_OWNER | SET_PROTOCOL_FEATURES | SET_VRING_ERR => {}
            SET_FEATURES => {
                let f = m.u64(0)?;
                if f & !FEATURES != 0 {
                    return Err(invalid("features that were not offered"));
                }
                self.workers.iter().for_each(|w| w.lock().set_features(f));
            }
            SET_MEM_TABLE => {
                let n = m.u32(0)? as usize;
                if n > MAX_REGIONS || n != m.fds.len() {
                    return Err(invalid("memory table"));
                }
                let mut shares = Vec::new();
                for (i, fd) in std::mem::take(&mut m.fds).into_iter().enumerate() {
                    let at = 8 + 32 * i;
                    shares.push(Share { start: m.u64(at)?, len: m.u64(at + 8)?, user: m.u64(at + 16)?, offset: m.u64(at + 24)?, fd });
                }
                self.mem = Arc::new(Mem::new(shares)?);
                self.workers.iter().for_each(|w| w.lock().set_memory(self.mem.clone()));
            }
            SET_VRING_NUM => {
                let ((w, q), n) = (self.worker(m.u32(0)?)?, m.u32(4)?);
                if !n.is_power_of_two() || n > MAX_RING {
                    return Err(invalid("queue size"));
                }
                w.lock().vring(q).size = n as u16;
            }
            SET_VRING_ADDR => {
                let (w, q) = self.worker(m.u32(0)?)?;
                let addr = |at| m.u64(at).and_then(|a| self.mem.guest_addr(a).ok_or_else(|| invalid("queue is not in guest memory")));
                let (desc, used, avail) = (addr(8)?, addr(16)?, addr(24)?);
                let dev = w.lock();
                let mut v = dev.vring(q);
                (v.desc, v.used, v.avail) = (desc, used, avail);
            }
            SET_VRING_BASE => {
                let (w, q) = self.worker(m.u32(0)?)?;
                w.lock().vring(q).next_avail = m.u32(4)? as u16;
            }
            GET_VRING_BASE => {
                let index = m.u32(0)?;
                let (w, q) = self.worker(index)?;
                let base = w.lock().stop_queue(q);
                return Ok(Some([index.to_ne_bytes(), u32::from(base).to_ne_bytes()].concat()));
            }
            SET_VRING_KICK => {
                let (w, q) = self.worker(m.u64(0)? as u32 & 0xff)?;
                let fd = m.take_fd()?;
                w.lock().start_queue(q, fd)?;
                w.wake();
            }
            SET_VRING_CALL => {
                let (w, q) = self.worker(m.u64(0)? as u32 & 0xff)?;
                let fd = m.take_fd()?;
                w.lock().vring(q).call = fd;
            }
            SET_VRING_ENABLE => {
                let (w, q) = self.worker(m.u32(0)?)?;
                w.lock().vring(q).enabled = m.u32(4)? != 0;
                w.wake();
            }
            r => return Err(invalid(&format!("unknown request {r}"))),
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::FileExt;

    fn send(s: &UnixStream, request: u32, flags: u32, body: &[u8], fds: &[RawFd]) {
        let mut m = [request.to_le_bytes(), (VERSION | flags).to_le_bytes(), (body.len() as u32).to_le_bytes()].concat();
        m.extend(body);
        let mut iov = libc::iovec { iov_base: m.as_mut_ptr().cast(), iov_len: m.len() };
        let mut ctl = [0u64; 8];
        let mut h: libc::msghdr = unsafe { std::mem::zeroed() };
        h.msg_iov = &mut iov;
        h.msg_iovlen = 1;
        if !fds.is_empty() {
            let len = size_of_val(fds) as u32;
            unsafe {
                h.msg_control = ctl.as_mut_ptr().cast();
                h.msg_controllen = libc::CMSG_SPACE(len) as _;
                let c = libc::CMSG_FIRSTHDR(&h);
                (*c).cmsg_level = libc::SOL_SOCKET;
                (*c).cmsg_type = libc::SCM_RIGHTS;
                (*c).cmsg_len = libc::CMSG_LEN(len) as _;
                for (i, f) in fds.iter().enumerate() {
                    libc::CMSG_DATA(c).cast::<RawFd>().add(i).write_unaligned(*f);
                }
            }
        }
        assert_eq!(unsafe { libc::sendmsg(s.as_raw_fd(), &h, 0) }, m.len() as isize);
    }

    fn reply(mut s: &UnixStream, request: u32) -> Vec<u8> {
        let mut h = [0; HDR];
        s.read_exact(&mut h).unwrap();
        assert_eq!((h[0], h[4]), (request as u8, (VERSION | REPLY) as u8));
        let mut b = vec![0; h[8] as usize];
        s.read_exact(&mut b).unwrap();
        b
    }

    fn pair(a: u32, b: u32) -> Vec<u8> {
        [a.to_ne_bytes(), b.to_ne_bytes()].concat()
    }

    fn quads(v: &[u64]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_ne_bytes()).collect()
    }

    /// Plays QEMU: hands over memory in a file and one queue pair, asks for
    /// the gateway's MAC address, and stops.
    #[test]
    fn serves_a_hypervisor() {
        const USER: u64 = 0x5000_0000_0000;
        let dir = std::env::temp_dir().join(format!("netd-vhost-{}", std::process::id()));
        let mem = std::fs::File::options().read(true).write(true).create(true).truncate(true).open(&dir).unwrap();
        std::fs::remove_file(&dir).unwrap();
        mem.set_len(1 << 20).unwrap();

        let gateway = Ipv4Addr::new(192, 168, 5, 2);
        let cfg = Config { gateway, dns: Ipv4Addr::new(192, 168, 5, 3), resolver: "127.0.0.1:53".parse().unwrap(), aliases: vec![], busy_poll: Duration::ZERO };
        let net = Net::new([Ipv4Addr::new(192, 168, 5, 15)]);
        let workers: Vec<_> = (0..MAX_PAIRS).map(|p| Worker::new(Dev::new(&cfg, net.clone(), 0, p, Arc::default()).unwrap())).collect();
        let (s, theirs) = UnixStream::pair().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Queue q: descriptors, avail and used rings, one buffer.
        let ring = |q: u64| 0x1_0000 * (q + 1);
        std::thread::scope(|t| {
            for w in &workers {
                t.spawn(|| w.run());
            }
            let session = t.spawn(|| {
                let ended = Session::new(&workers).run(&theirs);
                workers.iter().for_each(Worker::stop);
                ended
            });
            // QEMU's order: queues are enabled before anything else.
            send(&s, SET_VRING_ENABLE, NEED_REPLY, &pair(0, 1), &[]);
            assert_eq!(reply(&s, SET_VRING_ENABLE), [0; 8]);
            send(&s, GET_FEATURES, 0, &[], &[]);
            assert_eq!(reply(&s, GET_FEATURES), FEATURES.to_ne_bytes());
            send(&s, GET_QUEUE_NUM, 0, &[], &[]);
            assert_eq!(reply(&s, GET_QUEUE_NUM), (MAX_PAIRS as u64).to_ne_bytes());
            send(&s, SET_FEATURES, 0, &quads(&[FEATURES]), &[]);
            let table = [pair(1, 0), quads(&[0, 1 << 20, USER, 0])].concat();
            send(&s, SET_MEM_TABLE, 0, &table, &[mem.as_raw_fd()]);

            // An ARP request in the TX queue, an empty buffer in the RX queue.
            let mut arp = vec![0u8; VNET];
            arp.extend([0xff; 6]);
            arp.extend([2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 168, 5, 15, 0, 0, 0, 0, 0, 0]);
            arp.extend(gateway.octets());
            arp.resize(VNET + 60, 0);
            mem.write_all_at(&arp, ring(1) + 0x9000).unwrap();
            let mut kicks = Vec::new();
            let mut calls = Vec::new();
            for (q, len, write) in [(0u64, 2048u32, 2u16), (1, arp.len() as u32, 0)] {
                let desc = [&(ring(q) + 0x9000).to_le_bytes()[..], &len.to_le_bytes(), &write.to_le_bytes(), &[0; 2]].concat();
                mem.write_all_at(&desc, ring(q)).unwrap();
                mem.write_all_at(&[0, 0, 1, 0, 0, 0], ring(q) + 0x4000).unwrap();
                let i = q as u32;
                send(&s, SET_VRING_NUM, 0, &pair(i, 256), &[]);
                send(&s, SET_VRING_BASE, 0, &pair(i, 0), &[]);
                let at = USER + ring(q);
                send(&s, SET_VRING_ADDR, 0, &[pair(i, 0), quads(&[at, at + 0x8000, at + 0x4000, 0])].concat(), &[]);
                let (call, theirs) = std::io::pipe().unwrap();
                send(&s, SET_VRING_CALL, 0, &quads(&[q]), &[theirs.as_raw_fd()]);
                calls.push(call);
                let (theirs, mut kick) = std::io::pipe().unwrap();
                send(&s, SET_VRING_KICK, 0, &quads(&[q]), &[theirs.as_raw_fd()]);
                kick.write_all(&1u64.to_ne_bytes()).unwrap();
                kicks.push(kick);
            }
            // The interrupt, and then the reply.
            calls[0].read_exact(&mut [0; 8]).unwrap();
            let mut used = [0u8; 12];
            mem.read_exact_at(&mut used, ring(0) + 0x8000).unwrap();
            assert_eq!(used[2..4], [1, 0], "one packet");
            let mut got = [0u8; VNET + 42];
            mem.read_exact_at(&mut got, ring(0) + 0x9000).unwrap();
            assert_eq!(got[VNET..][..6], [2, 0, 0, 0, 0, 1]);
            assert_eq!(got[VNET + 20..][..12], [&[0, 2][..], &OUR_MAC, &gateway.octets()].concat());
            for q in [0, 1] {
                send(&s, GET_VRING_BASE, 0, &pair(q, 0), &[]);
                assert_eq!(reply(&s, GET_VRING_BASE), pair(q, 1));
            }
            drop(s);
            session.join().unwrap().unwrap();
        });
    }

    #[test]
    fn rejects_nonsense() {
        let refused = |request, body: &[u8]| {
            let (s, theirs) = UnixStream::pair().unwrap();
            send(&s, request, 0, body, &[]);
            drop(s);
            assert!(Session::new(&[]).run(&theirs).is_err(), "{request}");
        };
        refused(99, &[]);
        refused(SET_FEATURES, &quads(&[1 << 50]));
        refused(SET_FEATURES, &[1]);
        refused(SET_VRING_NUM, &pair(0, 256));
        refused(SET_MEM_TABLE, &pair(1, 0));
        let (mut s, theirs) = UnixStream::pair().unwrap();
        s.write_all(&[1, 0, 0, 0, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).unwrap();
        assert!(Session::new(&[]).run(&theirs).is_err());
    }
}
