//! The vhost-user protocol: QEMU hands over the guest's memory and queues.
//!
//! One thread per session reads messages; the queue pairs' workers run in
//! threads of their own. QEMU enables queues before it sets any features, and
//! that is taken as it comes.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use super::memory::{Mem, Share};
use super::virtio::{Features, Queue};
use crate::engine::{MAX_PAIRS, Worker, knob};
use crate::system as os;

const HDR: usize = 12;
/// Message flags: protocol version 1, this is a reply, a reply is wanted.
const VERSION: u32 = 1;
const REPLY: u32 = 4;
const NEED_REPLY: u32 = 8;
const MAX_FDS: usize = 32;
const MAX_BODY: usize = 4096;
const MAX_REGIONS: usize = 8;
const MAX_RING: u32 = 1024;

/// QEMU cannot enable queues without it.
const PROTOCOL_FEATURES: Features = Features::bit(30);
/// Protocol feature: several queue pairs.
const P_MQ: u64 = 1;
/// QEMU serves the control queue itself.
const FEATURES: Features = Features::OFFLOADS
    .and(Features::CONTROL)
    .and(Features::MULTIQUEUE)
    .and(Features::INDIRECT)
    .and(Features::EVENT_IDX)
    .and(Features::VERSION_1)
    .and(PROTOCOL_FEATURES);

/// What QEMU asks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Request {
    GetFeatures = 1,
    SetFeatures = 2,
    SetOwner = 3,
    ResetOwner = 4,
    SetMemTable = 5,
    SetVringNum = 8,
    SetVringAddr = 9,
    SetVringBase = 10,
    GetVringBase = 11,
    SetVringKick = 12,
    SetVringCall = 13,
    SetVringErr = 14,
    GetProtocolFeatures = 15,
    SetProtocolFeatures = 16,
    GetQueueNum = 17,
    SetVringEnable = 18,
}

impl Request {
    const ALL: [Self; 16] = {
        use Request::*;
        [
            GetFeatures,
            SetFeatures,
            SetOwner,
            ResetOwner,
            SetMemTable,
            SetVringNum,
            SetVringAddr,
            SetVringBase,
            GetVringBase,
            SetVringKick,
            SetVringCall,
            SetVringErr,
            GetProtocolFeatures,
            SetProtocolFeatures,
            GetQueueNum,
            SetVringEnable,
        ]
    };

    fn new(n: u32) -> io::Result<Self> {
        Self::ALL.into_iter().find(|r| *r as u32 == n).ok_or_else(|| invalid(&format!("unknown request {n}")))
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("vhost-user: {what}"))
}

struct Message {
    request: Request,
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
            let n = os::recv_with_fds(s, &mut m[at..], &mut fds)?;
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
        Ok(Some(Message { request: Request::new(word(&m, 0))?, flags: word(&m, 4), body: m.split_off(HDR), fds }))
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

pub struct Session<'a> {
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
                for w in [m.request as u32, VERSION | REPLY, body.len() as u32] {
                    out.extend(w.to_le_bytes());
                }
                out.extend(body);
                io::Write::write_all(&mut &*s, &out)?;
            }
        }
        Ok(())
    }

    fn worker(&self, queue: u32) -> io::Result<(&'a Worker, Queue)> {
        let w = self.workers.get(queue as usize / 2).ok_or_else(|| invalid("no such queue"))?;
        Ok((w, Queue::BOTH[queue as usize % 2]))
    }

    fn handle(&mut self, m: &mut Message) -> io::Result<Option<Vec<u8>>> {
        let number = |v: u64| Ok(Some(v.to_ne_bytes().to_vec()));
        match m.request {
            // For experiments: without some.
            Request::GetFeatures => return number(FEATURES.0 & !(knob("NETD_WITHOUT", 0) as u64)),
            Request::GetProtocolFeatures => return number(P_MQ),
            Request::GetQueueNum => return number(MAX_PAIRS as u64),
            Request::SetOwner | Request::ResetOwner | Request::SetProtocolFeatures | Request::SetVringErr => {}
            Request::SetFeatures => {
                let f = Features(m.u64(0)?);
                if !FEATURES.has(f) {
                    return Err(invalid("features that were not offered"));
                }
                self.workers.iter().for_each(|w| w.lock().set_features(f));
            }
            Request::SetMemTable => {
                let n = m.u32(0)? as usize;
                if n > MAX_REGIONS || n != m.fds.len() {
                    return Err(invalid("memory table"));
                }
                let mut shares = Vec::new();
                for (i, fd) in std::mem::take(&mut m.fds).into_iter().enumerate() {
                    let at = 8 + 32 * i;
                    shares.push(Share {
                        start: m.u64(at)?,
                        len: m.u64(at + 8)?,
                        user: m.u64(at + 16)?,
                        offset: m.u64(at + 24)?,
                        fd,
                    });
                }
                self.mem = Arc::new(Mem::new(shares)?);
                self.workers.iter().for_each(|w| w.lock().set_memory(self.mem.clone()));
            }
            Request::SetVringNum => {
                let ((w, q), n) = (self.worker(m.u32(0)?)?, m.u32(4)?);
                if !n.is_power_of_two() || n > MAX_RING {
                    return Err(invalid("queue size"));
                }
                w.lock().vring(q).size = n as u16;
            }
            Request::SetVringAddr => {
                let (w, q) = self.worker(m.u32(0)?)?;
                let addr = |at| {
                    m.u64(at)
                        .and_then(|a| self.mem.guest_addr(a).ok_or_else(|| invalid("queue is not in guest memory")))
                };
                let (desc, used, avail) = (addr(8)?, addr(16)?, addr(24)?);
                let dev = w.lock();
                let mut v = dev.vring(q);
                (v.desc, v.used, v.avail) = (desc, used, avail);
            }
            Request::SetVringBase => {
                let (w, q) = self.worker(m.u32(0)?)?;
                w.lock().vring(q).next_avail = m.u32(4)? as u16;
            }
            Request::GetVringBase => {
                let index = m.u32(0)?;
                let (w, q) = self.worker(index)?;
                let mut dev = w.lock();
                if q == Queue::Tx {
                    // While this one is locked it lends nothing more. No worker
                    // ever waits for another.
                    let pair = index as usize / 2;
                    for (_, o) in self.workers.iter().enumerate().filter(|(i, _)| *i != pair) {
                        o.lock().end_loans(pair);
                        o.wake();
                    }
                }
                let base = dev.stop_queue(q);
                drop(dev);
                return Ok(Some([index.to_ne_bytes(), u32::from(base).to_ne_bytes()].concat()));
            }
            Request::SetVringKick => {
                let (w, q) = self.worker(m.u64(0)? as u32 & 0xff)?;
                let fd = m.take_fd()?;
                w.lock().start_queue(q, fd)?;
                w.wake();
            }
            Request::SetVringCall => {
                let (w, q) = self.worker(m.u64(0)? as u32 & 0xff)?;
                let fd = m.take_fd()?;
                let dev = w.lock();
                let mut v = dev.vring(q);
                v.call = fd;
                // QEMU does this again when the queue runs already. What was
                // signalled just before is lost then, and with event indices
                // the guest would wait forever. One too many does no harm.
                if v.ready {
                    v.interrupt();
                }
            }
            Request::SetVringEnable => {
                let (w, q) = self.worker(m.u32(0)?)?;
                w.lock().vring(q).enabled = m.u32(4)? != 0;
                w.wake();
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Config, Dev, Net, OUR_MAC, PortId};
    use crate::vm::virtio::VNET;
    use std::io::{Read, Write};
    use std::net::Ipv4Addr;
    use std::os::unix::fs::FileExt;
    use std::time::Duration;

    fn send(s: &UnixStream, request: Request, flags: u32, body: &[u8], fds: &[RawFd]) {
        send_raw(s, request as u32, flags, body, fds);
    }

    fn send_raw(s: &UnixStream, request: u32, flags: u32, body: &[u8], fds: &[RawFd]) {
        let mut m =
            [request.to_le_bytes(), (VERSION | flags).to_le_bytes(), (body.len() as u32).to_le_bytes()].concat();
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

    fn reply(mut s: &UnixStream, request: Request) -> Vec<u8> {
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
        let cfg = Config {
            gateway,
            prefix: 24,
            names: Arc::default(),
            loopback: true,
            mtu: crate::engine::MTU,
            dns: Ipv4Addr::new(192, 168, 5, 3),
            resolver: "127.0.0.1:53".parse().unwrap(),
            aliases: vec![],
            net6: None,
            busy_poll: Duration::ZERO,
        };
        let net = Net::new([Ipv4Addr::new(192, 168, 5, 15)]);
        let workers: Vec<_> = (0..MAX_PAIRS)
            .map(|p| {
                Worker::new(Dev::new(&cfg, net.clone(), net.port(PortId::FIRST).unwrap(), p, Arc::default()).unwrap())
            })
            .collect();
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
            send(&s, Request::SetVringEnable, NEED_REPLY, &pair(0, 1), &[]);
            assert_eq!(reply(&s, Request::SetVringEnable), [0; 8]);
            send(&s, Request::GetFeatures, 0, &[], &[]);
            assert_eq!(reply(&s, Request::GetFeatures), FEATURES.0.to_ne_bytes());
            send(&s, Request::GetQueueNum, 0, &[], &[]);
            assert_eq!(reply(&s, Request::GetQueueNum), (MAX_PAIRS as u64).to_ne_bytes());
            send(&s, Request::SetFeatures, 0, &quads(&[FEATURES.0]), &[]);
            let table = [pair(1, 0), quads(&[0, 1 << 20, USER, 0])].concat();
            send(&s, Request::SetMemTable, 0, &table, &[mem.as_raw_fd()]);

            // An ARP request in the TX queue, an empty buffer in the RX queue.
            let mut arp = vec![0u8; VNET];
            arp.extend([0xff; 6]);
            arp.extend([
                2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 1, 192, 168, 5, 15, 0, 0, 0, 0, 0, 0,
            ]);
            arp.extend(gateway.octets());
            arp.resize(VNET + 60, 0);
            mem.write_all_at(&arp, ring(1) + 0x9000).unwrap();
            let mut kicks = Vec::new();
            let mut calls = Vec::new();
            for (q, len, write) in [(0u64, 2048u32, 2u16), (1, arp.len() as u32, 0)] {
                let desc =
                    [&(ring(q) + 0x9000).to_le_bytes()[..], &len.to_le_bytes(), &write.to_le_bytes(), &[0; 2]].concat();
                mem.write_all_at(&desc, ring(q)).unwrap();
                mem.write_all_at(&[0, 0, 1, 0, 0, 0], ring(q) + 0x4000).unwrap();
                let i = q as u32;
                send(&s, Request::SetVringNum, 0, &pair(i, 256), &[]);
                send(&s, Request::SetVringBase, 0, &pair(i, 0), &[]);
                let at = USER + ring(q);
                send(
                    &s,
                    Request::SetVringAddr,
                    0,
                    &[pair(i, 0), quads(&[at, at + 0x8000, at + 0x4000, 0])].concat(),
                    &[],
                );
                let (call, theirs) = std::io::pipe().unwrap();
                send(&s, Request::SetVringCall, 0, &quads(&[q]), &[theirs.as_raw_fd()]);
                calls.push(call);
                let (theirs, mut kick) = std::io::pipe().unwrap();
                send(&s, Request::SetVringKick, 0, &quads(&[q]), &[theirs.as_raw_fd()]);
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
            assert_eq!(got[VNET + 20..][..12], [&[0, 2][..], &OUR_MAC.0, &gateway.octets()].concat());
            // The old one may not have reached the guest.
            let (mut call, theirs) = std::io::pipe().unwrap();
            send(&s, Request::SetVringCall, 0, &quads(&[0]), &[theirs.as_raw_fd()]);
            call.read_exact(&mut [0; 8]).unwrap();
            for q in [0, 1] {
                send(&s, Request::GetVringBase, 0, &pair(q, 0), &[]);
                assert_eq!(reply(&s, Request::GetVringBase), pair(q, 1));
            }
            drop(s);
            session.join().unwrap().unwrap();
        });
    }

    #[test]
    fn rejects_nonsense() {
        let refused = |request: u32, body: &[u8]| {
            let (s, theirs) = UnixStream::pair().unwrap();
            send_raw(&s, request, 0, body, &[]);
            drop(s);
            assert!(Session::new(&[]).run(&theirs).is_err(), "{request}");
        };
        refused(99, &[]);
        refused(Request::SetFeatures as u32, &quads(&[1 << 50]));
        refused(Request::SetFeatures as u32, &[1]);
        refused(Request::SetVringNum as u32, &pair(0, 256));
        refused(Request::SetMemTable as u32, &pair(1, 0));
        let (mut s, theirs) = UnixStream::pair().unwrap();
        s.write_all(&[1, 0, 0, 0, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).unwrap();
        assert!(Session::new(&[]).run(&theirs).is_err());
    }
}
