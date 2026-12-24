//! Embedded vhost-user-net device with a TCP terminator: agentless user-mode
//! networking.
//!
//! QEMU's virtio-net device is served by netd itself, over shared guest
//! memory. netd ends the guest's TCP connections and carries their payload
//! over ordinary host sockets. Payload is copied once on the way, by the host
//! kernel, straight between guest packet buffers and the host socket:
//!
//! * guest -> host: packets of up to 64 KiB are written to the socket from
//!   the guest's own buffers. While a socket is full its packets stay in the
//!   TX ring, and the shrinking TCP window holds the guest back.
//! * host -> guest: socket data is received into the guest's RX buffers with
//!   MSG_PEEK and only taken off the socket's queue once the guest has
//!   acknowledged it, so the socket doubles as the retransmission buffer.
//!
//! The virtio link neither reorders nor corrupts packets, so the TCP side
//! needs no congestion control or reassembly; the guest can still drop
//! packets when it is short of memory, which go-back-N recovers from.
//!
//! Each queue pair of a guest has a worker thread, and each connection belongs
//! to one of them. It moves to another when the guest's data keeps arriving
//! there, that is, when the application has moved to another CPU. Pure
//! acknowledgments are only passed on: they come from any CPU, and following
//! them would put the interrupts of a download on the CPU that consumes it.
//!
//! Several guests form one network (see `net`).
//! Packets between them are copied once, from the sender's buffers into the
//! receiver's, and keep their offload metadata, so 64 KiB segments cross as
//! they are. While a receiver has no buffers its packets wait in the sender's
//! TX ring for a moment instead of being lost.
//!
//! Everything in guest memory is untrusted: descriptors are bounds-checked by
//! `ring`, and headers are copied out before they are looked at.

mod frag;
mod kept;
mod link;
pub(crate) use link::{run, set_buffers as set_link_buffers};
mod mem;
mod net;
mod ring;
mod vhost;
mod virtio;
#[cfg(target_os = "macos")]
mod vz;
mod wire;
mod writer;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, Instant};

use crate::os::{self, Event, Poller, Waker, Watch, connect_nb, errno, linger_reset, set_nodelay, set_peek_off, so_error};
use crate::seg::{Seg, segs_iov, segs_len, segs_range, segs_read, segs_write};
use kept::{Kept, Spare};
use serde::{Deserialize, Serialize};
use mem::Mem;
use net::{Data, Loan, Msg, Net, Pair, Port};
use ring::{Popped, Ring, Vring};
use virtio as vn;
pub use wire::Net6;
use wire::{ACK, ETH, FIN, IP4, IP6, Lease, Mac, PSH, RST, SYN, TCP, UDP};
use writer::Writer;

/// Queue pairs offered per guest; QEMU's `queues=` picks how many are used.
const MAX_PAIRS: usize = 8;
/// Queues of a worker.
const RXQ: usize = 0;
const TXQ: usize = 1;

const VNET: usize = 12;
/// virtio-net, Ethernet, IPv4 and TCP headers in front of the payload; `hdrs`
/// has them for either IP.
const HDRS: usize = VNET + ETH + IP4 + TCP;
/// Offered over DHCP. With 64 KiB segments either way the MTU does not limit
/// throughput much, but a large one lets the guest's congestion window, which
/// counts segments, open at once.
pub const MTU: u16 = 65520;
/// With IPv4.
const OUR_MSS: u16 = MTU - (IP4 + TCP) as u16;
/// Of guests that cannot take more.
const SMALL_MTU: usize = 1500;
const OUR_MAC: Mac = [0x52, 0x55, 0x0a, 0x00, 0x05, 0x02];

/// Receive window per connection, and its scale.
const DEFAULT_WINDOW: u32 = 2 << 20;
/// If guests of `vz` lend us their own buffers; they have more under way.
const LENT_WINDOW: u32 = 8 << 20;
const WSCALE: u8 = 7;
/// Guest payload submitted in one socket write.
const TX_BATCH: usize = 1 << 20;
/// Host payload received with one call, across several packets.
const RX_BATCH: usize = 16 * OUR_MSS as usize;
/// With such guests: host payload read before there are buffers for it, at
/// most and with one call. With a pumped card: passes with work at hand for
/// each look for new events.
const READ_AHEAD: usize = 512 << 10;
const READ_AHEAD_ONCE: usize = 256 << 10;
const PUMPED_PASSES: u64 = 64;
/// Guest TX packets handled before the host sockets are written.
const TX_BUDGET: usize = 64;
/// Threads that help a worker with several uploads, and the backlog from which
/// one is used.
const WRITERS: usize = 2;
const OFFLOAD: usize = 64 << 10;
/// Acknowledgments from the guest to take before interrupting it for them.
const MAX_QUIET: u16 = 64;
/// Acknowledged bytes / acknowledgments after which data leaves the socket.
const DISCARD_BYTES: usize = 128 << 10;
const DISCARD_ACKS: u32 = 16;
/// Delay before the first acknowledgment-less retransmission.
const RTO: Duration = Duration::from_millis(300);
/// The same once connected: the guest is microseconds away, and what is sent
/// again too early is a single packet.
const DATA_RTO: Duration = Duration::from_millis(20);
/// How often the unused part of a guest's window gets smaller again.
const RESERVE_DECAY: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(5);
const SYN_TRIES: u32 = 6;
const FAST_TICK: Duration = Duration::from_millis(10);
const SLOW_TICK: Duration = Duration::from_secs(5);
const UDP_IDLE: Duration = Duration::from_secs(90);
/// How often guests are told of IPv6 again, well before they forget it.
const ANNOUNCE: Duration = Duration::from_secs(wire::ROUTE_SECS as u64 / 3);
const MAX_TCP: usize = 16384;
const MAX_UDP: usize = 4096;
/// Whole frames (ARP, DHCP, UDP, resets) waiting for RX buffers.
const MAX_FRAMES: usize = 512;
/// How long packets wait for another guest's RX buffers.
const FORWARD_WAIT: Duration = Duration::from_millis(100);
/// Bytes copied to another guest between updates of its RX ring.
const FORWARD_BATCH: usize = 128 << 10;
/// Data packets that arrive for another worker before the flow moves.
const MOVE_AFTER: u32 = 16;
/// Smaller packets are copied for another worker: that costs less than getting
/// the descriptor back from there.
const LEND_MIN: usize = 4096;
/// How long packets on one queue may be overtaken by those on another before
/// the guest is told of a gap.
const GAP_WAIT: Duration = Duration::from_millis(2);
/// How often busy downloads are spread over the workers, and what is busy.
const BALANCE: Duration = Duration::from_millis(20);
const BUSY_BYTES: u32 = 96 << 10;
/// A connection stays this long before it is moved to spread the load.
const SETTLE: Duration = Duration::from_millis(200);

const YIELD_TOK: u64 = 0;
const LISTENER_BIT: u64 = 1 << 63;
const UDP_BIT: u64 = 1 << 62;
/// The guest has kicked the queue in the low bits.
const KICK_BIT: u64 = 1 << 61;
/// Longest stretch of work before others get a chance at the locks.
const MAX_POLL: Duration = Duration::from_millis(1);

pub struct Config {
    pub gateway: Ipv4Addr,
    pub prefix: u8,
    /// Address the guest sends DNS queries to, and where they really go.
    pub dns: Ipv4Addr,
    pub resolver: SocketAddr,
    /// None for a network without IPv6.
    pub net6: Option<Net6>,
    /// Names that are answered here.
    pub names: Arc<Names>,
    pub aliases: Vec<IpAddr>,
    /// Whether these lead to the host's loopback, or nowhere.
    pub loopback: bool,
    pub busy_poll: Duration,
}

/// Host names, in lower case and without a final dot.
pub type Names = RwLock<HashMap<String, IpAddr>>;

/// What a port of the host is forwarded for.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    #[default]
    Tcp,
    Udp,
}

impl Proto {
    pub fn is_tcp(&self) -> bool {
        *self == Proto::Tcp
    }
}

/// A port of the host.
pub enum Listener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl From<TcpListener> for Listener {
    fn from(l: TcpListener) -> Self {
        Listener::Tcp(l)
    }
}

impl From<UdpSocket> for Listener {
    fn from(s: UdpSocket) -> Self {
        Listener::Udp(s)
    }
}

impl Listener {
    pub fn bind(proto: Proto, addr: SocketAddr) -> io::Result<Self> {
        Ok(match proto {
            Proto::Tcp => Listener::Tcp(TcpListener::bind(addr)?),
            Proto::Udp => Listener::Udp(UdpSocket::bind(addr)?),
        })
    }

    pub fn addr(&self) -> io::Result<(Proto, SocketAddr)> {
        Ok(match self {
            Listener::Tcp(l) => (Proto::Tcp, l.local_addr()?),
            Listener::Udp(s) => (Proto::Udp, s.local_addr()?),
        })
    }

    fn fd(&self) -> RawFd {
        match self {
            Listener::Tcp(l) => l.as_raw_fd(),
            Listener::Udp(s) => s.as_raw_fd(),
        }
    }
}

/// Host listeners and the guest port each leads to.
#[derive(Default)]
pub struct Forwards {
    list: Mutex<Vec<Arc<Forward>>>,
    /// Connections that begin here.
    dials: Mutex<Vec<Dial>>,
    /// The number of the last of either that was added.
    last: AtomicU64,
    /// The worker that accepts for all, while there is one.
    waker: Mutex<Option<Arc<Waker>>>,
}

/// A port of the guest, at its IPv4 address or the IPv6 one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct To {
    pub port: u16,
    pub ip6: bool,
}

impl From<u16> for To {
    fn from(port: u16) -> Self {
        To { port, ip6: false }
    }
}

struct Forward {
    id: u64,
    listener: Listener,
    to: To,
}

struct Dial {
    id: u64,
    stream: TcpStream,
    to: To,
    /// Told when the guest accepts; dropped if it does not.
    opened: SyncSender<()>,
}

impl Forwards {
    /// Takes over a listener whose connections, or datagrams, go `to` a port of
    /// the guest.
    pub fn add(&self, listener: impl Into<Listener>, to: impl Into<To>) -> io::Result<()> {
        let (listener, to) = (listener.into(), to.into());
        match &listener {
            Listener::Tcp(l) => l.set_nonblocking(true)?,
            Listener::Udp(s) => {
                os::large_datagrams(s);
                s.set_nonblocking(true)?;
            }
        }
        let mut list = self.list.lock().unwrap();
        let id = self.last.load(Ordering::SeqCst) + 1;
        list.push(Arc::new(Forward { id, listener, to }));
        self.last.store(id, Ordering::SeqCst);
        drop(list);
        self.wake();
        Ok(())
    }

    fn wake(&self) {
        if let Some(w) = &*self.waker.lock().unwrap() {
            w.wake();
        }
    }

    /// Connects to a port of the guest.
    pub fn dial(&self, to: impl Into<To>, timeout: Duration) -> io::Result<TcpStream> {
        let (ours, stream) = os::tcp_pair()?;
        stream.set_nonblocking(true)?;
        let (opened, wait) = std::sync::mpsc::sync_channel(1);
        let id = {
            // Its lock is what keeps the numbers in order.
            let _list = self.list.lock().unwrap();
            let id = self.last.load(Ordering::SeqCst) + 1;
            self.dials.lock().unwrap().push(Dial { id, stream, to: to.into(), opened });
            self.last.store(id, Ordering::SeqCst);
            id
        };
        self.wake();
        match wait.recv_timeout(timeout) {
            Ok(()) => Ok(ours),
            Err(RecvTimeoutError::Disconnected) => Err(io::ErrorKind::ConnectionRefused.into()),
            Err(RecvTimeoutError::Timeout) => {
                self.dials.lock().unwrap().retain(|d| d.id != id);
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }

    /// Where it listens, and the guest's ports.
    pub fn list(&self) -> Vec<((Proto, SocketAddr), To)> {
        self.list.lock().unwrap().iter().filter_map(|f| Some((f.listener.addr().ok()?, f.to))).collect()
    }

    /// Stops listening on `addr`; connections stay. Returns false if there is
    /// no such forward.
    pub fn remove(&self, proto: Proto, addr: SocketAddr) -> bool {
        let mut list = self.list.lock().unwrap();
        let n = list.len();
        // Closing it also ends the watch.
        list.retain(|f| f.listener.addr().ok() != Some((proto, addr)));
        list.len() < n
    }
}

/// How the hypervisor hands over packets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Attach {
    /// vhost-user: shared memory.
    Vhost,
    /// Frames over a stream socket, as QEMU's `-netdev stream` has them.
    Stream,
    /// Frames over a datagram socket, for Apple's Virtualization framework.
    Dgram,
    /// Shared memory with a hook in a program that uses that framework.
    Vz,
}

impl Attach {
    pub fn name(self) -> &'static str {
        match self {
            Attach::Vhost => "vhost-user-net",
            Attach::Stream => "net-stream",
            Attach::Dgram => "net-dgram",
            Attach::Vz => "net-vz",
        }
    }
}

/// How a card in this program (hooks/vz) does its share of the work.
#[derive(Clone, Copy)]
struct Pump {
    /// Returns whether there was work. With `true` for the last look before
    /// this thread sleeps; the card then kicks when there is more.
    run: extern "C" fn(*mut libc::c_void, bool) -> bool,
    card: *mut libc::c_void,
}

/// Receive buffer of sockets to the host itself. In benchmarks on Linux,
/// larger ones made single downloads erratic on AMD hosts, and smaller ones
/// were slower. On an M1, what fits the cache is up to twice as fast as what
/// the system picks, and 128 KB to 512 KB did equally well.
const LOCAL_RCVBUF: usize = if cfg!(target_os = "macos") { 256 << 10 } else { 1 << 20 };

/// Buffer sizes of sockets to the host itself; 0 leaves them to the system.
static RCVBUF: LazyLock<usize> = LazyLock::new(|| knob("NETD_RCVBUF", local_rcvbuf(os::max_rcvbuf())));
static SNDBUF: LazyLock<usize> = LazyLock::new(|| knob("NETD_SNDBUF", 0));

/// A buffer cut short by the system's limit would be slower than none.
fn local_rcvbuf(limit: Option<usize>) -> usize {
    if limit.is_some_and(|l| l >= LOCAL_RCVBUF) { LOCAL_RCVBUF } else { 0 }
}

/// Fixed buffers are for loopback only: far away peers need the system to
/// grow them with the round trip time.
fn set_buffers(fd: RawFd, peer: IpAddr) {
    if !peer.is_loopback() {
        return;
    }
    for (which, size) in [(libc::SO_RCVBUF, *RCVBUF), (libc::SO_SNDBUF, *SNDBUF)] {
        if size > 0 {
            os::set_buffer(fd, which, size);
        }
    }
}

/// A size that bench/tune.py varies through the environment.
fn knob(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Receive window offered to the guest.
fn window(lent: bool) -> u32 {
    knob("NETD_WINDOW", if lent { LENT_WINDOW } else { DEFAULT_WINDOW } as usize) as u32
}

/// First nameserver of the host, for guest DNS queries.
pub fn host_resolver() -> SocketAddr {
    let conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let ip = conf.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("nameserver")).then(|| w.next()?.parse().ok()).flatten()
    });
    SocketAddr::new(ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)), 53)
}

fn mark(work: &mut Vec<u64>, tok: u64, c: &mut Tcp) {
    if !c.queued {
        c.queued = true;
        work.push(tok);
    }
}

/// A locked virtqueue. Used entries are published in batches with a single
/// index update: the guest must never see part of a packet that spans
/// several RX buffers.
struct Queue<'a> {
    st: MutexGuard<'a, Vring>,
    mem: &'a Mem,
    /// Set when first needed.
    ring: Option<Ring>,
    /// Used index when the guest was last considered for an interrupt.
    signalled: &'a mut Option<u16>,
    /// Available index at which the last packet ran out of buffers.
    dry: Option<u16>,
}

impl<'a> Queue<'a> {
    fn new(vring: &'a Mutex<Vring>, mem: &'a Mem, signalled: &'a mut Option<u16>) -> Self {
        Queue { st: vring.lock().unwrap(), mem, ring: None, signalled, dry: None }
    }

    fn ready(&self) -> bool {
        self.st.ready
    }

    fn ring(&mut self) -> Option<Ring> {
        if self.ring.is_none() {
            self.ring = self.st.ring(self.mem);
            if self.ring.is_none() {
                eprintln!("netd: vhost-user-net: queue is not in guest memory");
            }
        }
        self.ring
    }

    /// Takes the next chain, appending its buffers to `segs`.
    fn pop(&mut self, writable: bool, segs: &mut Vec<Seg>) -> Option<u16> {
        self.ring()?;
        let ring = self.ring.as_mut()?;
        let q = &mut *self.st;
        loop {
            let popped = ring.pop(self.mem, q.next_avail, writable, segs);
            if let Popped::Empty = popped {
                return None;
            }
            q.next_avail = q.next_avail.wrapping_add(1);
            match popped {
                Popped::Chain(head) => return Some(head),
                Popped::Malformed(head) => {
                    eprintln!("netd: vhost-user-net: dropping malformed descriptor chain");
                    if let Some(head) = head {
                        q.next_used = ring.publish(q.next_used, &[(head, 0)]);
                    }
                }
                Popped::Empty => unreachable!(),
            }
        }
    }

    fn publish(&mut self, used: &[(u16, u32)]) {
        if used.is_empty() {
            return;
        }
        let Some(ring) = self.ring() else { return };
        self.st.next_used = ring.publish(self.st.next_used, used);
    }

    /// Interrupts the guest if it asked to hear about what was published.
    fn signal(&mut self) -> bool {
        let new = self.st.next_used;
        if *self.signalled == Some(new) {
            return false;
        }
        let old = self.signalled.replace(new);
        if self.ring().is_some_and(|r| !r.wants_interrupt(self.st.event_idx, old, new)) {
            return false;
        }
        self.st.interrupt();
        true
    }

    /// Completions published since the last call of `signal`.
    fn unsignalled(&self) -> Option<u16> {
        self.signalled.map(|s| self.st.next_used.wrapping_sub(s))
    }

    /// Asks for kicks; returns true if the guest added buffers meanwhile.
    fn arm(&mut self) -> bool {
        self.ask_for_kick(self.st.next_avail)
    }

    /// Asks for a kick when more buffers arrive than were there when the last
    /// packet did not fit; returns true if that has happened already. (The
    /// few that are left would make `arm` return true every time.)
    fn arm_dry(&mut self) -> bool {
        self.ask_for_kick(self.dry.unwrap_or(self.st.next_avail))
    }

    fn ask_for_kick(&mut self, at: u16) -> bool {
        self.ring().is_some_and(|r| r.ask_for_kick(self.st.event_idx, at))
    }

    /// Takes RX buffers for `need` bytes, appending to `segs` and `chains`.
    /// Returns the room found, which is short when the ring runs dry.
    fn take(&mut self, need: usize, merge: bool, segs: &mut Vec<Seg>, chains: &mut Vec<(u16, usize)>) -> usize {
        let mut got = 0;
        while got < need {
            let s0 = segs.len();
            let Some(head) = self.pop(true, segs) else {
                self.dry = Some(self.st.next_avail);
                break;
            };
            let n = segs_len(&segs[s0..]);
            chains.push((head, n));
            got += n;
            if !merge {
                break;
            }
        }
        got
    }

    /// Sends one complete frame; false if there are not enough buffers.
    fn send_frame(&mut self, frame: &[u8], merge: bool) -> bool {
        let start = self.st.next_avail;
        let (mut segs, mut chains) = (Vec::new(), Vec::new());
        let need = VNET + frame.len();
        if self.take(need, merge, &mut segs, &mut chains) < need {
            if merge || chains.is_empty() {
                self.st.next_avail = start;
                return false;
            }
            // Larger than the guest's buffers: hand the buffer back unused.
            self.publish(&[(chains[0].0, 0)]);
            return true;
        }
        let mut h = [0u8; VNET];
        h[10..12].copy_from_slice(&(chains.len() as u16).to_le_bytes());
        segs_write(&segs, 0, &h);
        segs_write(&segs, VNET, frame);
        self.publish(&fill(&chains, need));
        true
    }
}

/// Adds the checksum of a part of `segs` to `acc`.
fn segs_sum(segs: &[Seg], off: usize, len: usize, mut acc: u64) -> u64 {
    let mut odd = false;
    segs_range(segs, off, len, |p, n| {
        // SAFETY: mapped; at worst the guest changes it and spoils its sum.
        let part = wire::fold(wire::sum(0, unsafe { std::slice::from_raw_parts(p, n) }));
        // A piece at an odd offset has its bytes the other way round.
        acc += u64::from(if odd { part.swap_bytes() } else { part });
        odd ^= n % 2 == 1;
    });
    acc
}

/// A datagram for the guest as it goes to it.
fn to_guest(u: &Udp, data: &[u8]) -> Vec<u8> {
    wire::udp_frame((u.mac, OUR_MAC), (u.key.2, u.key.3), (u.key.0, u.key.1), data)
}

/// Distributes `len` written bytes over the buffers of a packet.
fn fill(chains: &[(u16, usize)], mut len: usize) -> Vec<(u16, u32)> {
    let mut used = Vec::with_capacity(chains.len());
    for &(head, cap) in chains {
        if len == 0 {
            break;
        }
        let n = cap.min(len);
        used.push((head, n as u32));
        len -= n;
    }
    used
}

/// Guest payload waiting for its host socket: a part of a guest packet, or
/// (`own`) a copy of it.
struct Piece {
    ptr: *const u8,
    len: usize,
    /// Set on the last piece of a packet: the TX descriptor to give back.
    head: Option<u16>,
    /// The same if the packet came through another queue.
    loan: Option<Box<Loan>>,
    own: Option<Box<[u8]>>,
}

impl Piece {
    fn copied(data: Vec<u8>) -> Self {
        let own = data.into_boxed_slice();
        Piece { ptr: own.as_ptr(), len: own.len(), head: None, loan: None, own: Some(own) }
    }
}

/// What the guest's address is until its first packet.
const UNKNOWN: Mac = [0xff; 6];

/// Guest address and port, remote address and port. Pings have their number and
/// 0 for ports.
type Key = (IpAddr, u16, IpAddr, u16);

/// Size of all headers in front of payload.
fn hdrs(key: &Key) -> usize {
    HDRS - IP4 + wire::ip_len(&key.0)
}

/// The largest payload of a packet from the guest.
fn our_mss(key: &Key) -> u16 {
    OUR_MSS - (wire::ip_len(&key.0) - IP4) as u16
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Guest SYN seen; the host connect is in progress.
    Connecting,
    /// Host connected; SYN|ACK sent.
    SynAckSent,
    /// Port forward: SYN sent to the guest.
    SynSent,
    Open,
}

const NEED_SYN: u8 = 1; // SYN or SYN|ACK, depending on the state
const NEED_ACK: u8 = 2;
const NEED_PROBE: u8 = 4;

struct Tcp {
    key: Key,
    mac: Mac,
    fd: OwnedFd,
    state: State,
    /// Waits for the guest to accept.
    opened: Option<SyncSender<()>>,
    queued: bool,
    /// On the list of connections to visit before the worker sleeps.
    later: bool,
    need: u8,

    // guest -> host
    irs: u32,
    rcv_nxt: u32,
    /// Last acknowledgment sent and the right edge of the window sent with it.
    acked: u32,
    right: u32,
    our_scale: u8,
    txq: VecDeque<Piece>,
    txq_bytes: usize,
    /// How much of it was there at the last tick already.
    old: usize,
    /// The host is slow to take it: packets are copied until `old` is gone.
    /// Guests limit what is in the queue, so a connection that nobody reads
    /// from would keep all others from sending.
    slow: bool,
    /// A writer thread is at work on the front of `txq`.
    writing: bool,
    /// The socket became writable during that write.
    drained: bool,
    writable: bool,
    guest_fin: bool,
    wr_shut: bool,

    // host -> guest
    snd_una: u32,
    snd_nxt: u32,
    /// Highest sequence number ever sent; ahead of snd_nxt while retransmitting.
    snd_max: u32,
    snd_wnd: u32,
    scale: u8,
    mss: usize,
    readable: bool,
    /// The peer has shut down or failed: a short read is not the end.
    hup: bool,
    eof: bool,
    fin_sent: bool,
    fin_seq: Option<u32>,
    fin_acked: bool,
    /// Acknowledged bytes still at the head of the socket's receive queue.
    discard: usize,
    discard_acks: u32,
    /// Without a peek offset: what has been sent from there on. The socket's
    /// queue would have to be read again from its start every time.
    kept: Kept,
    /// The socket's peek offset does not match snd_nxt.
    peek_fix: bool,
    dupacks: u32,
    /// The guest has dropped data that was within its window.
    refused: bool,
    /// Largest window seen, the part of it that stays unused since the guest
    /// has refused data, and when that last changed.
    max_wnd: u32,
    reserve: u32,
    reserved_at: Instant,
    /// Retransmitting until this is acknowledged, with this many packets in
    /// flight at most.
    recover: Option<u32>,
    burst: usize,
    sent_at: Instant,
    rto: Duration,
    tries: u32,
    /// Data packets that came by another worker, less those that did not.
    foreign: u32,
    /// The guest's packets come through several queues, so they may overtake
    /// each other.
    mixed: bool,
    /// Data that has overtaken other data: sequence number, payload, FIN.
    ahead: Vec<(u32, Vec<u8>, bool)>,
    ahead_since: Instant,
    /// snd_max and rcv_nxt at the last look at the load.
    seen: (u32, u32),
    /// Was moving much data then.
    busy: bool,
    settled_at: Instant,
    /// The largest window to offer to the guest.
    widest: u32,
}

impl Tcp {
    fn new(key: Key, mac: Mac, fd: OwnedFd, state: State, iss: u32, now: Instant) -> Self {
        Tcp {
            key,
            mac,
            fd,
            state,
            opened: None,
            queued: false,
            later: false,
            need: 0,
            irs: 0,
            rcv_nxt: 0,
            acked: 0,
            right: 0,
            our_scale: 0,
            txq: VecDeque::new(),
            txq_bytes: 0,
            old: 0,
            slow: false,
            writing: false,
            drained: false,
            writable: false,
            guest_fin: false,
            wr_shut: false,
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            snd_wnd: 0,
            scale: 0,
            mss: 536,
            readable: false,
            hup: false,
            eof: false,
            fin_sent: false,
            fin_seq: None,
            fin_acked: false,
            discard: 0,
            discard_acks: 0,
            kept: Kept::default(),
            peek_fix: true, // off until it is set once
            dupacks: 0,
            refused: false,
            max_wnd: 0,
            reserve: 0,
            reserved_at: now,
            recover: None,
            burst: 1,
            sent_at: now,
            rto: RTO,
            tries: 0,
            foreign: 0,
            mixed: false,
            ahead: Vec::new(),
            ahead_since: now,
            seen: (iss, 0),
            busy: false,
            settled_at: now,
            widest: DEFAULT_WINDOW,
        }
    }

    /// Takes over the guest's initial sequence number and options.
    fn syn(&mut self, s: &wire::Seg) {
        self.irs = s.seq;
        self.rcv_nxt = s.seq.wrapping_add(1);
        self.acked = self.rcv_nxt;
        self.right = self.rcv_nxt;
        self.seen.1 = self.rcv_nxt;
        self.mss = usize::from(s.mss.unwrap_or(536).clamp(88, our_mss(&self.key)));
        self.snd_wnd = u32::from(s.wnd);
        if let Some(w) = s.wscale {
            self.scale = w;
            self.our_scale = WSCALE;
        }
    }

    fn inflight(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }

    /// Bytes that have been read from the socket, but not sent (again).
    fn unsent(&self) -> usize {
        self.kept.len().saturating_sub(self.discard + self.inflight() as usize)
    }

    fn max_window(&self) -> u32 {
        if self.our_scale > 0 { self.widest } else { 65535 }
    }

    /// Window to advertise: what the backlog leaves free, never taking back
    /// what was offered before.
    fn window(&self) -> u32 {
        let free = self.max_window().saturating_sub(self.txq_bytes as u32);
        let offered = self.right.wrapping_sub(self.rcv_nxt);
        let offered = if offered > self.widest { 0 } else { offered };
        free.max(offered)
    }

    /// Go back to the first unacknowledged byte. The guest often has what was
    /// sent after the lost packet, and then acknowledges all of it at once,
    /// so start with a single packet.
    fn rewind(&mut self) {
        self.recover = Some(self.snd_max);
        self.burst = 1;
        self.snd_nxt = self.snd_una;
        self.fin_sent = false;
        self.eof = false;
        self.readable = true;
        self.peek_fix = true;
        self.dupacks = 0;
        self.refused = false;
    }

    /// Handles acknowledgment number and window of a segment. Returns true if
    /// it reveals that the guest has refused data.
    fn on_ack(&mut self, s: &wire::Seg, len: usize, now: Instant) -> bool {
        let acked = s.ack.wrapping_sub(self.snd_una);
        if acked > self.snd_max.wrapping_sub(self.snd_una) {
            // Overtaken by a later one, or about data that was never sent.
            if !self.mixed || acked < 1 << 31 {
                self.need |= NEED_ACK;
            }
            return false;
        }
        let mut wnd = u32::from(s.wnd) << if s.flags & SYN != 0 { 0 } else { self.scale };
        let edge = self.snd_una.wrapping_add(self.snd_wnd.max(acked));
        if acked > 0 {
            let mut data = acked as usize;
            if self.state == State::SynAckSent {
                self.state = State::Open;
                data -= 1;
            }
            if self.fin_seq.is_some_and(|f| s.ack == f.wrapping_add(1)) && !self.fin_acked {
                self.fin_acked = true;
                data -= 1;
            }
            let ahead = acked > self.inflight();
            self.snd_una = s.ack;
            match self.recover {
                Some(r) if r.wrapping_sub(s.ack) as i32 > 0 => self.burst = self.burst.saturating_mul(2),
                _ => self.recover = None,
            }
            if ahead {
                self.snd_nxt = s.ack;
                self.peek_fix = true;
            }
            self.discard += data;
            self.discard_acks += 1;
            self.dupacks = 0;
            self.rto = DATA_RTO;
            self.tries = 0;
            self.sent_at = now;
        } else if len == 0 && s.flags & (SYN | FIN) == 0 && wnd == self.snd_wnd && self.inflight() > 0 {
            // The link keeps packets in order, so these mean a lost one. While
            // recovering they stem from the packets sent before.
            self.dupacks += 1;
            if self.dupacks == 3 && self.recover.is_none() {
                self.rewind();
            }
        }
        if self.mixed && wnd > 0 {
            // Nor does an overtaken window update take anything back.
            wnd = wnd.max(edge.wrapping_sub(self.snd_una).min(1 << 30));
        }
        self.snd_wnd = wnd;
        self.max_wnd = self.max_wnd.max(wnd);
        if self.reserve > 0 && now.saturating_duration_since(self.reserved_at) >= RESERVE_DECAY {
            self.reserve -= self.reserve.div_ceil(8);
            self.reserved_at = now;
        }
        // Linux drops what exceeds its receive buffer even within the window,
        // and then closes the window without acknowledging the data. Nothing
        // else tells: the window is used up, so no later packets would cause
        // duplicate acknowledgments. (Rounding may take back less than a unit.)
        let inflight = self.inflight();
        if inflight == 0 {
            self.refused = false;
            return false;
        }
        if wnd == 0 {
            let news = !std::mem::replace(&mut self.refused, true);
            if news {
                self.keep_reserve(now);
            }
            return news;
        }
        let shrunk = self.recover.is_none() && !self.mixed && wnd.saturating_add(1 << self.scale) <= inflight;
        let news = shrunk && !self.refused;
        if news {
            self.keep_reserve(now);
        }
        if shrunk || self.refused {
            self.rewind();
        }
        news
    }

    /// Leaves more of the window unused: the guest needs more memory for the
    /// data than it has allowed for, and every refusal interrupts the stream.
    fn keep_reserve(&mut self, now: Instant) {
        self.reserve = (2 * self.reserve).max(self.max_wnd / 16).min(self.max_wnd / 8 * 3);
        self.reserved_at = now;
    }

    /// Writes the backlog to the host socket; collects finished descriptors.
    fn flush(&mut self, batch: usize, iov: &mut Vec<libc::iovec>, done: &mut Vec<(u16, u32)>, stats: &mut Stats) -> io::Result<()> {
        if self.writing {
            return Ok(());
        }
        while self.writable && self.txq_bytes > 0 {
            let want = self.gather(batch, iov);
            let n = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), iov.len() as i32) };
            let res = if n < 0 { Err(errno()) } else { Ok(n as usize) };
            self.written(want, res, done, stats)?;
        }
        if self.guest_fin && !self.wr_shut && self.txq_bytes == 0 {
            unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR) };
            self.wr_shut = true;
        }
        Ok(())
    }

    /// Lists up to about `batch` bytes to write; returns how many.
    fn gather(&self, batch: usize, iov: &mut Vec<libc::iovec>) -> usize {
        iov.clear();
        let mut want = 0;
        for p in &self.txq {
            if want >= batch || iov.len() == 1024 {
                break;
            }
            iov.push(libc::iovec { iov_base: p.ptr as *mut _, iov_len: p.len });
            want += p.len;
        }
        want
    }

    /// Takes note of what a write of `want` bytes did.
    fn written(&mut self, want: usize, res: Result<usize, i32>, done: &mut Vec<(u16, u32)>, stats: &mut Stats) -> io::Result<()> {
        let mut n = match res {
            Ok(n) => n,
            Err(libc::EINTR) => return Ok(()),
            Err(libc::EAGAIN) => {
                self.writable = false;
                stats.tx_full += 1;
                return Ok(());
            }
            Err(e) => return Err(io::Error::from_raw_os_error(e)),
        };
        stats.tx_writes += 1;
        stats.tx_bytes += n as u64;
        if n < want {
            self.writable = false;
            stats.tx_full += 1;
        }
        self.txq_bytes -= n;
        self.old = self.old.saturating_sub(n);
        self.slow &= self.old > 0;
        while let Some(p) = self.txq.front_mut() {
            if n < p.len {
                // SAFETY: stays inside the piece.
                p.ptr = unsafe { p.ptr.add(n) };
                p.len -= n;
                break;
            }
            n -= p.len;
            done.extend(p.head.map(|h| (h, 0)));
            self.txq.pop_front();
        }
        Ok(())
    }

    /// Takes acknowledged data off the socket and repairs its peek offset.
    fn sync_socket(&mut self, now: bool, peek_off: bool, batch: usize, junk: &mut Vec<u8>, spare: &mut Spare) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        if !peek_off {
            self.kept.drop_first(self.discard, spare);
            self.discard = 0;
            self.discard_acks = 0;
            self.peek_fix = false;
            return Ok(());
        }
        let due = now || self.peek_fix || self.discard >= batch || (batch == DISCARD_BYTES && self.discard_acks >= DISCARD_ACKS);
        while due && self.discard > 0 {
            let n = os::discard(fd, self.discard, junk);
            match n {
                1.. => self.discard -= n as usize,
                // The data was there when it was peeked.
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                _ if errno() == libc::EINTR => {}
                _ => return Err(io::Error::last_os_error()),
            }
        }
        if due {
            self.discard_acks = 0;
        }
        // Before that, inflight() still counts the SYN.
        if self.peek_fix && self.state == State::Open {
            self.peek_fix = false;
            let sent_fin = self.fin_sent && !self.fin_acked;
            set_peek_off(fd, self.inflight() as i32 - i32::from(sent_fin))?;
        }
        Ok(())
    }

    fn borrows(&self, pair: usize) -> bool {
        self.txq.iter().any(|p| p.loan.as_ref().is_some_and(|l| l.pair == pair))
    }

    fn holds(&self) -> bool {
        self.txq.iter().any(|p| p.own.is_none())
    }

    /// Copies guest packets held by the backlog, collecting their descriptors.
    fn unhold(&mut self, done: &mut Vec<(u16, u32)>) {
        if !self.holds() {
            return;
        }
        let mut data = Vec::with_capacity(self.txq_bytes);
        for p in self.txq.drain(..) {
            // SAFETY: the memory is still mapped (Dev::mem) or owned by p.
            data.extend_from_slice(unsafe { std::slice::from_raw_parts(p.ptr, p.len) });
            done.extend(p.head.map(|h| (h, 0)));
        }
        self.txq.push_back(Piece::copied(data));
    }

    /// Keeps a packet that has overtaken others. Returns false if the guest
    /// should be told that something is missing.
    fn keep_ahead(&mut self, seq: u32, data: Vec<u8>, fin: bool, now: Instant) -> bool {
        let dist = |s: u32| s.wrapping_sub(self.rcv_nxt);
        if dist(seq) > self.widest || self.ahead.iter().map(|a| a.1.len()).sum::<usize>() + data.len() > self.widest as usize {
            return false;
        }
        if self.ahead.is_empty() {
            self.ahead_since = now;
        }
        let at = self.ahead.partition_point(|a| dist(a.0) < dist(seq));
        if self.ahead.get(at).is_none_or(|a| a.0 != seq) {
            self.ahead.insert(at, (seq, data, fin));
        }
        now.saturating_duration_since(self.ahead_since) < GAP_WAIT
    }

    /// Takes in what has become the next data; returns true for a FIN.
    fn catch_up(&mut self, now: Instant) -> bool {
        while let Some(&(seq, ref d, fin)) = self.ahead.first() {
            let old = self.rcv_nxt.wrapping_sub(seq);
            if old > 1 << 30 {
                self.ahead_since = now;
                return false;
            }
            let (old, len) = (old as usize, d.len());
            let (_, mut d, _) = self.ahead.remove(0);
            if old < len {
                d.drain(..old);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(d.len() as u32);
                self.txq_bytes += d.len();
                self.txq.push_back(Piece::copied(d));
            }
            if fin && old <= len {
                self.ahead.clear();
                return true;
            }
        }
        false
    }

    /// Resets the host side as well when the socket is closed.
    fn linger_reset(&self) {
        linger_reset(self.fd.as_raw_fd());
    }
}

/// A guest's packet on its way to another port, still in its TX buffers.
struct Passing {
    port: usize,
    head: u16,
    segs: Vec<Seg>,
    since: Instant,
}

/// Copies the first `len` bytes of `src` to `dst`.
fn segs_copy(src: &[Seg], dst: &[Seg], len: usize) {
    let mut off = 0;
    segs_range(src, 0, len, |p, n| {
        // SAFETY: segs_range stays inside mapped guest memory of the sender.
        segs_write(dst, off, unsafe { std::slice::from_raw_parts(p, n) });
        off += n;
    });
}

/// Where a guest's datagrams go.
enum Sock {
    /// Connected to the remote end.
    Udp(UdpSocket),
    /// The same for pings, and the number that they have on the host.
    Ping(UdpSocket, u16),
    /// The guest's port is forwarded, and this is one of those who use that.
    /// The forward's socket serves them all, and is not kept from closing.
    Peer { forward: Weak<Forward>, id: u64, addr: SocketAddr },
}

impl Sock {
    /// What to watch for datagrams of this flow alone.
    fn own(&self) -> Option<&UdpSocket> {
        match self {
            Sock::Udp(s) | Sock::Ping(s, _) => Some(s),
            Sock::Peer { .. } => None,
        }
    }
}

struct Udp {
    key: Key,
    mac: Mac,
    sock: Sock,
    used: Instant,
    /// As in Tcp.
    foreign: u32,
}

/// Counters printed every second when NETD_STATS is set.
#[derive(Default, Debug)]
struct Stats {
    wakeups: u64,
    passes: u64,
    events: u64,
    /// Guest packets, those copied because the TX ring was too full to hold
    /// them, and writes to host sockets, incl. how often one was full.
    tx_pkts: u64,
    tx_copied: u64,
    /// Backlogs copied because the host took nothing or little.
    tx_unheld: u64,
    tx_bytes: u64,
    tx_writes: u64,
    tx_full: u64,
    tx_offloaded: u64,
    tx_irqs: u64,
    /// Packets to the guest, how many carried payload, how many were
    /// acknowledgments only, and reads from host sockets.
    rx_pkts: u64,
    rx_data: u64,
    rx_acks: u64,
    rx_bytes: u64,
    rx_reads: u64,
    rx_starved: u64,
    rx_irqs: u64,
    window_full: u64,
    retransmits: u64,
    /// Times the guest had no room for data within its window.
    refused: u64,
    /// Packets copied to other guests, and those dropped for lack of buffers.
    fwd_pkts: u64,
    fwd_bytes: u64,
    fwd_dropped: u64,
    fwd_waits: u64,
    /// Packets passed to other workers, those of them that were not copied, and
    /// flows received.
    relayed: u64,
    lent: u64,
    moved: u64,
}

impl Stats {
    fn work(&self) -> u64 {
        self.events + self.tx_pkts + self.rx_pkts + self.tx_writes + self.moved
    }
}

/// What to put into a TCP packet for the guest.
struct Out {
    seq: u32,
    flags: u8,
    payload: usize,
    gso: usize,
    bufs: usize,
}

struct Dev {
    /// Dropped first: these use the sockets and the guest's memory.
    writers: Vec<Writer>,
    max_writers: usize,
    /// Bytes that make handing a write to another thread worthwhile.
    offload: usize,
    /// Completions the guest has not been told of, all of acknowledgments,
    /// and how many to collect.
    quiet: u16,
    max_quiet: u16,
    stats: Stats,
    stats_at: Option<Instant>,
    lease: Lease,
    net6: Option<Net6>,
    /// When to tell the guest of it, by the first worker.
    announce_at: Option<Instant>,
    resolver: SocketAddr,
    names: Arc<Names>,
    aliases: Vec<IpAddr>,
    loopback: bool,
    forwards: Arc<Forwards>,
    busy_poll: Duration,
    net: Arc<Net>,
    port: Arc<Port>,
    /// The queue pair served by this worker.
    pair: usize,
    /// Where the packet at hand came from, if from another worker.
    from: Option<usize>,
    /// Connection that is to move there.
    moving: Option<u64>,
    balanced_at: Instant,
    fwd: VecDeque<Passing>,
    /// When a packet was last passed to another guest or worker.
    fwd_at: Option<Instant>,

    /// The backlog's pieces point into this.
    mem: Option<Arc<Mem>>,
    /// Guest packets held by the backlogs.
    held: usize,
    vrings: [Arc<Mutex<Vring>>; 2],
    /// Signalled when the guest has added buffers to a queue.
    kicks: [Option<OwnedFd>; 2],
    /// Watching for forwarded connections.
    /// The last forward that is being watched.
    listening: u64,
    tx_signalled: Option<u16>,
    /// The TX queue was stopped after processing some packets.
    stopped: bool,
    features: u64,
    guest_mac: Mac,
    mac_warned: bool,

    poller: Arc<Poller>,
    waker: Arc<Waker>,
    events: Vec<Event>,
    /// The current timer interval and its end.
    tick: Option<(Duration, Instant)>,
    now: Instant,
    peek_off: bool,
    /// Buffers are not the guest's own memory; someone copies from them next.
    bounce: bool,
    /// They are, of a card that lends them.
    lent: bool,
    window: u32,
    /// Moves packets between the guest's queues and ours, on this thread.
    pump: Option<Pump>,
    tx_batch: usize,
    rx_batch: usize,
    discard: usize,
    max_inflight: usize,
    ack_bytes: usize,
    late_irq: bool,
    no_reserve: bool,
    /// Print the state of busy connections, too.
    stats_conns: bool,
    next_tok: u64,
    next_port: u16,
    /// Queue pair that got the last forwarded connection.
    last_pair: usize,
    isn: u32,

    tcp: HashMap<u64, Tcp>,
    keys: HashMap<Key, u64>,
    udp: HashMap<u64, Udp>,
    udp_keys: HashMap<Key, u64>,
    /// Those from outside, by forward.
    peers: HashMap<(u64, SocketAddr), u64>,
    frames: VecDeque<Vec<u8>>,
    /// Connections to service now / when RX buffers arrive / before sleeping.
    work: Vec<u64>,
    starved: Vec<u64>,
    later: Vec<u64>,
    /// Descriptors of dropped connections, to be given back.
    orphans: Vec<(u16, u32)>,
    /// The packet at hand, if it is from another worker's queue.
    loan: Option<Box<Loan>>,

    segs: Vec<Seg>,
    iov: Vec<libc::iovec>,
    junk: Vec<u8>,
    /// Tells apart packets that go to the guest in pieces.
    ip_id: u32,
    spare: Spare,
    /// Where to read what is kept.
    room: Vec<libc::iovec>,
}

// SAFETY: raw pointers refer to guest memory kept mapped by `mem`, or to
// boxes owned by the same piece; Dev is always used behind a Mutex.
unsafe impl Send for Dev {}

impl Dev {
    fn new(cfg: &Config, net: Arc<Net>, port: Arc<Port>, pair: usize, forwards: Arc<Forwards>) -> io::Result<Self> {
        let poller = Arc::new(Poller::new()?);
        let waker = Arc::new(Waker::new(&poller, YIELD_TOK)?);
        let vrings = [(); 2].map(|()| Arc::new(Mutex::new(Vring::default())));
        port.pairs[pair].inbox.reset(Some(waker.clone()));
        if pair == 0 {
            *forwards.waker.lock().unwrap() = Some(waker.clone());
        }
        port.pairs[pair].rx.lock().unwrap().vring = Some(vrings[RXQ].clone());
        Ok(Dev {
            stats: Stats::default(),
            stats_at: std::env::var_os("NETD_STATS").map(|_| Instant::now()),
            lease: Lease { guest: port.ip, gateway: cfg.gateway, dns: cfg.dns, prefix: cfg.prefix, mtu: MTU },
            net6: cfg.net6,
            announce_at: cfg.net6.filter(|_| pair == 0).map(|_| Instant::now()),
            resolver: cfg.resolver,
            names: cfg.names.clone(),
            aliases: cfg.aliases.clone(),
            loopback: cfg.loopback,
            forwards,
            busy_poll: cfg.busy_poll,
            net,
            port: port.clone(),
            pair,
            from: None,
            moving: None,
            balanced_at: Instant::now(),
            fwd: VecDeque::new(),
            fwd_at: None,
            mem: None,
            held: 0,
            vrings,
            kicks: [None, None],
            listening: 0,
            tx_signalled: None,
            stopped: false,
            features: 0,
            guest_mac: UNKNOWN,
            mac_warned: false,
            poller,
            waker,
            events: Vec::with_capacity(os::MAX_EVENTS),
            tick: None,
            now: Instant::now(),
            peek_off: os::probe_peek_off(),
            bounce: false,
            lent: false,
            window: window(false),
            pump: None,
            writers: Vec::new(),
            max_writers: knob("NETD_WRITERS", WRITERS),
            offload: OFFLOAD,
            quiet: 0,
            max_quiet: knob("NETD_QUIET", MAX_QUIET as usize) as u16,
            tx_batch: knob("NETD_TX_BATCH", TX_BATCH),
            discard: knob("NETD_DISCARD", DISCARD_BYTES),
            rx_batch: knob("NETD_RX_BATCH", RX_BATCH),
            max_inflight: knob("NETD_MAX_INFLIGHT", usize::MAX),
            ack_bytes: knob("NETD_ACK_BYTES", 0),
            stats_conns: knob("NETD_STATS", 0) > 1,
            no_reserve: knob("NETD_NO_RESERVE", 0) != 0,
            late_irq: knob("NETD_LATE_IRQ", 0) != 0,
            next_tok: 1,
            // The guest may still have connections of an earlier netd.
            next_port: os::random() as u16,
            last_pair: MAX_PAIRS - 1,
            isn: os::random(),
            tcp: HashMap::new(),
            keys: HashMap::new(),
            udp: HashMap::new(),
            udp_keys: HashMap::new(),
            peers: HashMap::new(),
            frames: VecDeque::new(),
            work: Vec::new(),
            starved: Vec::new(),
            later: Vec::new(),
            orphans: Vec::new(),
            loan: None,
            segs: Vec::with_capacity(1024),
            iov: Vec::with_capacity(1100),
            junk: Vec::new(),
            ip_id: os::random(),
            spare: Spare::default(),
            room: Vec::new(),
        })
    }

    fn me(&self) -> &Pair {
        &self.port.pairs[self.pair]
    }

    fn has(&self, feature: u32) -> bool {
        self.features & (1 << feature) != 0
    }

    // ---- set up by the hypervisor ----

    fn vring(&self, queue: usize) -> MutexGuard<'_, Vring> {
        self.vrings[queue].lock().unwrap()
    }

    fn set_features(&mut self, features: u64) {
        self.features = features;
        self.me().rx.lock().unwrap().features = features;
        for q in [RXQ, TXQ] {
            self.vring(q).event_idx = features & 1 << vn::F_EVENT_IDX != 0;
        }
    }

    fn set_memory(&mut self, mem: Arc<Mem>) {
        self.release_held();
        self.me().rx.lock().unwrap().mem = Some(mem.clone());
        self.mem = Some(mem);
    }

    fn start_queue(&mut self, queue: usize, kick: Option<OwnedFd>) -> io::Result<()> {
        if let Some(fd) = &kick {
            self.poller.add(fd.as_raw_fd(), Watch::Read, KICK_BIT | queue as u64)?;
        }
        if let Some(old) = std::mem::replace(&mut self.kicks[queue], kick) {
            self.poller.remove(old.as_raw_fd());
        }
        let mem = self.mem.clone().unwrap_or_default();
        let mut v = self.vring(queue);
        let ring = v.ring(&mem).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "vhost-user: queue is not in guest memory"))?;
        v.next_used = ring.used_idx();
        v.ready = true;
        Ok(())
    }

    /// Returns where the queue is to continue.
    fn stop_queue(&mut self, queue: usize) -> u16 {
        self.stop_vring(queue);
        if let Some(old) = self.kicks[queue].take() {
            self.poller.remove(old.as_raw_fd());
        }
        let mut v = self.vring(queue);
        v.ready = false;
        v.call = None;
        v.next_avail
    }

    // ---- main loop ----

    /// Works until there is nothing to do, or for long enough; then returns
    /// true to be called again soon. Takes the events that ended the wait.
    fn run(&mut self, events: &[Event]) -> bool {
        self.now = Instant::now();
        self.handle_events(events);
        let Some(mem) = self.mem.clone() else { return false };
        let mut sig = self.tx_signalled;
        let vrings = self.vrings.clone();
        let again = {
            let mut txq = Queue::new(&vrings[TXQ], &mem, &mut sig);
            // The driver only starts over at zero after a guest reset, which
            // ended all of its connections.
            if std::mem::take(&mut self.stopped) && txq.st.next_avail == 0 {
                self.guest_restarted();
            }
            self.run_queues(&vrings[RXQ], &mut txq)
        };
        self.tx_signalled = sig;
        self.print_stats();
        again
    }

    /// When to run at the latest.
    fn deadline(&self) -> Option<Instant> {
        self.mem.as_ref()?;
        [self.tick.map(|t| t.1), self.announce_at].into_iter().flatten().min()
    }

    fn run_queues(&mut self, rx: &Mutex<Vring>, txq: &mut Queue) -> bool {
        self.stats.wakeups += 1;
        self.me().inbox.awake();
        let start = Instant::now();
        let mut last_work = start;
        loop {
            self.now = Instant::now();
            self.stats.passes += 1;
            let before = self.stats.work();
            let mut pumped = self.pump(false);
            // A look costs a system call, which work at hand can do without.
            if self.pump.is_none() || self.work.is_empty() || self.stats.passes.is_multiple_of(PUMPED_PASSES) {
                self.poll_sockets();
            }
            // After the poll, as that takes the wakeup which came with them. The
            // first worker accepts for all.
            if self.pair == 0 && self.listening != self.forwards.last.load(Ordering::SeqCst) {
                self.take_forwards();
            }
            if self.tick.is_some_and(|t| t.1 <= self.now) {
                self.on_tick();
            }
            if self.announce_at.is_some_and(|t| t <= self.now) {
                self.announce();
                self.announce_at = Some(self.now + ANNOUNCE);
            }
            self.receive();
            let writing = self.reap(false);
            if txq.ready() {
                self.process_tx(txq);
                self.forward(txq, false);
            }
            self.service_all(rx, txq, false);
            pumped |= self.lent && self.read_ahead();
            let worked = self.stats.work() != before || pumped;
            if worked {
                last_work = self.now;
            }
            if self.now - start >= MAX_POLL && (worked || !self.work.is_empty()) {
                self.arm_timer();
                return true;
            }
            // While polling, the guest has no reason to kick.
            let active = !self.tcp.is_empty() || self.fwd_at.is_some_and(|t| self.now - t < self.busy_poll);
            if !self.work.is_empty() || worked || writing || (active && self.now - last_work < self.busy_poll) {
                std::hint::spin_loop();
                continue;
            }
            // Idle: send what was held back hoping for something to go with.
            let later = std::mem::take(&mut self.later);
            for tok in later {
                if let Some(c) = self.tcp.get_mut(&tok) {
                    c.later = false;
                    mark(&mut self.work, tok, c);
                }
            }
            let mut more = self.service_all(rx, txq, true);
            more |= self.forward(txq, true);
            more |= txq.ready() && txq.arm();
            more |= self.pump(true);
            if !more && self.work.is_empty() && self.me().inbox.sleep() {
                break;
            }
        }
        self.arm_timer();
        false
    }

    fn print_stats(&mut self) {
        let Some(at) = self.stats_at else { return };
        if at.elapsed().as_secs() < 1 {
            return;
        }
        if self.stats.wakeups > 1 {
            eprintln!("netd: stats {}/{} {:?} tcp={} udp={}", self.port.ip, self.pair, self.stats, self.tcp.len(), self.udp.len());
        }
        if self.stats_conns {
            for c in self.tcp.values().filter(|c| c.snd_una != c.snd_max || c.readable || c.txq_bytes > 0) {
                eprintln!(
                    "netd: conn {:?} {:?} inflight={}/{} wnd={} max={} reserve={} rto={:?} waited={:?} readable={} eof={} hup={} refused={} recover={:?} burst={} mixed={} queued={} discard={} need={} mss={} txq={} writable={} writing={}",
                    c.key, c.state, c.inflight(), c.snd_max.wrapping_sub(c.snd_una), c.snd_wnd, c.max_wnd, c.reserve, c.rto,
                    self.now.saturating_duration_since(c.sent_at), c.readable, c.eof, c.hup, c.refused, c.recover.map(|r| r.wrapping_sub(c.snd_una)),
                    c.burst, c.mixed, c.queued, c.discard, c.need, c.mss, c.txq_bytes, c.writable, c.writing
                );
            }
            let v = self.vring(RXQ);
            let avail = self.mem.as_ref().and_then(|m| v.ring(m)).map(|r| r.avail_idx());
            eprintln!("netd: queue {} rx next={} avail={avail:?} starved={} work={} tick={:?}", self.pair, v.next_avail, self.starved.len(), self.work.len(), self.tick);
        }
        self.stats = Stats::default();
        self.stats_at = Some(Instant::now());
    }

    fn mark(&mut self, tok: u64) {
        if let Some(c) = self.tcp.get_mut(&tok) {
            mark(&mut self.work, tok, c);
        }
    }

    fn requeue_starved(&mut self) {
        for tok in std::mem::take(&mut self.starved) {
            self.mark(tok);
        }
    }

    // ---- device lifecycle ----

    /// Copies held guest packets out and gives their descriptors back: the
    /// queue is about to stop or the memory to go away.
    fn release_held(&mut self) {
        self.reap(true);
        let mut done = std::mem::take(&mut self.orphans);
        for c in self.tcp.values_mut() {
            c.unhold(&mut done);
        }
        // Lost, as on a real network; the sender's TCP repeats them.
        done.extend(self.fwd.drain(..).map(|f| (f.head, 0)));
        done.extend(self.me().inbox.returned().into_iter().map(|h| (h, 0)));
        // The others are on loan.
        self.held -= done.len();
        if let (false, Some(mem)) = (done.is_empty(), &self.mem) {
            let mut q = Queue::new(&self.vrings[TXQ], mem, &mut self.tx_signalled);
            q.publish(&done);
            q.signal();
        }
    }

    /// Copies what is on loan from another worker of this guest, whose queue
    /// is about to stop.
    fn end_loans(&mut self, pair: usize) {
        self.reap(true);
        for c in self.tcp.values_mut().filter(|c| c.borrows(pair)) {
            c.unhold(&mut self.orphans);
        }
        self.me().inbox.end_loans(pair);
    }

    fn stop_vring(&mut self, index: usize) {
        if index == TXQ {
            self.release_held();
            debug_assert_eq!(self.held, 0, "loans must have ended");
            self.me().inbox.end_term();
            self.held = 0;
            self.stopped = true;
        }
        if index == TXQ {
            self.quiet = 0;
            self.tx_signalled = None;
        } else {
            self.me().rx.lock().unwrap().signalled = None;
        }
    }

    fn guest_restarted(&mut self) {
        for c in self.tcp.values() {
            c.linger_reset();
        }
        self.port.release_all(self.pair);
        self.tcp.clear();
        self.keys.clear();
        self.udp.clear();
        self.udp_keys.clear();
        self.peers.clear();
        self.frames.clear();
        self.announce_at = self.announce_at.map(|_| self.now);
        self.work.clear();
        self.starved.clear();
        self.later.clear();
    }

    // ---- timers ----

    fn arm_timer(&mut self) {
        if self.tick.is_some_and(|t| t.0 == FAST_TICK) {
            return;
        }
        let outstanding = |c: &Tcp| c.snd_una != c.snd_max || c.state == State::SynSent || (c.snd_wnd == 0 && (c.readable || c.unsent() > 0)) || c.holds();
        let want = if !self.fwd.is_empty() || self.tcp.values().any(outstanding) {
            Some(FAST_TICK)
        } else if !self.udp.is_empty() {
            Some(SLOW_TICK)
        } else {
            None
        };
        if want != Some(FAST_TICK) {
            // No ticks, so nobody would correct it.
            self.me().load.store(0, Ordering::Relaxed);
        }
        // A running faster timer is left alone; its tick settles the matter.
        let Some(d) = want else { return };
        if self.tick.is_none_or(|t| t.0 > d) {
            self.tick = Some((d, Instant::now() + d));
        }
    }

    /// Moves a busy connection to a worker that has at least two fewer of
    /// them. Connections start on the queue of the CPU that opened them, and
    /// their interrupts attract the application, so they tend to crowd.
    /// (A lone connection stays even if one guest CPU does all its work: the
    /// application only follows it, over and over.)
    fn balance(&mut self) {
        if self.now.saturating_duration_since(self.balanced_at) < BALANCE {
            return;
        }
        self.balanced_at = self.now;
        let (mut load, mut candidate) = (0, None);
        for (&tok, c) in &mut self.tcp {
            let (down, up) = (c.snd_max.wrapping_sub(c.seen.0), c.rcv_nxt.wrapping_sub(c.seen.1));
            c.seen = (c.snd_max, c.rcv_nxt);
            c.busy = c.state == State::Open && down.max(up) > BUSY_BYTES;
            if c.busy {
                load += 1;
                if c.recover.is_none() && self.now.saturating_duration_since(c.settled_at) >= SETTLE {
                    candidate = Some(tok);
                }
            }
        }
        self.me().load.store(load, Ordering::Relaxed);
        let Some(tok) = candidate else { return };
        let others = self.port.pairs.iter().enumerate().filter(|(i, p)| *i != self.pair && p.active());
        let Some((to, l)) = others.map(|(i, p)| (i, p.load.load(Ordering::Relaxed))).min_by_key(|x| x.1) else { return };
        if l + 2 <= load {
            self.port.pairs[to].load.fetch_add(1, Ordering::Relaxed);
            self.me().load.fetch_sub(1, Ordering::Relaxed);
            self.migrate(tok, to);
        }
    }

    /// Watches the forwards that were added, and opens the connections.
    fn take_forwards(&mut self) {
        let forwards = self.forwards.clone();
        let list = forwards.list.lock().unwrap();
        for f in list.iter().filter(|f| f.id > self.listening) {
            if let Err(e) = self.poller.add(f.listener.fd(), Watch::Read, LISTENER_BIT | f.id) {
                eprintln!("netd: forward: {e}");
            }
        }
        self.listening = forwards.last.load(Ordering::SeqCst);
        drop(list);
        let dials = std::mem::take(&mut *forwards.dials.lock().unwrap());
        for d in dials {
            self.open_to_guest(d.stream.into(), d.to, Some(d.opened));
        }
    }

    fn on_tick(&mut self) {
        self.tick = None;
        let now = self.now;
        let mut dead = Vec::new();
        for (&tok, c) in &mut self.tcp {
            if !c.writing {
                if c.old > 0 && c.holds() {
                    c.unhold(&mut self.orphans);
                    c.slow = true;
                    self.stats.tx_unheld += 1;
                }
                c.old = c.txq_bytes;
            }
            let waited = now.saturating_duration_since(c.sent_at);
            if c.state == State::Connecting || waited < c.rto {
                continue;
            }
            if matches!(c.state, State::SynSent | State::SynAckSent) {
                c.tries += 1;
                if c.tries > SYN_TRIES {
                    dead.push(tok);
                    continue;
                }
                c.need |= NEED_SYN;
            } else if c.snd_una != c.snd_max {
                self.stats.retransmits += 1;
                c.rewind();
                if c.snd_wnd == 0 {
                    // Nothing can be sent. The guest may have opened the
                    // window and the report been overtaken by an older one.
                    c.need |= NEED_PROBE;
                }
            } else if c.snd_wnd == 0 && (c.readable || c.unsent() > 0) {
                c.need |= NEED_PROBE;
            } else {
                continue;
            }
            c.sent_at = now;
            c.rto = (c.rto * 2).min(MAX_RTO);
            mark(&mut self.work, tok, c);
        }
        for tok in dead {
            self.abort(tok, true);
        }
        let idle: Vec<u64> = self.udp.iter().filter(|(_, u)| now.saturating_duration_since(u.used) > UDP_IDLE).map(|(&t, _)| t).collect();
        for tok in idle {
            self.close_udp(tok);
        }
        self.balance();
    }

    // ---- host sockets ----

    fn pump(&self, sleep: bool) -> bool {
        self.pump.is_some_and(|p| (p.run)(p.card, sleep))
    }

    /// While the guest has no buffers: reads what is to go into the next ones.
    fn read_ahead(&mut self) -> bool {
        if self.peek_off || self.bounce {
            return false;
        }
        let mut any = false;
        for tok in &self.starved {
            let Some(c) = self.tcp.get_mut(tok) else { continue };
            if !c.readable || c.eof || c.fin_acked || c.unsent() >= READ_AHEAD {
                continue;
            }
            c.kept.room(READ_AHEAD_ONCE, &mut self.room, &mut self.spare);
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = self.room.as_mut_ptr();
            msg.msg_iovlen = self.room.len() as _;
            let n = unsafe { libc::recvmsg(c.fd.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
            if n > 0 {
                c.kept.add(n as usize);
                c.readable = n as usize == READ_AHEAD_ONCE || c.hup;
                any = true;
            } else if n < 0 && errno() == libc::EAGAIN {
                c.readable = false;
            }
            // Others, and the end, are for when it is sent.
        }
        any
    }

    fn poll_sockets(&mut self) {
        let mut events = std::mem::take(&mut self.events);
        self.poller.wait(&mut events, Some(Duration::ZERO));
        self.handle_events(&events);
        self.events = events;
    }

    fn handle_events(&mut self, events: &[Event]) {
        self.stats.events += events.len() as u64;
        for ev in events {
            let tok = ev.tok;
            if tok == YIELD_TOK {
                self.waker.clear();
            } else if tok & LISTENER_BIT != 0 {
                self.accept_forward(tok & !LISTENER_BIT);
            } else if tok & UDP_BIT != 0 {
                self.udp_readable(tok);
            } else if tok & KICK_BIT != 0 {
                let queue = (tok & !KICK_BIT) as usize;
                if let Some(fd) = &self.kicks[queue] {
                    os::drain(fd.as_raw_fd());
                }
                if queue == RXQ {
                    self.me().wake_waiters();
                }
            } else if let Some(c) = self.tcp.get_mut(&tok) {
                if c.state == State::Connecting {
                    if ev.writable {
                        match so_error(c.fd.as_raw_fd()) {
                            0 => self.connected(tok),
                            _ => self.abort(tok, true),
                        }
                    }
                    continue;
                }
                c.hup |= ev.hup;
                c.readable |= ev.readable;
                c.writable |= ev.writable;
                c.drained |= ev.writable;
                mark(&mut self.work, tok, c);
            }
        }
    }

    fn next_isn(&mut self) -> u32 {
        self.isn = self.isn.wrapping_mul(1664525).wrapping_add(1013904223);
        self.isn
    }

    fn add_tcp(&mut self, c: Tcp) -> io::Result<u64> {
        let tok = self.next_tok;
        self.next_tok += 1;
        if let Err(e) = self.poller.add(c.fd.as_raw_fd(), Watch::BothEdge, tok) {
            self.port.release(&(false, c.key), self.pair);
            return Err(e);
        }
        self.port.owner(&(false, c.key), self.pair, true);
        self.keys.insert(c.key, tok);
        self.tcp.insert(tok, c);
        Ok(tok)
    }

    fn accept_forward(&mut self, id: u64) {
        // It may have been removed since the event.
        let Some(f) = self.forwards.list.lock().unwrap().iter().find(|f| f.id == id).cloned() else { return };
        let listener = match &f.listener {
            Listener::Tcp(l) => l,
            Listener::Udp(s) => return self.udp_forward(&f, s),
        };
        loop {
            let (s, peer) = match listener.accept() {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    eprintln!("netd: forward accept: {e}");
                    return;
                }
            };
            if s.set_nonblocking(true).is_err() || self.tcp.len() >= MAX_TCP {
                continue;
            }
            os::no_sigpipe(&s);
            set_nodelay(s.as_raw_fd());
            set_buffers(s.as_raw_fd(), peer.ip());
            self.open_to_guest(s.into(), f.to, None);
        }
    }

    /// Connects a socket of the host to a port of the guest.
    fn open_to_guest(&mut self, fd: OwnedFd, gport: To, opened: Option<SyncSender<()>>) {
        // Spread over the queue pairs that the guest uses.
        let to = (1..=MAX_PAIRS).map(|i| (self.last_pair + i) % MAX_PAIRS).find(|&p| self.port.pairs[p].active()).unwrap_or(self.pair);
        self.last_pair = to;
        let mac = self.port.guest.lock().unwrap().0;
        // Closed if it has no such address yet.
        let Some(key) = self.key_from_outside(false, gport, to) else { return };
        let iss = self.next_isn();
        let mut c = Tcp::new(key, mac, fd, State::SynSent, iss, self.now);
        c.widest = self.window;
        c.need = NEED_SYN;
        c.opened = opened;
        if to != self.pair {
            self.port.hand_over((false, key), to, Msg::Tcp(Box::new(c)));
            return;
        }
        match self.add_tcp(c) {
            Ok(tok) => self.mark(tok),
            Err(e) => eprintln!("netd: watching a socket: {e}"),
        }
    }

    /// A new flow to the guest's port `gport` for the worker `to`. For the guest
    /// it comes from the gateway. None as long as its IPv6 address is not known.
    fn key_from_outside(&mut self, udp: bool, gport: To, to: usize) -> Option<Key> {
        let (ip, us): (IpAddr, IpAddr) = if gport.ip6 {
            let us = self.net6?.gateway;
            let known = *self.port.guest6.lock().unwrap();
            let Some(ip) = known else {
                // It may have been there before netd.
                self.push_frame(wire::ping_all(OUR_MAC, us));
                return None;
            };
            (ip.into(), us.into())
        } else {
            (self.port.guest.lock().unwrap().1.into(), self.lease.gateway.into())
        };
        loop {
            self.next_port = self.next_port.wrapping_add(1);
            let key = (ip, gport.port, us, 0x8000 | self.next_port);
            if self.port.owner(&(udp, key), to, true).is_none() {
                return Some(key);
            }
        }
    }

    fn is_dns(&self, ip: IpAddr) -> bool {
        ip == self.lease.dns || self.net6.is_some_and(|n| ip == n.dns)
    }

    /// Whether an address is one of ours, for ARP and pings.
    fn is_us(&self, ip: IpAddr) -> bool {
        ip == self.lease.gateway || self.is_dns(ip) || self.net6.is_some_and(|n| ip == n.gateway || ip == Net6::ROUTER) || self.aliases.contains(&ip)
    }

    /// Where a guest destination leads; None for addresses that would reach
    /// the host's loopback, its links or a group without going through an
    /// alias.
    fn target(&self, ip: IpAddr, port: u16) -> Option<SocketAddr> {
        if self.is_dns(ip) && port == 53 {
            return Some(self.resolver);
        }
        let host = ip == self.lease.gateway || self.aliases.contains(&ip);
        if host {
            return self.loopback.then(|| crate::map_dst(&self.aliases, SocketAddr::new(ip, port)));
        }
        let bad = match ip {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() || ip.octets()[0] == 0 || self.net.owns_ip(ip),
            // The unspecified one, loopback, and IPv4 in disguise begin with
            // 80 zeros.
            IpAddr::V6(ip) => ip.is_multicast() || ip.is_unicast_link_local() || ip.octets()[..10] == [0; 10] || self.net6.is_none_or(|n| n.contains(&ip)),
        };
        (!bad).then(|| SocketAddr::new(ip, port))
    }

    /// The guest's address from DHCPv6.
    fn lease6(&self) -> Option<Ipv6Addr> {
        let n = u32::from(self.port.ip).wrapping_sub(u32::from(self.lease.gateway) & !(u32::MAX >> self.lease.prefix));
        self.net6.map(|net| net.guest(n))
    }

    /// The guest uses an address, or is about to. Of several, others get to know
    /// the one that lasts longest.
    fn uses6(&mut self, ip: Ipv6Addr) {
        let Some(net) = self.net6.filter(|n| n.contains(&ip)) else { return };
        if self.is_us(ip.into()) {
            return;
        }
        let rank = |ip: Ipv6Addr| if Some(ip) == self.lease6() { 2 } else { u8::from(ip == net.made_up(self.guest_mac)) };
        let mut known = self.port.guest6.lock().unwrap();
        if known.is_none_or(|k| rank(ip) >= rank(k)) {
            *known = Some(ip);
        }
    }

    /// Tells the guest how to use IPv6.
    fn announce(&mut self) {
        if let Some(n) = &self.net6 {
            let f = wire::router_advert(OUR_MAC, n);
            self.push_frame(f);
        }
    }

    fn open(&mut self, key: Key, s: &wire::Seg) {
        let conn = match self.target(key.2, key.3) {
            Some(dst) if self.tcp.len() < MAX_TCP => connect_nb(dst).inspect(|(fd, _)| set_buffers(fd.as_raw_fd(), dst.ip())),
            _ => Err(io::ErrorKind::ConnectionRefused.into()),
        };
        let Ok((fd, in_progress)) = conn else {
            self.port.release(&(false, key), self.pair);
            self.refuse(key, s, 1);
            return;
        };
        let iss = self.next_isn();
        let mut c = Tcp::new(key, self.guest_mac, fd, State::Connecting, iss, self.now);
        c.widest = self.window;
        c.syn(s);
        match self.add_tcp(c) {
            Ok(tok) if !in_progress => self.connected(tok),
            Ok(_) => {}
            Err(_) => self.refuse(key, s, 1),
        }
    }

    fn connected(&mut self, tok: u64) {
        let c = self.tcp.get_mut(&tok).unwrap();
        c.state = State::SynAckSent;
        c.need = NEED_SYN;
        c.writable = true;
        c.readable = true;
        c.sent_at = self.now;
        mark(&mut self.work, tok, c);
    }

    /// Queues a reset in answer to a segment outside any connection.
    fn refuse(&mut self, key: Key, s: &wire::Seg, len: u32) {
        if s.flags & RST != 0 {
            return;
        }
        let (seq, ack, flags) = if s.flags & ACK != 0 { (s.ack, 0, RST) } else { (0, s.seq.wrapping_add(len), RST | ACK) };
        self.queue_reset(key, seq, ack, flags);
    }

    fn queue_reset(&mut self, key: Key, seq: u32, ack: u32, flags: u8) {
        let mut b = vec![0u8; ETH + wire::ip_len(&key.0) + TCP];
        let at = wire::eth_ip(&mut b, (self.guest_mac, OUR_MAC), key.2, key.0, wire::PROTO_TCP, TCP);
        let t = &mut b[at..];
        wire::tcp(t, key.3, key.1, seq, ack, flags, 0);
        let c = !wire::fold(wire::sum(wire::pseudo(key.2, key.0, wire::PROTO_TCP, TCP), t));
        t[16..18].copy_from_slice(&c.to_be_bytes());
        self.push_frame(b);
    }

    fn push_frame(&mut self, f: Vec<u8>) {
        if self.frames.len() < MAX_FRAMES {
            self.frames.push_back(f);
        }
    }

    /// Drops a connection and its descriptors, telling the guest if `reset`.
    fn abort(&mut self, tok: u64, reset: bool) {
        if let Some(c) = self.tcp.get(&tok) {
            c.linger_reset();
            if reset {
                let (key, seq, ack) = (c.key, c.snd_nxt, c.rcv_nxt);
                self.queue_reset(key, seq, ack, RST | ACK);
            }
        }
        self.remove(tok);
    }

    fn remove(&mut self, tok: u64) {
        self.settle(tok);
        let Some(mut c) = self.tcp.remove(&tok) else { return };
        if self.keys.get(&c.key) == Some(&tok) {
            self.keys.remove(&c.key);
            self.port.release(&(false, c.key), self.pair);
        }
        // Descriptors of unsent data go back with the next TX pass.
        for p in c.txq.drain(..) {
            if let Some(h) = p.head {
                self.orphans.push((h, 0));
            }
        }
    }

    // ---- guest -> host ----

    fn process_tx(&mut self, txq: &mut Queue) {
        let hold = usize::from(txq.st.size) / 2;
        let mut segs = std::mem::take(&mut self.segs);
        let mut done = Vec::new();
        for _ in 0..TX_BUDGET {
            segs.clear();
            let Some(head) = txq.pop(false, &mut segs) else { break };
            self.stats.tx_pkts += 1;
            if self.on_packet(&segs, head, self.held < hold) {
                self.held += 1;
            } else {
                self.quiet += u16::from(segs_len(&segs) <= HDRS + 40);
                done.push((head, 0));
            }
        }
        self.segs = segs;
        txq.publish(&done);
    }

    /// Handles one packet from the guest. Returns true if its buffers stay in
    /// use (allowed by `hold`); the descriptor is then given back later.
    fn on_packet(&mut self, segs: &[Seg], head: u16, hold: bool) -> bool {
        let total = segs_len(segs);
        // Enough for all headers, IP and TCP options included.
        let mut b = [0u8; VNET + ETH + 60 + 60];
        let n = total.min(b.len());
        if n < VNET + ETH + IP4 {
            return false;
        }
        segs_read(segs, 0, &mut b[..n]);
        let f = &b[VNET..n];
        let src: Mac = f[6..12].try_into().unwrap();
        if src != self.guest_mac {
            if src[0] & 1 != 0 || !self.net.learn(src, self.port.index) {
                if !std::mem::replace(&mut self.mac_warned, true) {
                    eprintln!("netd: guest {}: dropping packets from MAC address {src:02x?}, which is in use elsewhere", self.port.ip);
                }
                return false;
            }
            self.guest_mac = src;
            self.port.guest.lock().unwrap().0 = src;
            for (&tok, c) in &mut self.tcp {
                if c.state == State::SynSent && c.snd_nxt == c.snd_una {
                    c.need |= NEED_SYN;
                    mark(&mut self.work, tok, c);
                }
            }
        }
        let dst: Mac = f[..6].try_into().unwrap();
        if dst != OUR_MAC && dst[0] & 1 == 0 {
            let Some(port) = self.net.find(&dst).filter(|&p| p != self.port.index) else { return false };
            if !hold {
                self.stats.fwd_dropped += 1;
                return false;
            }
            self.fwd.push_back(Passing { port, head, segs: segs.to_vec(), since: self.now });
            return true;
        }
        if dst != OUR_MAC && !wire::is_dhcp(&f[..n - VNET]) {
            self.flood(segs);
        }
        if let Some(p) = frag::parse(wire::be16(f, 12), &f[ETH..]) {
            self.piece_in(&p, segs);
            return false;
        }
        let ip = match wire::be16(f, 12) {
            wire::ETHERTYPE_ARP => {
                if let Some(r) = wire::arp_reply(&f[ETH..], OUR_MAC, |ip| self.is_us(ip.into())) {
                    self.push_frame(r);
                }
                return false;
            }
            wire::ETHERTYPE_IP4 => wire::parse_ip4(&f[ETH..]).map(wire::Ip::any),
            wire::ETHERTYPE_IP6 if self.net6.is_some() => wire::parse_ip6(&f[ETH..]).map(wire::Ip::any),
            _ => return false,
        };
        let Some(ip) = ip else { return false };
        let l4 = VNET + ETH + ip.hlen;
        let l4_len = ip.total - ip.hlen;
        if l4 + l4_len > total || l4 > n {
            return false;
        }
        let h = &b[l4..n.min(l4 + l4_len)];
        match ip.proto {
            wire::PROTO_TCP => {
                let Some(s) = wire::parse_tcp(h) else { return false };
                let key = (ip.src, s.sport, ip.dst, s.dport);
                self.tcp_in(key, &s, segs, l4 + s.hlen, l4_len - s.hlen, hold.then_some(head))
            }
            wire::PROTO_UDP if h.len() >= UDP => {
                let len = usize::from(wire::be16(h, 4));
                if (UDP..=l4_len).contains(&len) && wire::be16(h, 2) != 0 {
                    let key = (ip.src, wire::be16(h, 0), ip.dst, wire::be16(h, 2));
                    self.udp_in(key, segs, l4 + UDP, len - UDP);
                }
                false
            }
            wire::PROTO_ICMP if ip.src.is_ipv4() && h.len() >= 8 => self.icmp_in(&ip, segs, l4, l4_len),
            wire::PROTO_ICMP6 if ip.src.is_ipv6() && h.len() >= 8 => self.icmp_in(&ip, segs, l4, l4_len),
            _ => false,
        }
    }

    /// Handles a packet once all its pieces are there.
    fn piece_in(&mut self, p: &frag::Piece, segs: &[Seg]) {
        let at = VNET + ETH + p.at;
        if at + p.len > segs_len(segs) || p.src.is_ipv6() && self.net6.is_none() {
            return;
        }
        let mut data = vec![0u8; p.len];
        segs_read(segs, at, &mut data);
        // Another worker may have got the others.
        let all = self.port.pieces.lock().unwrap().add(p, data, self.now);
        if let Some(f) = all.and_then(|d| frag::whole(p, &d, (OUR_MAC, self.guest_mac))) {
            let mut b = [&[0u8; VNET][..], &f].concat();
            self.on_packet(&[Seg { ptr: b.as_mut_ptr(), len: b.len() }], 0, false);
        }
    }

    /// Sends the guest an IP packet, in pieces if it is too large for it.
    fn push_ip(&mut self, frame: Vec<u8>) {
        // Without either, its buffers are for packets of the usual size.
        let large = self.has(vn::F_MRG_RXBUF) || self.has(vn::F_GUEST_TSO4);
        let mtu = if large { usize::from(MTU) } else { SMALL_MTU };
        if frame.len() - ETH <= mtu {
            return self.push_frame(frame);
        }
        self.ip_id = self.ip_id.wrapping_add(1);
        frag::split(frame, mtu, self.ip_id).into_iter().for_each(|f| self.push_frame(f));
    }

    /// Answers what is for us, and passes other pings on. The packet is done
    /// with then, so this returns false.
    fn icmp_in(&mut self, ip: &wire::Ip, segs: &[Seg], l4: usize, len: usize) -> bool {
        let mut p = vec![0u8; len];
        segs_read(segs, l4, &mut p);
        let macs = (self.guest_mac, OUR_MAC);
        if let IpAddr::V6(src) = ip.src {
            self.uses6(src);
        }
        match (p[0], ip.src) {
            (wire::ROUTER_SOLICITATION, IpAddr::V6(_)) => self.announce(),
            (wire::NEIGHBOR_SOLICITATION, IpAddr::V6(src)) => {
                // Without a source it asks whether an address is free for itself.
                if src.is_unspecified()
                    && let Some(ip) = p.get(8..24).and_then(|t| <[u8; 16]>::try_from(t).ok())
                {
                    self.uses6(ip.into());
                }
                if let Some(r) = wire::neighbor_advert(&p, (macs.0, src), OUR_MAC, |ip| self.is_us(ip.into())) {
                    self.push_frame(r);
                }
            }
            (kind, _) if kind != wire::echo(&ip.src).0 => {}
            _ if self.is_us(ip.dst) => {
                if let Some(r) = wire::echo_reply(macs, ip, &p) {
                    self.push_ip(r);
                }
            }
            _ => {
                let key = (ip.src, wire::be16(&p, 4), ip.dst, 0);
                if let Some(tok) = self.udp_flow(key, segs)
                    && let Sock::Ping(s, id) = &self.udp[&tok].sock
                {
                    p[4..6].copy_from_slice(&id.to_be_bytes());
                    wire::icmp_checksum(&mut p, 0);
                    let _ = s.send(&p);
                }
            }
        }
        false
    }

    // ---- guest -> guest ----

    /// Copies a broadcast to all other guests that have room for it.
    fn flood(&mut self, segs: &[Seg]) {
        for p in self.net.others(self.port.index) {
            let _ = self.with_port(&p, |s, q, features, _| {
                if s.deliver(q, features, segs) == Some(true) {
                    q.signal();
                }
            });
        }
    }

    /// Runs `f` on an RX queue of another port; None while it has none. Each
    /// worker keeps to one queue, so packets stay in order.
    fn with_port<T>(&mut self, p: &Port, f: impl FnOnce(&mut Self, &mut Queue, u64, &Pair) -> T) -> Option<T> {
        for i in [self.pair, 0] {
            let pair = &p.pairs[i];
            let side = &mut *pair.rx.lock().unwrap();
            let (Some(mem), Some(vring)) = (&side.mem, &side.vring) else { continue };
            if i > 0 && !vring.lock().unwrap().in_use(mem) {
                continue;
            }
            let mut q = Queue::new(vring, mem, &mut side.signalled);
            return q.ready().then(|| f(self, &mut q, side.features, pair));
        }
        None
    }

    /// Copies one packet into another guest's RX buffers. Returns whether it
    /// was delivered, or None if it has to wait for buffers.
    fn deliver(&mut self, q: &mut Queue, features: u64, src: &[Seg]) -> Option<bool> {
        let has = |f: u32| features & (1 << f) != 0;
        let merge = has(vn::F_MRG_RXBUF);
        let len = segs_len(src);
        let mut h = [0u8; VNET];
        segs_read(src, 0, &mut h);
        let start = q.st.next_avail;
        let (mut segs, mut chains) = (Vec::with_capacity(24), Vec::with_capacity(24));
        let got = q.take(len, merge, &mut segs, &mut chains);
        let fits = got >= len;
        if !fits && (merge || chains.is_empty()) {
            q.st.next_avail = start;
            return None;
        }
        let csum = h[0] & vn::HDR_F_NEEDS_CSUM != 0;
        // Linux guests take everything the sender may produce; a receiver
        // that does not is only given what it can digest.
        // Checksums can be completed on the way, as sockets carry no metadata.
        let (from, at) = (VNET + usize::from(u16::from_le_bytes([h[6], h[7]])), usize::from(u16::from_le_bytes([h[8], h[9]])));
        let complete = csum && h[1] == 0 && !has(vn::F_GUEST_CSUM);
        let gso = match h[1] {
            0 => true,
            vn::HDR_GSO_TCPV4 => has(vn::F_GUEST_TSO4),
            vn::HDR_GSO_TCPV6 => has(vn::F_GUEST_TSO6),
            _ => false,
        };
        let digestible = if complete { from + at + 2 <= len } else { gso && (!csum || has(vn::F_GUEST_CSUM)) };
        if !fits || !digestible {
            q.st.next_avail = start;
            self.stats.fwd_dropped += 1;
            return Some(false);
        }
        h[10..12].copy_from_slice(&(chains.len() as u16).to_le_bytes());
        segs_copy(src, &segs, len);
        if complete {
            // The field holds the sum of the pseudo header. For UDP, zero
            // would mean that there is none.
            let sum = !wire::fold(wire::segs_sum(&segs, from, len - from));
            segs_write(&segs, from + at, &(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
            h[..10].fill(0);
        }
        segs_write(&segs, 0, &h);
        q.publish(&fill(&chains, len));
        self.stats.fwd_pkts += 1;
        self.stats.fwd_bytes += len as u64;
        Some(true)
    }

    /// Moves waiting packets to the other guests. With `idle`, asks for a
    /// wakeup where buffers are missing; returns true if some have appeared.
    fn forward(&mut self, txq: &mut Queue, idle: bool) -> bool {
        if self.fwd.is_empty() {
            return false;
        }
        let net = self.net.clone();
        let mut waiting = VecDeque::new();
        let mut done = Vec::new();
        let mut more = false;
        while let Some(first) = self.fwd.front() {
            let index = first.port;
            let (mut batch, rest): (VecDeque<_>, VecDeque<_>) = self.fwd.drain(..).partition(|f| f.port == index);
            self.fwd = rest;
            let ready = net.port(index).and_then(|port| self.with_port(&port, |s, q, features, pair| {
                let mut bytes = 0;
                while let Some(f) = batch.front() {
                    if s.deliver(q, features, &f.segs).is_none() {
                        if idle {
                            s.stats.fwd_waits += 1;
                            pair.wait(&s.waker);
                            more |= q.arm_dry();
                        }
                        break;
                    }
                    bytes += segs_len(&f.segs);
                    done.push((f.head, 0));
                    batch.pop_front();
                    if bytes >= FORWARD_BATCH {
                        // Both guests can go on while the rest is copied.
                        bytes = 0;
                        q.signal();
                        s.held -= done.len();
                        txq.publish(&done);
                        done.clear();
                    }
                }
                q.signal();
            }));
            if ready.is_none() {
                self.stats.fwd_dropped += batch.len() as u64;
                done.extend(batch.drain(..).map(|f| (f.head, 0)));
            }
            if !batch.is_empty() {
                let now = self.now;
                batch.retain(|f| {
                    let keep = now.saturating_duration_since(f.since) < FORWARD_WAIT;
                    if !keep {
                        self.stats.fwd_dropped += 1;
                        done.push((f.head, 0));
                    }
                    keep
                });
                waiting.extend(batch);
            }
        }
        self.fwd = waiting;
        self.fwd_at = Some(self.now);
        self.held -= done.len();
        txq.publish(&done);
        if txq.signal() {
            self.stats.tx_irqs += 1;
        }
        more
    }

    // ---- other workers of this guest ----

    /// Finds the flow of a packet, passing the packet on if another worker is
    /// in charge (Err: whether `head` stays in use). With `claim`, a flow that
    /// nobody has is now ours.
    fn lookup(&mut self, udp: bool, key: Key, segs: &[Seg], claim: bool, head: Option<u16>) -> Result<Option<u64>, bool> {
        let get = |s: &Self| if udp { &s.udp_keys } else { &s.keys }.get(&key).copied();
        if let Some(tok) = get(self) {
            return Ok(Some(tok));
        }
        match self.port.owner(&(udp, key), self.pair, claim) {
            None => Ok(None),
            Some(p) if p == self.pair => {
                // On its way here.
                for m in self.me().inbox.take_flows() {
                    self.adopt(m);
                }
                Ok(get(self))
            }
            Some(p) => {
                let lent = head.filter(|_| segs_len(segs) >= LEND_MIN).zip(self.mem.clone());
                let held = lent.is_some();
                let data = if let Some(mut l) = self.loan.take() {
                    l.segs = segs.to_vec();
                    Data::Loan(l)
                } else if let Some((head, mem)) = lent {
                    let term = self.me().inbox.term();
                    self.stats.lent += 1;
                    Data::Loan(Box::new(Loan { segs: segs.to_vec(), head, port: self.port.clone(), pair: self.pair, term, _mem: mem }))
                } else {
                    let mut d = vec![0u8; segs_len(segs)].into_boxed_slice();
                    segs_read(segs, 0, &mut d);
                    Data::Copy(d)
                };
                self.stats.relayed += 1;
                self.fwd_at = Some(self.now);
                self.port.pairs[p].inbox.send(Msg::Packet { from: self.pair, data });
                Err(held)
            }
        }
    }

    /// Handles what other workers have sent.
    fn receive(&mut self) {
        // Flows first: one that has left and come back follows packets for it.
        let (msgs, returned) = self.me().inbox.take();
        self.orphans.extend(returned.into_iter().map(|h| (h, 0)));
        let (packets, flows): (VecDeque<_>, VecDeque<_>) = msgs.into_iter().partition(|m| matches!(m, Msg::Packet { .. }));
        flows.into_iter().for_each(|m| self.adopt(m));
        for m in packets {
            let Msg::Packet { from, data } = m else { unreachable!("only packets are left") };
            self.stats.tx_pkts += 1;
            self.from = Some(from);
            match data {
                Data::Copy(mut d) => {
                    self.on_packet(&[Seg { ptr: d.as_mut_ptr(), len: d.len() }], 0, false);
                }
                Data::Loan(mut l) => {
                    let segs = std::mem::take(&mut l.segs);
                    self.loan = Some(l);
                    self.on_packet(&segs, 0, false);
                    self.loan = None;
                }
            }
            self.from = None;
            if let Some(tok) = self.moving.take() {
                self.migrate(tok, from);
            }
        }
    }

    fn adopt(&mut self, m: Msg) {
        self.stats.moved += 1;
        match m {
            Msg::Tcp(c) => match self.add_tcp(*c) {
                Ok(tok) => self.mark(tok),
                Err(e) => eprintln!("netd: watching a socket: {e}"),
            },
            Msg::Udp(u) => {
                self.add_udp(u);
            }
            Msg::Packet { .. } => unreachable!("not a flow"),
        }
    }

    /// Hands a flow to another worker.
    fn migrate(&mut self, tok: u64, to: usize) {
        self.settle(tok);
        let poller = self.poller.clone();
        let forget = |fd: RawFd| poller.remove(fd);
        if let Some(u) = self.udp.remove(&tok) {
            if let Some(s) = u.sock.own() {
                forget(s.as_raw_fd());
            }
            self.udp_keys.remove(&u.key);
            self.port.hand_over((true, u.key), to, Msg::Udp(Udp { foreign: 0, ..u }));
        } else if let Some(mut c) = self.tcp.remove(&tok) {
            forget(c.fd.as_raw_fd());
            self.keys.remove(&c.key);
            // The descriptors belong to this worker's queue.
            c.unhold(&mut self.orphans);
            c.queued = false;
            c.later = false;
            c.foreign = 0;
            c.settled_at = self.now;
            self.port.hand_over((false, c.key), to, Msg::Tcp(Box::new(c)));
        }
    }

    fn tcp_in(&mut self, key: Key, s: &wire::Seg, segs: &[Seg], mut off: usize, mut len: usize, head: Option<u16>) -> bool {
        let fin = s.flags & FIN != 0;
        let opening = s.flags & (SYN | ACK | RST) == SYN;
        let found = match self.lookup(false, key, segs, opening, head) {
            Ok(f) => f,
            Err(held) => return held,
        };
        let Some(tok) = found else {
            if opening {
                match key.0 {
                    IpAddr::V4(ip) => self.port.guest.lock().unwrap().1 = ip,
                    IpAddr::V6(ip) => self.uses6(ip),
                }
                self.open(key, s);
            } else {
                self.refuse(key, s, len as u32 + u32::from(fin));
            }
            return false;
        };
        if s.flags & RST != 0 {
            self.abort(tok, false);
            return false;
        }
        let now = self.now;
        let c = self.tcp.get_mut(&tok).unwrap();
        match (s.flags & (SYN | ACK), c.state) {
            (SYN, State::SynSent) => return false,
            (SYN, _) if s.seq == c.irs => {
                // A repeated SYN: ours may have been lost.
                if c.state == State::SynAckSent {
                    c.need |= NEED_SYN;
                    mark(&mut self.work, tok, c);
                }
                return false;
            }
            (SYN, _) => {
                // The guest forgot the old connection and reuses its port.
                self.abort(tok, false);
                self.open(key, s);
                return false;
            }
            (0, _) | (_, State::Connecting) => return false,
            (f, State::SynSent) => {
                if c.snd_nxt == c.snd_una {
                    return false;
                }
                if s.ack != c.snd_nxt {
                    // The guest still has a connection of an earlier netd.
                    // Once that is reset, the repeated SYN gets through.
                    self.refuse(key, s, len as u32 + u32::from(fin));
                    return false;
                }
                if f & SYN == 0 {
                    return false;
                }
                c.syn(s);
                c.snd_una = s.ack;
                c.state = State::Open;
                if let Some(o) = c.opened.take() {
                    let _ = o.try_send(());
                }
                c.readable = true;
                c.writable = true;
                c.need = NEED_ACK;
                c.rto = RTO;
                mark(&mut self.work, tok, c);
                return false;
            }
            (f, _) if f & SYN != 0 => {
                c.need |= NEED_ACK;
                mark(&mut self.work, tok, c);
                return false;
            }
            _ => {}
        }
        if self.from.is_none() {
            c.foreign = c.foreign.saturating_sub(u32::from(len > 0));
        } else {
            c.mixed = true;
            c.foreign += u32::from(len > 0);
            if c.foreign >= MOVE_AFTER {
                // The guest tends to run all senders on the CPU that gets the
                // interrupts; following all of them would leave it that way.
                let load = |p: usize| self.port.pairs[p].load.load(Ordering::Relaxed);
                if !c.busy || self.from.is_some_and(|p| load(p) < load(self.pair)) {
                    self.moving = Some(tok);
                }
                c.foreign = 0;
            }
        }
        if c.on_ack(s, len, now) {
            self.stats.refused += 1;
            if self.no_reserve {
                c.reserve = 0;
            }
        }
        mark(&mut self.work, tok, c);
        if len == 0 && !fin {
            // Keepalives sit just below the window and want an answer.
            if s.seq != c.rcv_nxt {
                c.need |= NEED_ACK;
            }
            return false;
        }
        let behind = c.rcv_nxt.wrapping_sub(s.seq);
        if behind > 1 << 30 || c.guest_fin {
            // Beyond a gap, or after the FIN. Either the guest dropped a packet
            // itself, or that one is still on its way through another queue.
            // Duplicate acknowledgments would make the guest slow down.
            let kept = c.mixed && !c.guest_fin && {
                let mut d = vec![0u8; len];
                segs_read(segs, off, &mut d);
                c.keep_ahead(s.seq, d, fin, now)
            };
            if !kept {
                c.need |= NEED_ACK;
            }
            return false;
        }
        let old = behind as usize;
        if old >= len + usize::from(fin) {
            c.need |= NEED_ACK;
            return false;
        }
        let old = old.min(len);
        off += old;
        len -= old;
        if c.txq_bytes + len > 2 * c.widest as usize {
            c.need |= NEED_ACK;
            return false;
        }
        let mut held = false;
        if len > 0 {
            let loan = if c.slow { None } else { self.loan.take() };
            if loan.is_some() || (head.is_some() && !c.slow) {
                segs_range(segs, off, len, |ptr, len| c.txq.push_back(Piece { ptr, len, head: None, loan: None, own: None }));
                let last = c.txq.back_mut().unwrap();
                held = head.is_some();
                (last.head, last.loan) = (head, loan);
            } else {
                let mut d = vec![0u8; len];
                segs_read(segs, off, &mut d);
                c.txq.push_back(Piece::copied(d));
                self.stats.tx_copied += 1;
            }
            c.txq_bytes += len;
            c.rcv_nxt = c.rcv_nxt.wrapping_add(len as u32);
        }
        if fin || c.catch_up(now) {
            c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
            c.guest_fin = true;
            c.need |= NEED_ACK;
        }
        held
    }

    // ---- UDP ----

    fn udp_in(&mut self, key: Key, whole: &[Seg], off: usize, len: usize) {
        if key.3 == 67 {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            if let Some(r) = wire::dhcp_reply(&q, OUR_MAC, &self.lease) {
                self.port.guest.lock().unwrap().1 = self.lease.guest;
                self.push_frame(r);
            }
            return;
        }
        if let (wire::DHCP6, IpAddr::V6(from)) = (key.3, key.0) {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            if let (Some(ip), Some(n)) = (self.lease6(), self.net6)
                && let Some((r, bound)) = wire::dhcp6_reply(&q, (self.guest_mac, from), OUR_MAC, ip, n.dns)
            {
                if bound {
                    self.uses6(ip);
                }
                self.push_frame(r);
            }
            return;
        }
        if key.3 == 53 && self.is_dns(key.2) && len <= 512 && !self.names.read().unwrap().is_empty() {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            if let Some(r) = wire::dns_reply(&q, |name| self.names.read().unwrap().get(name).copied()) {
                self.push_frame(wire::udp_frame((self.guest_mac, OUR_MAC), (key.2, key.3), (key.0, key.1), &r));
                return;
            }
        }
        let Some(tok) = self.udp_flow(key, whole) else { return };
        // Errors (full socket, earlier ICMP error) lose the datagram, as a
        // network would.
        match &self.udp[&tok].sock {
            Sock::Udp(s) => {
                self.iov.clear();
                segs_iov(whole, off, len, &mut self.iov);
                unsafe { libc::writev(s.as_raw_fd(), self.iov.as_ptr(), self.iov.len().min(1024) as i32) };
            }
            Sock::Peer { forward, addr, .. } => {
                if let Some(f) = forward.upgrade()
                    && let Listener::Udp(s) = &f.listener
                {
                    let mut d = vec![0u8; len];
                    segs_read(whole, off, &mut d);
                    let _ = s.send_to(&d, addr);
                }
            }
            Sock::Ping(..) => {}
        }
    }

    /// The flow of a datagram from the guest, opened if it is new. None if it
    /// leads nowhere, or was passed on to another worker.
    fn udp_flow(&mut self, key: Key, whole: &[Seg]) -> Option<u64> {
        let found = self.lookup(true, key, whole, true, None).ok()?;
        let Some(tok) = found.or_else(|| self.open_udp(key)) else {
            self.port.release(&(true, key), self.pair);
            return None;
        };
        let u = self.udp.get_mut(&tok).unwrap();
        u.foreign = if self.from.is_some() { u.foreign + 1 } else { u.foreign.saturating_sub(1) };
        // One worker reads for all who use a forward.
        if u.foreign >= MOVE_AFTER && u.sock.own().is_some() {
            self.moving = Some(tok);
        }
        u.used = self.now;
        Some(tok)
    }

    fn open_udp(&mut self, key: Key) -> Option<u64> {
        let dst = self.target(key.2, key.3)?;
        let sock = if key.3 == 0 {
            Sock::Ping(os::ping_socket(dst).ok()?, self.next_tok as u16)
        } else {
            let any: SocketAddr = if dst.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
            Sock::Udp(UdpSocket::bind(any).and_then(|s| s.connect(dst).and_then(|()| s.set_nonblocking(true)).map(|()| s)).inspect(os::large_datagrams).ok()?)
        };
        self.add_udp(Udp { key, mac: self.guest_mac, sock, used: self.now, foreign: 0 })
    }

    /// Passes on what has come for a forwarded port.
    fn udp_forward(&mut self, f: &Arc<Forward>, s: &UdpSocket) {
        let mut junk = std::mem::take(&mut self.junk);
        junk.resize(junk.len().max(65536), 0);
        for _ in 0..32 {
            let (n, addr) = match s.recv_from(&mut junk) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                // Of an earlier datagram to someone who has left.
                Err(_) => continue,
            };
            let (mac, ip) = *self.port.guest.lock().unwrap();
            if mac == UNKNOWN {
                // Lost, as with a real network, but the next one gets there.
                let ask = match self.net6 {
                    Some(n) if f.to.ip6 => wire::ping_all(OUR_MAC, n.gateway),
                    _ => wire::arp_request((OUR_MAC, self.lease.gateway), ip),
                };
                self.push_frame(ask);
                continue;
            }
            let tok = self.peers.get(&(f.id, addr)).copied().or_else(|| {
                let key = self.key_from_outside(true, f.to, self.pair)?;
                self.add_udp(Udp { key, mac, sock: Sock::Peer { forward: Arc::downgrade(f), id: f.id, addr }, used: self.now, foreign: 0 })
            });
            if let Some(u) = tok.and_then(|t| self.udp.get_mut(&t)) {
                (u.used, u.mac) = (self.now, mac);
                let f = to_guest(u, &junk[..n]);
                self.push_ip(f);
            }
        }
        self.junk = junk;
    }

    fn add_udp(&mut self, u: Udp) -> Option<u64> {
        if self.udp.len() >= MAX_UDP {
            let oldest = self.udp.iter().min_by_key(|(_, u)| u.used).map(|(&t, _)| t)?;
            self.close_udp(oldest);
        }
        let tok = UDP_BIT | self.next_tok;
        self.next_tok += 1;
        match &u.sock {
            Sock::Peer { id, addr, .. } => drop(self.peers.insert((*id, *addr), tok)),
            Sock::Udp(s) | Sock::Ping(s, _) => {
                if self.poller.add(s.as_raw_fd(), Watch::Read, tok).is_err() {
                    self.port.release(&(true, u.key), self.pair);
                    return None;
                }
            }
        }
        self.udp_keys.insert(u.key, tok);
        self.udp.insert(tok, u);
        Some(tok)
    }

    fn close_udp(&mut self, tok: u64) {
        if let Some(u) = self.udp.remove(&tok) {
            self.udp_keys.remove(&u.key);
            if let Sock::Peer { id, addr, .. } = u.sock {
                self.peers.remove(&(id, addr));
            }
            self.port.release(&(true, u.key), self.pair);
        }
    }

    fn udp_readable(&mut self, tok: u64) {
        self.junk.resize(self.junk.len().max(65536), 0);
        for _ in 0..32 {
            let Some(u) = self.udp.get_mut(&tok) else { return };
            u.used = self.now;
            // An error is consumed by reading it; the flow stays usable.
            let f = match &u.sock {
                Sock::Udp(s) => {
                    let Ok(n) = s.recv(&mut self.junk) else { break };
                    to_guest(u, &self.junk[..n])
                }
                Sock::Ping(s, id) => {
                    let Ok(n) = s.recv(&mut self.junk) else { break };
                    let Some(p) = os::ping_reply(&mut self.junk[..n], u.key.0.is_ipv4(), *id) else { continue };
                    if p[0] != wire::echo(&u.key.0).1 {
                        continue;
                    }
                    p[4..6].copy_from_slice(&u.key.1.to_be_bytes());
                    wire::icmp_frame((u.mac, OUR_MAC), u.key.2, u.key.0, p)
                }
                Sock::Peer { .. } => return,
            };
            self.push_ip(f);
        }
    }

    // ---- connection service ----

    /// Services all marked connections. With `idle`, asks for kicks if RX
    /// buffers are missing and returns true if some have appeared since.
    /// Interrupts the guest for completed packets. It does not wait for those
    /// of acknowledgments, so they are collected.
    fn signal_tx(&mut self, txq: &mut Queue, idle: bool) {
        if !txq.ready() {
            return;
        }
        let done = txq.unsignalled();
        if !idle && done == Some(self.quiet) && self.quiet < self.max_quiet {
            return;
        }
        self.quiet = 0;
        if txq.signal() {
            self.stats.tx_irqs += 1;
        }
    }

    fn service_all(&mut self, rx: &Mutex<Vring>, txq: &mut Queue, idle: bool) -> bool {
        let nothing = self.work.is_empty() && self.starved.is_empty() && self.frames.is_empty() && self.orphans.is_empty();
        if nothing {
            self.signal_tx(txq, idle);
            return false;
        }
        let port = self.port.clone();
        let mut side = port.pairs[self.pair].rx.lock().unwrap();
        let rxq = &mut Queue::new(rx, txq.mem, &mut side.signalled);
        if rxq.ready() {
            self.requeue_starved();
        }
        let mut done = std::mem::take(&mut self.orphans);
        let work = std::mem::take(&mut self.work);
        for (i, &tok) in work.iter().enumerate() {
            if i + 1 < work.len() {
                self.reap(false);
                self.offload(&work[i + 1..]);
            }
            self.service(tok, rxq, &mut done, idle);
            // Give the guest its packets while the next ones are copied.
            if !self.late_irq && rxq.signal() {
                self.stats.rx_irqs += 1;
            }
            if !done.is_empty() {
                self.held -= done.len();
                txq.publish(&done);
                done.clear();
            }
        }
        if !self.orphans.is_empty() {
            self.held -= self.orphans.len();
            txq.publish(&self.orphans);
            self.orphans.clear();
        }
        if !done.is_empty() {
            self.held -= done.len();
            txq.publish(&done);
        }
        if rxq.ready() {
            let merge = self.has(vn::F_MRG_RXBUF);
            while let Some(f) = self.frames.front() {
                if !rxq.send_frame(f, merge) {
                    break;
                }
                self.stats.rx_pkts += 1;
                self.frames.pop_front();
            }
            if rxq.signal() {
                self.stats.rx_irqs += 1;
            }
        }
        self.signal_tx(txq, idle);
        if idle && rxq.ready() && !(self.starved.is_empty() && self.frames.is_empty()) {
            self.stats.rx_starved += 1;
            return rxq.arm_dry();
        }
        false
    }

    /// Has other threads write for connections that would wait for their turn.
    fn offload(&mut self, waiting: &[u64]) {
        for i in 0..self.max_writers {
            if self.writers.get(i).is_some_and(Writer::busy) {
                continue;
            }
            // From the back: the front is next in line here.
            let ready = |c: &Tcp| c.writable && !c.writing && c.txq_bytes >= self.offload && c.state != State::Connecting;
            let Some(&tok) = waiting.iter().rev().find(|t| self.tcp.get(t).is_some_and(ready)) else { return };
            if i == self.writers.len() {
                match Writer::new(self.lent) {
                    Ok(w) => self.writers.push(w),
                    Err(e) => {
                        eprintln!("netd: vhost-user-net: writer thread: {e}");
                        self.max_writers = i;
                        return;
                    }
                }
            }
            let c = self.tcp.get_mut(&tok).unwrap();
            c.writing = true;
            c.drained = false;
            // SAFETY: the pieces and the socket stay until `reap` has seen the
            // result; see `settle` and `release_held`.
            unsafe { self.writers[i].start(tok, c.fd.as_raw_fd(), |iov| c.gather(self.tx_batch, iov)) };
            self.stats.tx_offloaded += 1;
        }
    }

    /// Takes the results of other threads' writes. Returns true if some are
    /// still at work.
    fn reap(&mut self, wait: bool) -> bool {
        let mut failed = Vec::new();
        for w in &mut self.writers {
            let Some((tok, want, res)) = w.finished(wait) else { continue };
            let c = self.tcp.get_mut(&tok).expect("connection outlives its writes");
            c.writing = false;
            let done = c.written(want, res, &mut self.orphans, &mut self.stats);
            // The event may be newer than the write that filled the socket,
            // and there will not be another.
            c.writable |= c.drained;
            if done.is_err() {
                failed.push(tok);
            } else {
                mark(&mut self.work, tok, c);
            }
        }
        for tok in failed {
            self.abort(tok, true);
        }
        self.writers.iter().any(Writer::busy)
    }

    /// Waits until no other thread uses the connection.
    fn settle(&mut self, tok: u64) {
        if self.tcp.get(&tok).is_some_and(|c| c.writing) {
            self.reap(true);
        }
    }

    fn service(&mut self, tok: u64, rxq: &mut Queue, done: &mut Vec<(u16, u32)>, idle: bool) {
        let Some(c) = self.tcp.get_mut(&tok) else { return };
        c.queued = false;
        if c.state == State::Connecting {
            return;
        }
        if c.state != State::SynSent
            && c.flush(self.tx_batch, &mut self.iov, done, &mut self.stats).and_then(|()| c.sync_socket(idle, self.peek_off, self.discard, &mut self.junk, &mut self.spare)).is_err()
        {
            self.abort(tok, true);
            return;
        }
        if !rxq.ready() {
            self.starved.push(tok);
            return;
        }
        match self.send(tok, rxq, idle) {
            Ok(true) => {}
            Ok(false) => self.starved.push(tok),
            Err(_) => self.abort(tok, true),
        }
        let Some(c) = self.tcp.get_mut(&tok) else { return };
        if c.fin_acked && c.wr_shut && c.acked == c.rcv_nxt {
            // Closing a socket with unread data would reset the peer.
            let _ = c.sync_socket(true, self.peek_off, 0, &mut self.junk, &mut self.spare);
            self.remove(tok);
        } else if !c.later && (c.acked != c.rcv_nxt || c.discard > 0) {
            c.later = true;
            self.later.push(tok);
        }
    }

    /// Sends whatever the connection has for the guest; false when out of RX
    /// buffers.
    fn send(&mut self, tok: u64, rxq: &mut Queue, idle: bool) -> io::Result<bool> {
        let c = self.tcp.get_mut(&tok).unwrap();
        if c.need & NEED_SYN != 0 {
            let first = c.state == State::SynSent;
            let scale = (first || c.our_scale > 0).then_some(WSCALE);
            let opts = wire::syn_options(our_mss(&c.key), scale);
            let flags = if first { SYN } else { SYN | ACK };
            let seq = c.snd_una;
            if first {
                let (mac, ip) = *self.port.guest.lock().unwrap();
                c.mac = mac; // the guest may have shown up since
                if c.mac == UNKNOWN {
                    // It may have been there before netd, and have nothing to
                    // say. It would ignore a packet for an address not its own.
                    c.need &= !NEED_SYN;
                    let ask = wire::arp_request((OUR_MAC, self.lease.gateway), ip);
                    self.push_frame(ask);
                    return Ok(true);
                }
            }
            if !self.send_ctl(tok, rxq, seq, flags, &opts) {
                return Ok(false);
            }
            let c = self.tcp.get_mut(&tok).unwrap();
            c.need &= !NEED_SYN;
            c.snd_nxt = seq.wrapping_add(1);
            c.snd_max = c.snd_nxt;
        }
        if self.tcp[&tok].state == State::Open && !self.send_data(tok, rxq)? {
            return Ok(false);
        }
        let c = self.tcp.get_mut(&tok).unwrap();
        if c.state != State::Open && c.need & NEED_ACK == 0 {
            return Ok(true);
        }
        if c.state == State::Open && c.eof && !c.fin_sent && !c.fin_acked {
            let seq = c.snd_nxt;
            if !self.send_ctl(tok, rxq, seq, FIN | ACK, &[]) {
                return Ok(false);
            }
            let now = self.now;
            let c = self.tcp.get_mut(&tok).unwrap();
            if c.snd_una == c.snd_max {
                c.sent_at = now;
            }
            c.fin_sent = true;
            c.fin_seq = Some(seq);
            c.snd_nxt = seq.wrapping_add(1);
            c.snd_max = c.snd_nxt;
        }
        let c = &self.tcp[&tok];
        let unacked = c.rcv_nxt.wrapping_sub(c.acked) as usize;
        let left = c.right.wrapping_sub(c.rcv_nxt);
        // The window on the SYN is small, but the first acknowledgment is soon
        // enough to open it.
        let started = c.rcv_nxt != c.irs.wrapping_add(1);
        let max = c.max_window();
        let reopened = started && left < max / 2 && c.window() >= left + max / 4;
        if c.need & (NEED_ACK | NEED_PROBE) != 0 || unacked >= self.ack_bytes.max(2 * c.mss) || (idle && unacked > 0) || reopened {
            let seq = if c.need & NEED_PROBE != 0 { c.snd_una.wrapping_sub(1) } else { c.snd_nxt };
            if !self.send_ctl(tok, rxq, seq, ACK, &[]) {
                return Ok(false);
            }
            self.stats.rx_acks += 1;
            self.tcp.get_mut(&tok).unwrap().need &= !(NEED_ACK | NEED_PROBE);
        }
        Ok(true)
    }

    /// Sends a TCP packet without payload.
    fn send_ctl(&mut self, tok: u64, rxq: &mut Queue, seq: u32, flags: u8, opts: &[u8]) -> bool {
        let start = rxq.st.next_avail;
        let (mut segs, mut chains) = (Vec::new(), Vec::new());
        let need = hdrs(&self.tcp[&tok].key) + opts.len();
        if rxq.take(need, self.has(vn::F_MRG_RXBUF), &mut segs, &mut chains) < need {
            rxq.st.next_avail = start;
            return false;
        }
        self.write_headers(tok, &segs, opts, &Out { seq, flags, payload: 0, gso: 0, bufs: chains.len() });
        rxq.publish(&fill(&chains, need));
        self.stats.rx_pkts += 1;
        true
    }

    /// Fills in all headers of a packet whose payload is already in place.
    fn write_headers(&mut self, tok: u64, segs: &[Seg], opts: &[u8], o: &Out) {
        let partial = self.has(vn::F_GUEST_CSUM);
        let c = self.tcp.get_mut(&tok).unwrap();
        let (src, dst) = (c.key.2, c.key.0);
        let l4_len = TCP + opts.len() + o.payload;
        let mut b = [0u8; HDRS - IP4 + IP6 + 16];
        let hlen = hdrs(&c.key) + opts.len();
        if partial {
            b[0] = vn::HDR_F_NEEDS_CSUM;
            b[6..8].copy_from_slice(&((ETH + wire::ip_len(&src)) as u16).to_le_bytes());
            b[8..10].copy_from_slice(&16u16.to_le_bytes());
        }
        if o.gso > 0 {
            b[1] = if src.is_ipv4() { vn::HDR_GSO_TCPV4 } else { vn::HDR_GSO_TCPV6 };
            b[2..4].copy_from_slice(&((hlen - VNET) as u16).to_le_bytes());
            b[4..6].copy_from_slice(&(o.gso as u16).to_le_bytes());
        }
        b[10..12].copy_from_slice(&(o.bufs as u16).to_le_bytes());
        let p = &mut b[VNET..];
        let at = wire::eth_ip(p, (c.mac, OUR_MAC), src, dst, wire::PROTO_TCP, l4_len);
        let t = &mut p[at..];
        let syn = o.flags & SYN != 0;
        let scale = if syn { 0 } else { c.our_scale };
        // Rounded up: rounding down would take back part of the offered window.
        let wnd = (c.window().div_ceil(1 << scale)).min(65535);
        let ack = if o.flags & ACK != 0 { c.rcv_nxt } else { 0 };
        wire::tcp(t, c.key.3, c.key.1, o.seq, ack, o.flags, wnd as u16);
        t[12] = (((TCP + opts.len()) / 4) as u8) << 4;
        t[TCP..TCP + opts.len()].copy_from_slice(opts);
        if o.flags & ACK != 0 {
            c.acked = c.rcv_nxt;
            c.right = c.rcv_nxt.wrapping_add(wnd << scale);
        }
        let mut sum = wire::pseudo(src, dst, wire::PROTO_TCP, l4_len);
        if !partial {
            sum = segs_sum(segs, hlen, o.payload, wire::sum(sum, &t[..TCP + opts.len()]));
        }
        let csum = if partial { wire::fold(sum) } else { !wire::fold(sum) };
        t[16..18].copy_from_slice(&csum.to_be_bytes());
        segs_write(segs, 0, &b[..hlen]);
    }

    /// Moves one batch of payload from the host socket into the guest's RX
    /// buffers; false when out of buffers.
    fn send_data(&mut self, tok: u64, rxq: &mut Queue) -> io::Result<bool> {
        let merge = self.has(vn::F_MRG_RXBUF);
        let (tso4, tso6) = (self.has(vn::F_GUEST_TSO4), self.has(vn::F_GUEST_TSO6));
        let csum = self.has(vn::F_GUEST_CSUM);
        let c = self.tcp.get_mut(&tok).unwrap();
        let tso = csum && if c.key.0.is_ipv4() { tso4 } else { tso6 };
        let hdrs = hdrs(&c.key);
        if !c.readable && c.unsent() == 0 || c.eof || c.fin_acked {
            return Ok(true);
        }
        let inflight = c.inflight() as usize;
        let mss = c.mss;
        let packet = if tso { (65535 - wire::ip_len(&c.key.0) - TCP) / mss * mss } else { mss };
        let wnd = c.snd_wnd as usize;
        // The reserve never holds back the only packet: a guest short of memory
        // shrinks its window below it, and would have no reason to report.
        let least = if inflight == 0 { packet.min(wnd) } else { 0 };
        let room = wnd.saturating_sub(c.reserve as usize).min(self.max_inflight).saturating_sub(inflight).max(least);
        if room == 0 || (room < mss && inflight > 0) {
            self.stats.window_full += 1;
            return Ok(true); // the next acknowledgment brings it back
        }
        // Not all of a small window at once: the guest would only begin when
        // everything is there, and we would then wait for it. As it sizes the
        // window by its speed, that would stay so.
        let mut want = room.min(self.rx_batch);
        if wnd >= 4 * packet {
            want = want.min((wnd / 4).next_multiple_of(packet));
        }
        if c.recover.is_some() {
            want = want.min(c.burst.saturating_mul(packet).saturating_sub(inflight));
            if want == 0 {
                return Ok(true);
            }
        }

        let mut segs = std::mem::take(&mut self.segs);
        let mut iov = std::mem::take(&mut self.iov);
        segs.clear();
        iov.clear();
        // Sent before, and lost.
        let at = c.discard + inflight;
        let again = c.unsent();
        if again > 0 {
            want = want.min(again);
        }

        // Lay out packets over the available buffers, then fill them all with
        // one call.
        let start = rxq.st.next_avail;
        let mut chains: Vec<(u16, usize)> = Vec::new();
        let mut packets: Vec<(usize, usize, usize, usize)> = Vec::new(); // seg, chain range, payload
        let mut total = 0;
        let mut dry = false;
        while total < want && iov.len() < 900 {
            let need = hdrs + packet.min(want - total);
            let (s0, c0) = (segs.len(), chains.len());
            let got = rxq.take(need, merge, &mut segs, &mut chains);
            dry = got < need && (merge || chains.len() == c0);
            if got <= hdrs {
                segs.truncate(s0);
                chains.truncate(c0);
                break;
            }
            let payload = got.min(need) - hdrs;
            segs_iov(&segs[s0..], hdrs, payload, &mut iov);
            packets.push((s0, c0, chains.len(), payload));
            total += payload;
            if dry {
                break;
            }
        }
        let mut res = Ok(!packets.is_empty());
        let mut used = Vec::with_capacity(chains.len());
        if !packets.is_empty() {
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            // What is to be kept is read into blocks and copied from there to
            // the guest's scattered pages; that is faster than the other way
            // round, unless the buffers had better be left in the caches.
            let direct = self.peek_off || self.bounce;
            let to = if direct { &mut iov } else { &mut self.room };
            if !direct && again == 0 {
                c.kept.room(total, to, &mut self.spare);
            }
            msg.msg_iov = to.as_mut_ptr();
            msg.msg_iovlen = to.len().min(1024) as _;
            let peek = if self.peek_off { libc::MSG_PEEK } else { 0 };
            let n = loop {
                if again > 0 {
                    break total as isize;
                }
                let n = unsafe { libc::recvmsg(c.fd.as_raw_fd(), &mut msg, peek | libc::MSG_DONTWAIT) };
                if n >= 0 || errno() != libc::EINTR {
                    break n;
                }
            };
            self.stats.rx_reads += 1;
            let mut left = 0;
            if n < 0 {
                match errno() {
                    libc::EAGAIN => c.readable = false,
                    e => res = Err(io::Error::from_raw_os_error(e)),
                }
            } else if n > 0 {
                left = n as usize;
                // Edge-triggered: a short read drained the socket, unless the
                // end of the stream is still to be read.
                if again == 0 {
                    c.readable = left == total || c.hup;
                }
                // SAFETY: the buffers taken above, with `left` bytes in them if
                // they were read into.
                unsafe {
                    if again == 0 && !self.peek_off && self.bounce {
                        c.kept.save(left, &iov, &mut self.room, &mut self.spare);
                    } else if !self.peek_off {
                        if again == 0 {
                            c.kept.add(left);
                        }
                        c.kept.copy(at, &iov);
                    }
                }
            } else {
                c.eof = true;
                c.readable = false;
            }
            self.stats.rx_bytes += left as u64;
            if left > 0 && c.snd_una == c.snd_max {
                c.sent_at = self.now;
            }
            if left > 0 && (c.readable || again > left) {
                mark(&mut self.work, tok, c);
            }
            for &(s0, c0, c1, cap) in &packets {
                if left == 0 {
                    break;
                }
                let payload = cap.min(left);
                left -= payload;
                let filled = fill(&chains[c0..c1], hdrs + payload);
                let c = self.tcp.get_mut(&tok).unwrap();
                let seq = c.snd_nxt;
                c.snd_nxt = seq.wrapping_add(payload as u32);
                if c.snd_nxt.wrapping_sub(c.snd_una) > c.snd_max.wrapping_sub(c.snd_una) {
                    c.snd_max = c.snd_nxt;
                }
                let flags = if left == 0 { ACK | PSH } else { ACK };
                let gso = if payload > mss { mss } else { 0 };
                self.write_headers(tok, &segs[s0..], &[], &Out { seq, flags, payload, gso, bufs: filled.len() });
                used.extend(filled);
                self.stats.rx_pkts += 1;
                self.stats.rx_data += 1;
            }
        }
        // Hand unused buffers back to the queue.
        rxq.st.next_avail = start.wrapping_add(used.len() as u16);
        rxq.publish(&used);
        if dry && res.is_ok() && (self.tcp[&tok].readable || self.tcp[&tok].unsent() > 0) {
            res = Ok(false);
        }
        self.segs = segs;
        self.iov = iov;
        res
    }
}

/// A queue pair's thread and what others need to reach it.
struct Worker {
    dev: Mutex<Dev>,
    poller: Arc<Poller>,
    waker: Arc<Waker>,
    /// Others who wait for `dev`; the lock itself would favour the worker.
    wanted: AtomicUsize,
    quit: AtomicBool,
}

impl Worker {
    fn new(dev: Dev) -> Self {
        let (poller, waker) = (dev.poller.clone(), dev.waker.clone());
        Worker { dev: Mutex::new(dev), poller, waker, wanted: AtomicUsize::new(0), quit: AtomicBool::new(false) }
    }

    /// Locks the device from outside its thread.
    fn lock(&self) -> MutexGuard<'_, Dev> {
        self.wanted.fetch_add(1, Ordering::SeqCst);
        let dev = self.dev.lock().unwrap();
        self.wanted.fetch_sub(1, Ordering::SeqCst);
        dev
    }

    fn wake(&self) {
        self.waker.wake();
    }

    fn stop(&self) {
        self.quit.store(true, Ordering::SeqCst);
        self.wake();
    }

    fn run(&self) {
        let mut fast = false;
        let mut events = Vec::with_capacity(os::MAX_EVENTS);
        let mut timeout = None;
        // Looked at after each pass as well: that may have cleared the wakeup
        // which came with it.
        while !self.quit.load(Ordering::SeqCst) {
            self.poller.wait(&mut events, timeout);
            if self.quit.load(Ordering::SeqCst) {
                return;
            }
            while self.wanted.load(Ordering::SeqCst) > 0 {
                std::thread::yield_now();
            }
            let mut dev = self.dev.lock().unwrap();
            if dev.lent && !fast {
                os::prefer_fast_cores();
                fast = true;
            }
            timeout = if dev.run(&events) {
                Some(Duration::ZERO)
            } else {
                dev.deadline().map(|t| t.saturating_duration_since(Instant::now()))
            };
        }
    }
}

/// The network that guests are attached to.
pub struct Switch {
    cfg: Config,
    net: Arc<Net>,
}

/// Where a guest's hypervisor is to be found.
pub enum Source {
    /// It connects to a socket of this name, `once` or again after each time it
    /// left.
    Path { path: String, once: bool },
    /// It is at the other end of this one.
    Socket(OwnedFd),
}

/// Ends the service of a guest from another thread.
struct Stop {
    set: AtomicBool,
    wait: OwnedFd,
    wake: OwnedFd,
    /// The hypervisor's connection while there is one.
    live: Mutex<Option<OwnedFd>>,
}

impl Stop {
    fn stop(&self) {
        self.set.store(true, Ordering::SeqCst);
        os::notify(self.wake.as_raw_fd());
        self.hang_up();
    }

    fn hang_up(&self) {
        if let Some(fd) = &*self.live.lock().unwrap() {
            unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
        }
    }

    fn connected(&self, fd: RawFd) -> io::Result<()> {
        // SAFETY: open, as the caller uses it.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
        *self.live.lock().unwrap() = Some(fd);
        if self.set.load(Ordering::SeqCst) {
            self.hang_up();
        }
        Ok(())
    }
}

/// A guest as the rest of the program sees it. It stays until `detach`.
pub struct Attached {
    port: Arc<Port>,
    pub forwards: Arc<Forwards>,
    stop: Arc<Stop>,
    ended: Mutex<Receiver<()>>,
}

impl Attached {
    /// Whether its hypervisor is there.
    pub fn connected(&self) -> bool {
        self.stop.live.lock().unwrap().is_some()
    }

    /// The MAC address it uses, once it has said something.
    pub fn mac(&self) -> Option<[u8; 6]> {
        Some(self.port.guest.lock().unwrap().0).filter(|m| *m != UNKNOWN)
    }

    /// The IPv6 address that it uses, once it is known.
    pub fn ip6(&self) -> Option<Ipv6Addr> {
        *self.port.guest6.lock().unwrap()
    }

    /// Ends its connections and frees its address and socket.
    pub fn detach(&self) {
        self.stop.stop();
        // Not forever: this may be called from something that a card in this
        // program waits for.
        let _ = self.ended.lock().unwrap().recv_timeout(Duration::from_secs(5));
    }
}

impl Switch {
    pub fn new(cfg: Config) -> Arc<Self> {
        // One descriptor per guest connection.
        os::raise_file_limit();
        if !os::probe_peek_off() {
            eprintln!("netd: this system has no SO_PEEK_OFF for TCP (Linux 6.9 has): host-to-guest transfers take an extra copy");
        }
        Arc::new(Switch { cfg, net: Net::new([]) })
    }

    /// Serves a guest until it is detached, or until the socket that it came
    /// with ends; `gone` is called then.
    pub fn attach(self: &Arc<Self>, attach: Attach, source: Source, ip: Ipv4Addr, gone: impl FnOnce() + Send + 'static) -> io::Result<Attached> {
        let once = !matches!(source, Source::Path { once: false, .. });
        let mut first = Some(match source {
            Source::Path { path, .. } => (Place::bind(&path, attach)?, Some(path)),
            Source::Socket(fd) => (Place::Connected(fd), None),
        });
        let (wait, wake) = os::signal()?;
        let stop = Arc::new(Stop { set: AtomicBool::new(false), wait, wake, live: Mutex::default() });
        let forwards = Arc::new(Forwards::default());
        let port = self.net.add(ip);
        let (end, ended) = std::sync::mpsc::channel();
        let g = Attached { port: port.clone(), forwards: forwards.clone(), stop: stop.clone(), ended: Mutex::new(ended) };
        let sw = self.clone();
        let index = port.index;
        let serve = move || {
            os::block_sigpipe();
            let path = first.as_ref().and_then(|f| f.1.clone());
            let name = path.clone().unwrap_or_else(|| ip.to_string());
            let mut next = first.take().map(|f| f.0);
            while !stop.set.load(Ordering::SeqCst) {
                let place = match (next.take(), &path) {
                    (Some(p), _) => Ok(p),
                    (None, Some(path)) if !once => Place::bind(path, attach),
                    _ => break,
                };
                if let (Ok(p), Some(path), false) = (&place, &path, once) {
                    next = p.again(path);
                }
                let served = place.and_then(|p| serve_once(&sw, attach, p, &port, forwards.clone(), &stop));
                *stop.live.lock().unwrap() = None;
                sw.net.detach(index);
                if let Err(e) = served
                    && !stop.set.load(Ordering::SeqCst)
                {
                    eprintln!("netd: {name}: {e}");
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            sw.net.remove(index);
            if let Some(path) = path {
                remove_socket(&path);
            }
            // `detach` returns then: nothing may listen for the guest any more.
            drop(forwards);
            drop(end);
            gone();
        };
        std::thread::Builder::new().name("netd-guest".into()).spawn(serve).inspect_err(|_| self.net.remove(index))?;
        Ok(g)
    }
}

/// Where the hypervisor is, or will be.
enum Place {
    Listening(link::Listening),
    Connected(OwnedFd),
}

impl Place {
    fn bind(path: &str, attach: Attach) -> io::Result<Self> {
        remove_socket(path);
        let l = link::Listening::bind(path, attach == Attach::Dgram)?;
        eprintln!("netd: {} listening on {path}", attach.name());
        Ok(Place::Listening(l))
    }

    /// The same place for the next hypervisor, which may come before netd is
    /// done with the last one: it waits then, instead of being refused.
    fn again(&self, path: &str) -> Option<Self> {
        match self {
            Place::Listening(link::Listening::Stream(l)) if std::fs::symlink_metadata(path).is_ok() => {
                Some(Place::Listening(link::Listening::Stream(l.try_clone().ok()?)))
            }
            _ => None,
        }
    }
}

/// Makes room for a socket; other files stay.
pub fn remove_socket(path: &str) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
    }
}

fn serve_once(sw: &Switch, attach: Attach, place: Place, port: &Arc<Port>, forwards: Arc<Forwards>, stop: &Stop) -> io::Result<()> {
    // Sockets carry a single queue.
    let pairs = if attach == Attach::Vhost { MAX_PAIRS } else { 1 };
    let workers = (0..pairs)
        .map(|p| {
            let mut dev = Dev::new(&sw.cfg, sw.net.clone(), port.clone(), p, forwards.clone())?;
            dev.bounce = attach != Attach::Vhost;
            Ok(Worker::new(dev))
        })
        .collect::<io::Result<Vec<_>>>()?;
    if let Place::Listening(l) = &place
        && !os::wait_readable(l.fd(), stop.wait.as_raw_fd())?
    {
        return Ok(());
    }
    // Only one frontend at a time; others wait until it leaves.
    let run: Box<dyn FnOnce() -> io::Result<()>> = if matches!(attach, Attach::Stream | Attach::Dgram) {
        let link = match place {
            Place::Listening(l) => link::Link::accept(l)?,
            Place::Connected(fd) => link::Link::new(fd)?,
        };
        stop.connected(link.fd())?;
        let worker = &workers[0];
        Box::new(move || link.run(worker, &stop.set))
    } else {
        let s = match place {
            Place::Listening(link::Listening::Stream(l)) => l.accept()?.0,
            Place::Connected(fd) => {
                os::set_blocking(fd.as_raw_fd())?;
                fd.into()
            }
            Place::Listening(_) => unreachable!("bound as a stream"),
        };
        os::no_sigpipe(&s);
        stop.connected(s.as_raw_fd())?;
        let workers = &workers;
        match attach {
            #[cfg(target_os = "macos")]
            Attach::Vz => Box::new(move || vz::run(&s, &workers[0])),
            Attach::Vhost => Box::new(move || vhost::Session::new(workers).run(&s)),
            _ => return Err(io::ErrorKind::Unsupported.into()),
        }
    };
    let ended = std::thread::scope(|s| {
        let threads = workers.iter().try_for_each(|w| std::thread::Builder::new().name("netd-worker".into()).spawn_scoped(s, || w.run()).map(drop));
        let ended = threads.and_then(|()| run());
        workers.iter().for_each(Worker::stop);
        ended
    });
    // Loans in there would keep the guest's memory.
    port.pairs.iter().for_each(|p| p.inbox.reset(None));
    ended
}

#[cfg(test)]
mod network_tests;
#[cfg(test)]
mod tests;
