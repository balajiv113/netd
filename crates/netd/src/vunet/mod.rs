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

mod filter;
mod net;
mod ring;
mod wire;
mod writer;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{Ordering, fence};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use vhost::vhost_user::message::{VhostUserProtocolFeatures, VhostUserVirtioFeatures};
use vhost::vhost_user::Error as VhostUserError;
use vhost_user_backend::{Error as DaemonError, VhostUserBackend, VhostUserDaemon, VringRwLock, VringT};
use virtio_bindings::bindings::virtio_config::VIRTIO_F_VERSION_1;
use virtio_bindings::bindings::virtio_net as vn;
use virtio_bindings::bindings::virtio_ring::{VIRTIO_RING_F_EVENT_IDX, VIRTIO_RING_F_INDIRECT_DESC};
use virtio_queue::QueueT;
use vm_memory::{Bytes, GuestAddress, GuestAddressSpace, GuestMemoryBackend, GuestMemoryAtomic, GuestMemoryMmap, GuestMemoryRegion};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::event::{EventConsumer, EventFlag, EventNotifier, new_event_consumer_and_notifier};

use crate::vu::{
    MAX_POLL, Mem, SOCK_EVENTS, Seg, VState, connect_nb, epoll_add, errno, segs_iov, segs_len, segs_range, segs_read,
    segs_write, set_nodelay, so_error,
};
use net::{Msg, Net, Pair, Port};
use ring::{Map, Popped, Ring};
use wire::{ACK, ETH, FIN, IP4, Lease, Mac, PSH, RST, SYN, TCP, UDP};
use writer::Writer;

/// Queue pairs offered per guest; QEMU's `queues=` picks how many are used.
const MAX_PAIRS: usize = 8;
const NUM_QUEUES: usize = 2 * MAX_PAIRS;
/// Queues of a worker.
const RXQ: usize = 0;
const TXQ: usize = 1;
/// Listener id for netd's own epoll fd (0..=NUM_QUEUES are reserved).
const EPOLL_EVENT: u16 = NUM_QUEUES as u16 + 1;

const VNET: usize = 12;
/// virtio-net, Ethernet, IPv4 and TCP headers in front of the payload.
const HDRS: usize = VNET + ETH + IP4 + TCP;
/// Offered over DHCP. With 64 KiB segments either way the MTU does not limit
/// throughput much, but a large one lets the guest's congestion window, which
/// counts segments, open at once.
const MTU: u16 = 65520;
const OUR_MSS: u16 = MTU - (IP4 + TCP) as u16;
const OUR_MAC: Mac = [0x52, 0x55, 0x0a, 0x00, 0x05, 0x02];

/// Receive window per connection, and its scale.
const DEFAULT_WINDOW: u32 = 2 << 20;
const WSCALE: u8 = 7;
/// Guest payload submitted in one socket write.
const TX_BATCH: usize = 512 << 10;
/// Host payload received with one call, across several packets.
const RX_BATCH: usize = 16 * OUR_MSS as usize;
/// Guest TX packets handled before the host sockets are written.
const TX_BUDGET: usize = 64;
/// Threads that help a worker with several uploads, and the backlog from which
/// one is used.
const WRITERS: usize = 1;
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
const TIMER_TOK: u64 = 1 << 61;

const SO_PEEK_OFF: libc::c_int = 42;

pub struct Config {
    pub gateway: Ipv4Addr,
    /// Address the guest sends DNS queries to, and where they really go.
    pub dns: Ipv4Addr,
    pub resolver: SocketAddr,
    pub aliases: Vec<IpAddr>,
    pub busy_poll: Duration,
}

/// Host listeners and the guest port each leads to.
pub type Forwards = Vec<(TcpListener, u16)>;

/// A guest's vhost-user socket, address and port forwards.
pub struct Guest {
    pub socket: String,
    pub ip: Ipv4Addr,
    pub forwards: Forwards,
}

/// A size that bench/tune.py varies through the environment.
/// Receive window offered to the guest.
static WINDOW: LazyLock<u32> = LazyLock::new(|| knob("NETD_WINDOW", DEFAULT_WINDOW as usize) as u32);

fn knob(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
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
    st: VState<'a>,
    mem: &'a Mem,
    map: &'a Map,
    /// Set when first needed.
    ring: Option<Ring>,
    /// Used index when the guest was last considered for an interrupt.
    signalled: &'a mut Option<u16>,
    /// Available index at which the last packet ran out of buffers.
    dry: Option<u16>,
}

impl Queue<'_> {
    fn ready(&self) -> bool {
        self.st.get_queue().ready()
    }

    fn ring(&mut self) -> Option<Ring> {
        if self.ring.is_none() {
            let q = self.st.get_queue();
            self.ring = Ring::new(self.map, q.size(), q.desc_table(), q.avail_ring(), q.used_ring());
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
        let q = self.st.get_queue_mut();
        loop {
            let next = q.next_avail();
            let popped = ring.pop(self.map, next, writable, segs);
            if let Popped::Empty = popped {
                return None;
            }
            q.set_next_avail(next.wrapping_add(1));
            match popped {
                Popped::Chain(head) => return Some(head),
                Popped::Malformed(head) => {
                    eprintln!("netd: vhost-user-net: dropping malformed descriptor chain");
                    if let Some(head) = head {
                        let idx = ring.publish(q.next_used(), &[(head, 0)]);
                        q.set_next_used(idx);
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
        let q = self.st.get_queue_mut();
        let idx = ring.publish(q.next_used(), used);
        q.set_next_used(idx);
    }

    /// Interrupts the guest if it asked to hear about what was published.
    fn signal(&mut self) -> bool {
        let q = self.st.get_queue();
        let new = q.next_used();
        if *self.signalled == Some(new) {
            return false;
        }
        let old = self.signalled.replace(new);
        if q.event_idx_enabled() && let Some(old) = old {
            fence(Ordering::SeqCst);
            let at = GuestAddress(q.avail_ring() + 4 + 2 * u64::from(q.size()));
            let ev = self.mem.load::<u16>(at, Ordering::Relaxed).map_or(new.wrapping_sub(1), u16::from_le);
            if new.wrapping_sub(ev).wrapping_sub(1) >= new.wrapping_sub(old) {
                return false;
            }
        }
        let _ = self.st.signal_used_queue();
        true
    }

    /// Completions published since the last call of `signal`.
    fn unsignalled(&self) -> Option<u16> {
        self.signalled.map(|s| self.st.get_queue().next_used().wrapping_sub(s))
    }

    /// Asks for kicks; returns true if the guest added buffers meanwhile.
    fn arm(&mut self) -> bool {
        self.st.enable_notification().unwrap_or(false)
    }

    /// Asks for a kick when more buffers arrive than were there when the last
    /// packet did not fit; returns true if that has happened already. (The
    /// few that are left would make `arm` return true every time.)
    fn arm_dry(&mut self) -> bool {
        let Some(at) = self.dry else { return self.arm() };
        let q = self.st.get_queue_mut();
        if !q.event_idx_enabled() {
            let _ = q.enable_notification(self.mem);
        } else {
            let event = GuestAddress(q.used_ring() + 4 + 8 * u64::from(q.size()));
            let _ = self.mem.store(at.to_le(), event, Ordering::Relaxed);
            fence(Ordering::SeqCst);
        }
        q.avail_idx(self.mem, Ordering::Relaxed).is_ok_and(|i| i.0 != at)
    }

    /// Takes RX buffers for `need` bytes, appending to `segs` and `chains`.
    /// Returns the room found, which is short when the ring runs dry.
    fn take(&mut self, need: usize, merge: bool, segs: &mut Vec<Seg>, chains: &mut Vec<(u16, usize)>) -> usize {
        let mut got = 0;
        while got < need {
            let s0 = segs.len();
            let Some(head) = self.pop(true, segs) else {
                self.dry = Some(self.st.get_queue().next_avail());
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
        let start = self.st.get_queue().next_avail();
        let (mut segs, mut chains) = (Vec::new(), Vec::new());
        let need = VNET + frame.len();
        if self.take(need, merge, &mut segs, &mut chains) < need {
            if merge || chains.is_empty() {
                self.st.get_queue_mut().set_next_avail(start);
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
    own: Option<Box<[u8]>>,
}

impl Piece {
    fn copied(data: Vec<u8>) -> Self {
        let own = data.into_boxed_slice();
        Piece { ptr: own.as_ptr(), len: own.len(), head: None, own: Some(own) }
    }
}

/// Guest address and port, remote address and port.
type Key = (Ipv4Addr, u16, Ipv4Addr, u16);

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
    /// A writer thread is at work on the front of `txq`.
    writing: bool,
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
}

impl Tcp {
    fn new(key: Key, mac: Mac, fd: OwnedFd, state: State, iss: u32, now: Instant) -> Self {
        Tcp {
            key,
            mac,
            fd,
            state,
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
            writing: false,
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
        }
    }

    /// Takes over the guest's initial sequence number and options.
    fn syn(&mut self, s: &wire::Seg) {
        self.irs = s.seq;
        self.rcv_nxt = s.seq.wrapping_add(1);
        self.acked = self.rcv_nxt;
        self.right = self.rcv_nxt;
        self.seen.1 = self.rcv_nxt;
        self.mss = usize::from(s.mss.unwrap_or(536).clamp(88, OUR_MSS));
        self.snd_wnd = u32::from(s.wnd);
        if let Some(w) = s.wscale {
            self.scale = w;
            self.our_scale = WSCALE;
        }
    }

    fn inflight(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }

    fn max_window(&self) -> u32 {
        if self.our_scale > 0 { *WINDOW } else { 65535 }
    }

    /// Window to advertise: what the backlog leaves free, never taking back
    /// what was offered before.
    fn window(&self) -> u32 {
        let free = self.max_window().saturating_sub(self.txq_bytes as u32);
        let offered = self.right.wrapping_sub(self.rcv_nxt);
        let offered = if offered > *WINDOW { 0 } else { offered };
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
    fn sync_socket(&mut self, now: bool, peek_off: bool, batch: usize) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let due = now || self.peek_fix || self.discard >= batch || (batch == DISCARD_BYTES && self.discard_acks >= DISCARD_ACKS);
        while due && self.discard > 0 {
            let n = unsafe { libc::recv(fd, std::ptr::null_mut(), self.discard, libc::MSG_TRUNC | libc::MSG_DONTWAIT) };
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
            if peek_off {
                let sent_fin = self.fin_sent && !self.fin_acked;
                set_peek_off(fd, self.inflight() as i32 - i32::from(sent_fin))?;
            }
        }
        Ok(())
    }

    /// Copies guest packets held by the backlog, collecting their descriptors.
    fn unhold(&mut self, done: &mut Vec<(u16, u32)>) {
        if self.txq.iter().all(|p| p.own.is_some()) {
            return;
        }
        let mut data = Vec::with_capacity(self.txq_bytes);
        for p in self.txq.drain(..) {
            // SAFETY: the memory is still mapped (Dev::held_mem) or owned by p.
            data.extend_from_slice(unsafe { std::slice::from_raw_parts(p.ptr, p.len) });
            done.extend(p.head.map(|h| (h, 0)));
        }
        self.txq.push_back(Piece::copied(data));
    }

    /// Keeps a packet that has overtaken others. Returns false if the guest
    /// should be told that something is missing.
    fn keep_ahead(&mut self, seq: u32, data: Vec<u8>, fin: bool, now: Instant) -> bool {
        let dist = |s: u32| s.wrapping_sub(self.rcv_nxt);
        if dist(seq) > *WINDOW || self.ahead.iter().map(|a| a.1.len()).sum::<usize>() + data.len() > *WINDOW as usize {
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
        let l = libc::linger { l_onoff: 1, l_linger: 0 };
        unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&l as *const libc::linger).cast(),
                size_of::<libc::linger>() as u32,
            )
        };
    }
}

/// Fails with EOPNOTSUPP on TCP sockets before Linux 6.9.
fn set_peek_off(fd: RawFd, off: i32) -> io::Result<()> {
    let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, SO_PEEK_OFF, (&off as *const i32).cast(), 4) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// A guest's packet on its way to another port, still in its TX buffers.
struct Forward {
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

struct Udp {
    key: Key,
    mac: Mac,
    sock: UdpSocket,
    used: Instant,
    /// As in Tcp.
    foreign: u32,
}

/// Counters printed every second when NETD_STATS is set.
#[derive(Default, Debug)]
struct Stats {
    wakeups: u64,
    passes: u64,
    epoll_events: u64,
    /// Guest packets, those copied because the TX ring was too full to hold
    /// them, and writes to host sockets, incl. how often one was full.
    tx_pkts: u64,
    tx_copied: u64,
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
    /// Packets passed to other workers, and flows received from them.
    relayed: u64,
    moved: u64,
}

impl Stats {
    fn work(&self) -> u64 {
        self.epoll_events + self.tx_pkts + self.rx_pkts + self.tx_writes + self.moved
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
    resolver: SocketAddr,
    aliases: Vec<IpAddr>,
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
    fwd: VecDeque<Forward>,
    /// When a packet was last passed to another guest or worker.
    fwd_at: Option<Instant>,

    mem: Option<GuestMemoryAtomic<GuestMemoryMmap>>,
    /// Memory that the backlog's pieces point into.
    held_mem: Option<Arc<Mem>>,
    /// Where it is mapped.
    map: Arc<Map>,
    /// Guest packets held by the backlogs.
    held: usize,
    vrings: Vec<VringRwLock>,
    tx_signalled: Option<u16>,
    /// The TX queue was stopped after processing some packets.
    stopped: bool,
    features: u64,
    guest_mac: Mac,
    mac_warned: bool,

    epoll: OwnedFd,
    yield_fd: Arc<OwnedFd>,
    timer: OwnedFd,
    tick: Option<Duration>,
    now: Instant,
    peek_off: bool,
    tx_batch: usize,
    rx_batch: usize,
    discard: usize,
    max_inflight: usize,
    ack_bytes: usize,
    late_irq: bool,
    no_reserve: bool,
    next_tok: u64,
    next_port: u16,
    /// Queue pair that got the last forwarded connection.
    last_pair: usize,
    isn: u32,

    tcp: HashMap<u64, Tcp>,
    keys: HashMap<Key, u64>,
    udp: HashMap<u64, Udp>,
    udp_keys: HashMap<Key, u64>,
    frames: VecDeque<Vec<u8>>,
    /// Connections to service now / when RX buffers arrive / before sleeping.
    work: Vec<u64>,
    starved: Vec<u64>,
    later: Vec<u64>,
    /// Descriptors of dropped connections, to be given back.
    orphans: Vec<(u16, u32)>,

    segs: Vec<Seg>,
    iov: Vec<libc::iovec>,
    junk: Vec<u8>,
}

// SAFETY: raw pointers refer to guest memory kept mapped by `held_mem`, or to
// boxes owned by the same piece; Dev is always used behind a Mutex.
unsafe impl Send for Dev {}

fn owned(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a freshly created descriptor nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn probe_peek_off() -> bool {
    owned(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) })
        .is_ok_and(|s| set_peek_off(s.as_raw_fd(), 0).is_ok())
}

impl Dev {
    fn new(cfg: &Config, net: Arc<Net>, index: usize, pair: usize, forwards: Arc<Forwards>) -> io::Result<Self> {
        let epoll = owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        let ep = epoll.as_raw_fd();
        // The first worker accepts for all.
        for (i, (l, _)) in forwards.iter().enumerate().take(if pair == 0 { usize::MAX } else { 0 }) {
            epoll_add(ep, l.as_raw_fd(), libc::EPOLLIN as u32, LISTENER_BIT | i as u64)?;
        }
        let yield_fd = owned(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
        epoll_add(ep, yield_fd.as_raw_fd(), libc::EPOLLIN as u32, YIELD_TOK)?;
        let timer = owned(unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK | libc::TFD_CLOEXEC) })?;
        epoll_add(ep, timer.as_raw_fd(), libc::EPOLLIN as u32, TIMER_TOK)?;
        let mut isn = [0u8; 4];
        unsafe { libc::getrandom(isn.as_mut_ptr().cast(), 4, 0) };
        let port = net.ports[index].clone();
        let yield_fd = Arc::new(yield_fd);
        port.pairs[pair].inbox.reset(Some(yield_fd.clone()));
        Ok(Dev {
            stats: Stats::default(),
            stats_at: std::env::var_os("NETD_STATS").map(|_| Instant::now()),
            lease: Lease { guest: port.ip, gateway: cfg.gateway, dns: cfg.dns, prefix: 24, mtu: MTU },
            resolver: cfg.resolver,
            aliases: cfg.aliases.clone(),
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
            held_mem: None,
            map: Arc::new(Map::new(&Mem::new())),
            held: 0,
            vrings: Vec::new(),
            tx_signalled: None,
            stopped: false,
            features: 0,
            guest_mac: [0xff; 6],
            mac_warned: false,
            epoll,
            yield_fd,
            timer,
            tick: None,
            now: Instant::now(),
            peek_off: probe_peek_off(),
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
            no_reserve: knob("NETD_NO_RESERVE", 0) != 0,
            late_irq: knob("NETD_LATE_IRQ", 0) != 0,
            next_tok: 1,
            next_port: 0,
            last_pair: MAX_PAIRS - 1,
            isn: u32::from_ne_bytes(isn),
            tcp: HashMap::new(),
            keys: HashMap::new(),
            udp: HashMap::new(),
            udp_keys: HashMap::new(),
            frames: VecDeque::new(),
            work: Vec::new(),
            starved: Vec::new(),
            later: Vec::new(),
            orphans: Vec::new(),
            segs: Vec::with_capacity(1024),
            iov: Vec::with_capacity(1100),
            junk: Vec::new(),
        })
    }

    fn me(&self) -> &Pair {
        &self.port.pairs[self.pair]
    }

    fn has(&self, feature: u32) -> bool {
        self.features & (1 << feature) != 0
    }

    fn run(&mut self, vrings: &[VringRwLock]) {
        let Some(atomic) = self.mem.clone() else { return };
        if self.vrings.is_empty() {
            self.vrings = vrings.to_vec();
            let mut side = self.me().rx.lock().unwrap();
            side.vring = Some(vrings[RXQ].clone());
            side.mem = self.mem.clone();
            side.features = self.features;
        }
        let mem = atomic.memory().into_inner();
        if self.held_mem.as_ref().is_none_or(|m| !Arc::ptr_eq(m, &mem)) {
            self.release_held();
            self.held_mem = Some(mem.clone());
            self.map = Arc::new(Map::new(&mem));
        }
        let map = self.map.clone();
        let mut sig = self.tx_signalled;
        {
            let mut txq = Queue { st: vrings[TXQ].get_mut(), mem: &mem, map: &map, ring: None, signalled: &mut sig, dry: None };
            // The driver only starts over at zero after a guest reset, which
            // ended all of its connections.
            if std::mem::take(&mut self.stopped) && txq.st.get_queue().next_avail() == 0 {
                self.guest_restarted();
            }
            self.run_queues(&vrings[RXQ], &mut txq);
        }
        self.tx_signalled = sig;
        self.print_stats();
    }

    fn run_queues(&mut self, rx: &VringRwLock, txq: &mut Queue) {
        self.stats.wakeups += 1;
        self.me().inbox.awake();
        let start = Instant::now();
        let mut last_work = start;
        loop {
            self.now = Instant::now();
            self.stats.passes += 1;
            let before = self.stats.work();
            self.poll_epoll();
            self.receive();
            let writing = self.reap(false);
            if txq.ready() {
                self.process_tx(txq);
                self.forward(txq, false);
            }
            self.service_all(rx, txq, false);
            let worked = self.stats.work() != before;
            if worked {
                last_work = self.now;
            }
            if self.now - start >= MAX_POLL && (worked || !self.work.is_empty()) {
                // Let others have the locks and come back through the event loop.
                unsafe { libc::eventfd_write(self.yield_fd.as_raw_fd(), 1) };
                break;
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
            if !more && self.work.is_empty() && self.me().inbox.sleep() {
                break;
            }
        }
        self.arm_timer();
    }

    fn print_stats(&mut self) {
        let Some(at) = self.stats_at else { return };
        if at.elapsed().as_secs() < 1 {
            return;
        }
        if self.stats.wakeups > 1 {
            eprintln!("netd: stats {}/{} {:?} tcp={} udp={}", self.port.ip, self.pair, self.stats, self.tcp.len(), self.udp.len());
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
        self.held = 0;
        if let (false, Some(v), Some(mem)) = (done.is_empty(), self.vrings.get(TXQ), &self.held_mem) {
            let mut q = Queue { st: v.get_mut(), mem, map: &self.map, ring: None, signalled: &mut self.tx_signalled, dry: None };
            q.publish(&done);
            q.signal();
        }
    }

    fn stop_vring(&mut self, index: usize) {
        if index == TXQ {
            self.release_held();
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
        self.frames.clear();
        self.work.clear();
        self.starved.clear();
        self.later.clear();
    }

    // ---- timers ----

    fn arm_timer(&mut self) {
        if self.tick == Some(FAST_TICK) {
            return;
        }
        let outstanding = |c: &Tcp| c.snd_una != c.snd_max || c.state == State::SynSent || (c.snd_wnd == 0 && c.readable);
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
        if want.is_none() || self.tick.is_some_and(|t| t <= want.unwrap()) {
            return;
        }
        self.tick = want;
        let d = want.unwrap();
        let mut t: libc::itimerspec = unsafe { std::mem::zeroed() };
        t.it_value.tv_sec = d.as_secs() as _;
        t.it_value.tv_nsec = d.subsec_nanos() as _;
        unsafe { libc::timerfd_settime(self.timer.as_raw_fd(), 0, &t, std::ptr::null_mut()) };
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

    fn on_tick(&mut self) {
        let mut v = 0u64;
        unsafe { libc::read(self.timer.as_raw_fd(), (&mut v as *mut u64).cast(), 8) };
        self.tick = None;
        let now = self.now;
        let mut dead = Vec::new();
        for (&tok, c) in &mut self.tcp {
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
            } else if c.snd_wnd == 0 && c.readable {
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

    fn poll_epoll(&mut self) {
        let mut evs = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let n = unsafe { libc::epoll_wait(self.epoll.as_raw_fd(), evs.as_mut_ptr(), evs.len() as i32, 0) };
        if n <= 0 {
            return;
        }
        self.stats.epoll_events += n as u64;
        for e in &evs[..n as usize] {
            let (ev, tok) = (e.events, e.u64);
            if tok == YIELD_TOK {
                let mut v = 0;
                unsafe { libc::eventfd_read(self.yield_fd.as_raw_fd(), &mut v) };
            } else if tok & LISTENER_BIT != 0 {
                self.accept_forward((tok & !LISTENER_BIT) as usize);
            } else if tok & UDP_BIT != 0 {
                self.udp_readable(tok);
            } else if tok == TIMER_TOK {
                self.on_tick();
            } else if let Some(c) = self.tcp.get_mut(&tok) {
                let err = (libc::EPOLLERR | libc::EPOLLHUP) as u32;
                if c.state == State::Connecting {
                    if ev & (libc::EPOLLOUT as u32 | err) != 0 {
                        match so_error(c.fd.as_raw_fd()) {
                            0 => self.connected(tok),
                            _ => self.abort(tok, true),
                        }
                    }
                    continue;
                }
                c.hup |= ev & (libc::EPOLLRDHUP as u32 | err) != 0;
                c.readable |= ev & (libc::EPOLLIN as u32 | libc::EPOLLRDHUP as u32 | err) != 0;
                c.writable |= ev & (libc::EPOLLOUT as u32 | err) != 0;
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
        if let Err(e) = epoll_add(self.epoll.as_raw_fd(), c.fd.as_raw_fd(), SOCK_EVENTS, tok) {
            self.port.release(&(false, c.key), self.pair);
            return Err(e);
        }
        self.port.owner(&(false, c.key), self.pair, true);
        self.keys.insert(c.key, tok);
        self.tcp.insert(tok, c);
        Ok(tok)
    }

    fn accept_forward(&mut self, idx: usize) {
        let forwards = self.forwards.clone();
        let (l, gport) = &forwards[idx];
        loop {
            let s = match l.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    eprintln!("netd: forward accept: {e}");
                    return;
                }
            };
            if s.set_nonblocking(true).is_err() || self.tcp.len() >= MAX_TCP {
                continue;
            }
            let fd: OwnedFd = s.into();
            set_nodelay(fd.as_raw_fd());
            // Spread over the queue pairs that the guest uses.
            let to = (1..=MAX_PAIRS).map(|i| (self.last_pair + i) % MAX_PAIRS).find(|&p| self.port.pairs[p].active()).unwrap_or(self.pair);
            self.last_pair = to;
            let (mac, ip) = *self.port.guest.lock().unwrap();
            let key = loop {
                self.next_port = self.next_port.wrapping_add(1);
                let key = (ip, *gport, self.lease.gateway, 0x8000 | self.next_port);
                if self.port.owner(&(false, key), to, true).is_none() {
                    break key;
                }
            };
            let iss = self.next_isn();
            let mut c = Tcp::new(key, mac, fd, State::SynSent, iss, self.now);
            c.need = NEED_SYN;
            if to != self.pair {
                self.port.hand_over((false, key), to, Msg::Tcp(Box::new(c)));
                continue;
            }
            match self.add_tcp(c) {
                Ok(tok) => self.mark(tok),
                Err(e) => eprintln!("netd: epoll: {e}"),
            }
        }
    }

    /// Where a guest destination leads; None for addresses that would reach
    /// the host's loopback or a group without going through an alias.
    fn target(&self, ip: Ipv4Addr, port: u16) -> Option<SocketAddr> {
        if ip == self.lease.dns && port == 53 {
            return Some(self.resolver);
        }
        let dst = crate::map_dst(&self.aliases, SocketAddr::new(IpAddr::V4(ip), port));
        let bad = ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() || ip.octets()[0] == 0;
        (!bad && !self.net.owns_ip(ip)).then_some(dst)
    }

    fn open(&mut self, key: Key, s: &wire::Seg) {
        let conn = match self.target(key.2, key.3) {
            Some(dst) if self.tcp.len() < MAX_TCP => connect_nb(dst),
            _ => Err(io::ErrorKind::ConnectionRefused.into()),
        };
        let Ok((fd, in_progress)) = conn else {
            self.port.release(&(false, key), self.pair);
            self.refuse(key, s, 1);
            return;
        };
        let iss = self.next_isn();
        let mut c = Tcp::new(key, self.guest_mac, fd, State::Connecting, iss, self.now);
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
        let mut b = vec![0u8; ETH + IP4 + TCP];
        wire::eth(&mut b, self.guest_mac, OUR_MAC, wire::ETHERTYPE_IP4);
        wire::ip4(&mut b[ETH..], key.2, key.0, wire::PROTO_TCP, IP4 + TCP);
        let t = &mut b[ETH + IP4..];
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
        let hold = usize::from(txq.st.get_queue().size()) / 2;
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
        }
        let dst: Mac = f[..6].try_into().unwrap();
        if dst != OUR_MAC && dst[0] & 1 == 0 {
            let Some(port) = self.net.find(&dst).filter(|&p| p != self.port.index) else { return false };
            if !hold {
                self.stats.fwd_dropped += 1;
                return false;
            }
            self.fwd.push_back(Forward { port, head, segs: segs.to_vec(), since: self.now });
            return true;
        }
        if dst != OUR_MAC && self.net.ports.len() > 1 && !wire::is_dhcp(&f[..n - VNET]) {
            self.flood(segs);
        }
        match wire::be16(f, 12) {
            wire::ETHERTYPE_ARP => {
                let us = |ip: Ipv4Addr| ip == self.lease.gateway || ip == self.lease.dns || self.aliases.contains(&IpAddr::V4(ip));
                if let Some(r) = wire::arp_reply(&f[ETH..], OUR_MAC, us) {
                    self.push_frame(r);
                }
                return false;
            }
            wire::ETHERTYPE_IP4 => {}
            _ => return false,
        }
        let Some(ip) = wire::parse_ip4(&f[ETH..]) else { return false };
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
                if (UDP..=l4_len).contains(&len) {
                    let key = (ip.src, wire::be16(h, 0), ip.dst, wire::be16(h, 2));
                    self.udp_in(key, segs, l4 + UDP, len - UDP);
                }
                false
            }
            wire::PROTO_ICMP => {
                let ours = ip.dst == self.lease.gateway || ip.dst == self.lease.dns || self.aliases.contains(&IpAddr::V4(ip.dst));
                if ours {
                    let mut p = vec![0u8; l4_len];
                    segs_read(segs, l4, &mut p);
                    if let Some(r) = wire::echo_reply((self.guest_mac, OUR_MAC), &ip, &p) {
                        self.push_frame(r);
                    }
                }
                false
            }
            _ => false,
        }
    }

    // ---- guest -> guest ----

    /// Copies a broadcast to all other guests that have room for it.
    fn flood(&mut self, segs: &[Seg]) {
        let (net, own) = (self.net.clone(), self.port.index);
        for p in net.ports.iter().filter(|p| p.index != own) {
            let _ = self.with_port(p, |s, q, features, _| {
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
            let mem = mem.memory();
            let st = vring.get_mut();
            if i > 0 && !(st.is_enabled() && net::in_use(st.get_queue(), &mem)) {
                continue;
            }
            let map = Map::new(&mem);
            let mut q = Queue { st, mem: &mem, map: &map, ring: None, signalled: &mut side.signalled, dry: None };
            return q.ready().then(|| f(self, &mut q, side.features, pair));
        }
        None
    }

    /// Copies one packet into another guest's RX buffers. Returns whether it
    /// was delivered, or None if it has to wait for buffers.
    fn deliver(&mut self, q: &mut Queue, features: u64, src: &[Seg]) -> Option<bool> {
        let has = |f: u32| features & (1 << f) != 0;
        let merge = has(vn::VIRTIO_NET_F_MRG_RXBUF);
        let len = segs_len(src);
        let mut h = [0u8; VNET];
        segs_read(src, 0, &mut h);
        let start = q.st.get_queue().next_avail();
        let (mut segs, mut chains) = (Vec::with_capacity(24), Vec::with_capacity(24));
        let got = q.take(len, merge, &mut segs, &mut chains);
        let fits = got >= len;
        if !fits && (merge || chains.is_empty()) {
            q.st.get_queue_mut().set_next_avail(start);
            return None;
        }
        let csum = h[0] & vn::VIRTIO_NET_HDR_F_NEEDS_CSUM as u8 != 0;
        // Linux guests take everything the sender may produce; a receiver
        // that does not is only given what it can digest.
        let digestible = (h[1] == 0 || has(vn::VIRTIO_NET_F_GUEST_TSO4)) && (!csum || has(vn::VIRTIO_NET_F_GUEST_CSUM));
        if !fits || !digestible {
            q.st.get_queue_mut().set_next_avail(start);
            self.stats.fwd_dropped += 1;
            return Some(false);
        }
        h[10..12].copy_from_slice(&(chains.len() as u16).to_le_bytes());
        segs_copy(src, &segs, len);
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
            let port = &net.ports[first.port];
            let (mut batch, rest): (VecDeque<_>, VecDeque<_>) = self.fwd.drain(..).partition(|f| f.port == port.index);
            self.fwd = rest;
            let ready = self.with_port(port, |s, q, features, pair| {
                let mut bytes = 0;
                while let Some(f) = batch.front() {
                    if s.deliver(q, features, &f.segs).is_none() {
                        if idle {
                            s.stats.fwd_waits += 1;
                            pair.wait(&s.yield_fd);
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
            });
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
    /// in charge (Err). With `claim`, a flow that nobody has is now ours.
    fn lookup(&mut self, udp: bool, key: Key, segs: &[Seg], claim: bool) -> Result<Option<u64>, ()> {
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
                let mut data = vec![0u8; segs_len(segs)].into_boxed_slice();
                segs_read(segs, 0, &mut data);
                self.stats.relayed += 1;
                self.fwd_at = Some(self.now);
                self.port.pairs[p].inbox.send(Msg::Packet { from: self.pair, data });
                Err(())
            }
        }
    }

    /// Handles what other workers have sent.
    fn receive(&mut self) {
        for m in self.me().inbox.take() {
            let Msg::Packet { from, mut data } = m else {
                self.adopt(m);
                continue;
            };
            self.stats.tx_pkts += 1;
            self.from = Some(from);
            let seg = Seg { ptr: data.as_mut_ptr(), len: data.len() };
            self.on_packet(&[seg], 0, false);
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
                Err(e) => eprintln!("netd: epoll: {e}"),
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
        let ep = self.epoll.as_raw_fd();
        let forget = |fd: RawFd| unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_DEL, fd, std::ptr::null_mut()) };
        if let Some(u) = self.udp.remove(&tok) {
            forget(u.sock.as_raw_fd());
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
        let Ok(found) = self.lookup(false, key, segs, opening) else { return false };
        let Some(tok) = found else {
            if opening {
                self.port.guest.lock().unwrap().1 = key.0;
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
                if f & SYN == 0 || s.ack != c.snd_nxt || c.snd_nxt == c.snd_una {
                    return false;
                }
                c.syn(s);
                c.snd_una = s.ack;
                c.state = State::Open;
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
        if c.txq_bytes + len > 2 * *WINDOW as usize {
            c.need |= NEED_ACK;
            return false;
        }
        let mut held = false;
        if len > 0 {
            if head.is_some() {
                segs_range(segs, off, len, |ptr, len| c.txq.push_back(Piece { ptr, len, head: None, own: None }));
                c.txq.back_mut().unwrap().head = head;
                held = true;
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
        let Ok(found) = self.lookup(true, key, whole, true) else { return };
        let Some(tok) = found.or_else(|| self.open_udp(key)) else {
            self.port.release(&(true, key), self.pair);
            return;
        };
        let u = self.udp.get_mut(&tok).unwrap();
        u.foreign = if self.from.is_some() { u.foreign + 1 } else { u.foreign.saturating_sub(1) };
        if u.foreign >= MOVE_AFTER {
            self.moving = Some(tok);
        }
        u.used = self.now;
        self.iov.clear();
        segs_iov(whole, off, len, &mut self.iov);
        // Errors (full socket, earlier ICMP error) lose the datagram, as a
        // network would.
        unsafe { libc::writev(u.sock.as_raw_fd(), self.iov.as_ptr(), self.iov.len().min(1024) as i32) };
    }

    fn open_udp(&mut self, key: Key) -> Option<u64> {
        let dst = self.target(key.2, key.3)?;
        if self.udp.len() >= MAX_UDP {
            let oldest = self.udp.iter().min_by_key(|(_, u)| u.used).map(|(&t, _)| t)?;
            self.close_udp(oldest);
        }
        let any: SocketAddr = if dst.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let sock = UdpSocket::bind(any).and_then(|s| s.connect(dst).and_then(|()| s.set_nonblocking(true)).map(|()| s)).ok()?;
        self.add_udp(Udp { key, mac: self.guest_mac, sock, used: self.now, foreign: 0 })
    }

    fn add_udp(&mut self, u: Udp) -> Option<u64> {
        let tok = UDP_BIT | self.next_tok;
        self.next_tok += 1;
        if epoll_add(self.epoll.as_raw_fd(), u.sock.as_raw_fd(), libc::EPOLLIN as u32, tok).is_err() {
            self.port.release(&(true, u.key), self.pair);
            return None;
        }
        self.udp_keys.insert(u.key, tok);
        self.udp.insert(tok, u);
        Some(tok)
    }

    fn close_udp(&mut self, tok: u64) {
        if let Some(u) = self.udp.remove(&tok) {
            self.udp_keys.remove(&u.key);
            self.port.release(&(true, u.key), self.pair);
        }
    }

    fn udp_readable(&mut self, tok: u64) {
        let Some(u) = self.udp.get_mut(&tok) else { return };
        u.used = self.now;
        self.junk.resize(self.junk.len().max(65536), 0);
        for _ in 0..32 {
            // An error is consumed by reading it; the flow stays usable.
            let Ok(n) = u.sock.recv(&mut self.junk) else { break };
            if n + IP4 + UDP > usize::from(MTU) || self.frames.len() >= MAX_FRAMES {
                continue;
            }
            let (guest, remote) = ((u.key.0, u.key.1), (u.key.2, u.key.3));
            self.frames.push_back(wire::udp_frame((u.mac, OUR_MAC), remote, guest, &self.junk[..n]));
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

    fn service_all(&mut self, rx: &VringRwLock, txq: &mut Queue, idle: bool) -> bool {
        let nothing = self.work.is_empty() && self.starved.is_empty() && self.frames.is_empty() && self.orphans.is_empty();
        if nothing {
            self.signal_tx(txq, idle);
            return false;
        }
        let port = self.port.clone();
        let mut side = port.pairs[self.pair].rx.lock().unwrap();
        let rxq = &mut Queue { st: rx.get_mut(), mem: txq.mem, map: txq.map, ring: None, signalled: &mut side.signalled, dry: None };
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
            let merge = self.has(vn::VIRTIO_NET_F_MRG_RXBUF);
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
                match Writer::new() {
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
            if c.written(want, res, &mut self.orphans, &mut self.stats).is_err() {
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
            && c.flush(self.tx_batch, &mut self.iov, done, &mut self.stats).and_then(|()| c.sync_socket(idle, self.peek_off, self.discard)).is_err()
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
            let _ = c.sync_socket(true, self.peek_off, 0);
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
            let opts = wire::syn_options(OUR_MSS, scale);
            let flags = if first { SYN } else { SYN | ACK };
            let seq = c.snd_una;
            if first {
                c.mac = self.port.guest.lock().unwrap().0; // the guest may have shown up since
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
        let start = rxq.st.get_queue().next_avail();
        let (mut segs, mut chains) = (Vec::new(), Vec::new());
        let need = HDRS + opts.len();
        if rxq.take(need, self.has(vn::VIRTIO_NET_F_MRG_RXBUF), &mut segs, &mut chains) < need {
            rxq.st.get_queue_mut().set_next_avail(start);
            return false;
        }
        self.write_headers(tok, &segs, opts, &Out { seq, flags, payload: 0, gso: 0, bufs: chains.len() });
        rxq.publish(&fill(&chains, need));
        self.stats.rx_pkts += 1;
        true
    }

    /// Fills in all headers of a packet whose payload is already in place.
    fn write_headers(&mut self, tok: u64, segs: &[Seg], opts: &[u8], o: &Out) {
        let partial = self.has(vn::VIRTIO_NET_F_GUEST_CSUM);
        let c = self.tcp.get_mut(&tok).unwrap();
        let (src, dst) = (c.key.2, c.key.0);
        let l4_len = TCP + opts.len() + o.payload;
        let mut b = [0u8; HDRS + 16];
        let hlen = HDRS + opts.len();
        if partial {
            b[0] = vn::VIRTIO_NET_HDR_F_NEEDS_CSUM as u8;
            b[6..8].copy_from_slice(&((ETH + IP4) as u16).to_le_bytes());
            b[8..10].copy_from_slice(&16u16.to_le_bytes());
        }
        if o.gso > 0 {
            b[1] = vn::VIRTIO_NET_HDR_GSO_TCPV4 as u8;
            b[2..4].copy_from_slice(&((hlen - VNET) as u16).to_le_bytes());
            b[4..6].copy_from_slice(&(o.gso as u16).to_le_bytes());
        }
        b[10..12].copy_from_slice(&(o.bufs as u16).to_le_bytes());
        let p = &mut b[VNET..];
        wire::eth(p, c.mac, OUR_MAC, wire::ETHERTYPE_IP4);
        wire::ip4(&mut p[ETH..], src, dst, wire::PROTO_TCP, IP4 + l4_len);
        let t = &mut p[ETH + IP4..];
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
            let mut d = vec![0u8; o.payload];
            segs_read(segs, hlen, &mut d);
            sum = wire::sum(wire::sum(sum, &t[..TCP + opts.len()]), &d);
        }
        let csum = if partial { wire::fold(sum) } else { !wire::fold(sum) };
        t[16..18].copy_from_slice(&csum.to_be_bytes());
        segs_write(segs, 0, &b[..hlen]);
    }

    /// Moves one batch of payload from the host socket into the guest's RX
    /// buffers; false when out of buffers.
    fn send_data(&mut self, tok: u64, rxq: &mut Queue) -> io::Result<bool> {
        let merge = self.has(vn::VIRTIO_NET_F_MRG_RXBUF);
        let tso = self.has(vn::VIRTIO_NET_F_GUEST_TSO4) && self.has(vn::VIRTIO_NET_F_GUEST_CSUM);
        let c = self.tcp.get_mut(&tok).unwrap();
        if !c.readable || c.eof || c.fin_acked {
            return Ok(true);
        }
        let inflight = c.inflight() as usize;
        let mss = c.mss;
        let packet = if tso { (65535 - IP4 - TCP) / mss * mss } else { mss };
        let wnd = c.snd_wnd as usize;
        let mut room = wnd.saturating_sub(c.reserve as usize).min(self.max_inflight).saturating_sub(inflight);
        if inflight == 0 {
            // Its acknowledgment brings the next look at the window.
            room = room.max(wnd.min(packet));
        }
        if room == 0 || (room < c.mss && inflight > 0) {
            self.stats.window_full += 1;
            return Ok(true); // the next acknowledgment brings it back
        }
        let mut want = room.min(self.rx_batch);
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
        let mut skip = 0;
        if !self.peek_off {
            // Peeking always starts at the head of the queue there.
            skip = c.discard + inflight;
            self.junk.resize(self.junk.len().max(256 << 10), 0);
            let mut left = skip;
            while left > 0 {
                let n = left.min(self.junk.len());
                iov.push(libc::iovec { iov_base: self.junk.as_mut_ptr().cast(), iov_len: n });
                left -= n;
            }
        }

        // Lay out packets over the available buffers, then fill them all with
        // one call.
        let start = rxq.st.get_queue().next_avail();
        let mut chains: Vec<(u16, usize)> = Vec::new();
        let mut packets: Vec<(usize, usize, usize, usize)> = Vec::new(); // seg, chain range, payload
        let mut total = 0;
        let mut dry = false;
        while total < want && iov.len() < 900 {
            let need = HDRS + packet.min(want - total);
            let (s0, c0) = (segs.len(), chains.len());
            let got = rxq.take(need, merge, &mut segs, &mut chains);
            dry = got < need && (merge || chains.len() == c0);
            if got <= HDRS {
                segs.truncate(s0);
                chains.truncate(c0);
                break;
            }
            let payload = got.min(need) - HDRS;
            segs_iov(&segs[s0..], HDRS, payload, &mut iov);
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
            msg.msg_iov = iov.as_mut_ptr();
            msg.msg_iovlen = iov.len().min(1024) as _;
            let n = loop {
                let n = unsafe { libc::recvmsg(c.fd.as_raw_fd(), &mut msg, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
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
            } else if n as usize > skip {
                left = n as usize - skip;
                // Edge-triggered: a short read drained the socket, unless the
                // end of the stream is still to be read.
                c.readable = left == total || c.hup;
            } else if c.hup {
                c.eof = true;
            } else {
                // Without a peek offset, "nothing new" and the end of the
                // stream look alike until the hang-up event arrives.
                c.eof = self.peek_off;
                c.readable = false;
            }
            self.stats.rx_bytes += left as u64;
            if left > 0 && c.snd_una == c.snd_max {
                c.sent_at = self.now;
            }
            if left > 0 && c.readable {
                mark(&mut self.work, tok, c);
            }
            for &(s0, c0, c1, cap) in &packets {
                if left == 0 {
                    break;
                }
                let payload = cap.min(left);
                left -= payload;
                let filled = fill(&chains[c0..c1], HDRS + payload);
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
        rxq.st.get_queue_mut().set_next_avail(start.wrapping_add(used.len() as u16));
        rxq.publish(&used);
        if dry && res.is_ok() && self.tcp[&tok].readable {
            res = Ok(false);
        }
        self.segs = segs;
        self.iov = iov;
        res
    }
}

struct Backend {
    /// One per queue pair.
    devs: Vec<Mutex<Dev>>,
    exit: (EventConsumer, EventNotifier),
}

impl VhostUserBackend for Backend {
    type Bitmap = ();
    type Vring = VringRwLock;

    fn num_queues(&self) -> usize {
        NUM_QUEUES
    }

    fn max_queue_size(&self) -> usize {
        1024
    }

    fn features(&self) -> u64 {
        let net = [
            vn::VIRTIO_NET_F_CSUM,
            vn::VIRTIO_NET_F_GUEST_CSUM,
            vn::VIRTIO_NET_F_GUEST_TSO4,
            vn::VIRTIO_NET_F_HOST_TSO4,
            vn::VIRTIO_NET_F_MRG_RXBUF,
            // QEMU serves the control queue itself.
            vn::VIRTIO_NET_F_CTRL_VQ,
            vn::VIRTIO_NET_F_MQ,
            VIRTIO_RING_F_INDIRECT_DESC,
            VIRTIO_RING_F_EVENT_IDX,
            VIRTIO_F_VERSION_1,
        ];
        // QEMU cannot enable queues without PROTOCOL_FEATURES.
        net.iter().fold(VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits(), |f, b| f | 1 << b)
    }

    fn queues_per_thread(&self) -> Vec<u64> {
        (0..MAX_PAIRS).map(|p| 0b11 << (2 * p)).collect()
    }

    fn acked_features(&self, features: u64) {
        for dev in &self.devs {
            let mut dev = dev.lock().unwrap();
            dev.features = features;
            dev.me().rx.lock().unwrap().features = features;
        }
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::MQ
    }

    fn set_event_idx(&self, _enabled: bool) {}

    fn update_memory(&self, mem: GuestMemoryAtomic<GuestMemoryMmap>) -> io::Result<()> {
        for r in mem.memory().iter() {
            // Only a hint; needs shmem_enabled=advise on the host.
            unsafe { libc::madvise(r.as_ptr().cast(), r.len() as usize, libc::MADV_HUGEPAGE) };
        }
        for dev in &self.devs {
            let mut dev = dev.lock().unwrap();
            dev.release_held();
            dev.held_mem = None;
            dev.me().rx.lock().unwrap().mem = Some(mem.clone());
            dev.mem = Some(mem.clone());
        }
        Ok(())
    }

    fn stop_vring(&self, index: u32) -> io::Result<()> {
        let index = index as usize;
        self.devs[index / 2].lock().unwrap().stop_vring(index % 2);
        Ok(())
    }

    fn exit_event(&self, _thread_index: usize) -> Option<(EventConsumer, EventNotifier)> {
        Some((self.exit.0.try_clone().ok()?, self.exit.1.try_clone().ok()?))
    }

    fn handle_event(&self, event: u16, _evset: EventSet, vrings: &[VringRwLock], thread: usize) -> io::Result<()> {
        // Events and vrings are numbered per thread.
        let mut dev = self.devs[thread].lock().unwrap();
        if usize::from(event) == RXQ {
            dev.me().wake_waiters();
        }
        dev.run(vrings);
        Ok(())
    }
}

/// Serves all guests forever; a new device is created for every frontend
/// (QEMU) connection.
pub fn serve(guests: Vec<Guest>, cfg: Config) -> ! {
    // One descriptor per guest connection.
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
            l.rlim_cur = l.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
    if !probe_peek_off() {
        eprintln!("netd: this kernel has no SO_PEEK_OFF for TCP (Linux 6.9): host-to-guest transfers will be slower");
    }
    let net = Net::new(guests.iter().map(|g| g.ip));
    std::thread::scope(|s| {
        for (i, g) in guests.into_iter().enumerate() {
            let (net, cfg) = (&net, &cfg);
            s.spawn(move || {
                let forwards = Arc::new(g.forwards);
                loop {
                    if let Err(e) = serve_once(&g.socket, cfg, net, i, forwards.clone()) {
                        eprintln!("netd: vhost-user-net: {}: {e}", g.socket);
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    net.detach(i);
                }
            });
        }
    });
    unreachable!("the guest threads never end")
}

fn serve_once(socket: &str, cfg: &Config, net: &Arc<Net>, index: usize, forwards: Arc<Forwards>) -> io::Result<()> {
    let exit = new_event_consumer_and_notifier(EventFlag::NONBLOCK)?;
    let devs = (0..MAX_PAIRS).map(|p| Dev::new(cfg, net.clone(), index, p, forwards.clone())).collect::<io::Result<Vec<_>>>()?;
    let epfds: Vec<_> = devs.iter().map(|d| d.epoll.as_raw_fd()).collect();
    let backend = Arc::new(Backend { devs: devs.into_iter().map(Mutex::new).collect(), exit });
    let mut daemon = VhostUserDaemon::new("netd-net".into(), backend, GuestMemoryAtomic::new(GuestMemoryMmap::new()))
        .map_err(|e| io::Error::other(format!("{e:?}")))?;
    for (h, epfd) in daemon.get_epoll_handlers().into_iter().zip(epfds) {
        h.register_listener(epfd, EventSet::IN, u64::from(EPOLL_EVENT))?;
    }
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket)?;
    let ip = net.ports[index].ip;
    eprintln!("netd: vhost-user-net listening on {socket} (guest {ip}, gateway {}, dns {})", cfg.gateway, cfg.dns);
    let (qemu, _) = listener.accept()?;
    // Only one frontend at a time; others are refused until it leaves.
    drop(listener);
    // The daemon can only connect to a path, so meet it at a private one.
    let inner = format!("{socket}.netd");
    let _ = std::fs::remove_file(&inner);
    let meet = UnixListener::bind(&inner)?;
    let started = daemon.start_client(&inner);
    let _ = std::fs::remove_file(&inner);
    let err = |e| io::Error::other(format!("{e:?}"));
    started.map_err(err)?;
    let (session, _) = meet.accept()?;
    let relayed = filter::relay(qemu, session);
    match daemon.wait() {
        Ok(()) | Err(DaemonError::HandleRequest(VhostUserError::Disconnected | VhostUserError::PartialMessage)) => relayed,
        Err(e) => Err(err(e)),
    }
}

#[cfg(test)]
mod tests;
