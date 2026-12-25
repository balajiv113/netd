//! User-mode networking for VMs that ends the guests' TCP connections itself.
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
//! Several guests form one network (see `ports`).
//! Packets between them are copied once, from the sender's buffers into the
//! receiver's, and keep their offload metadata, so 64 KiB segments cross as
//! they are. While a receiver has no buffers its packets wait in the sender's
//! TX ring for a moment instead of being lost.
//!
//! Everything in guest memory is untrusted: descriptors are bounds-checked by
//! `vm::ring`, and headers are copied out before they are looked at.

mod connection;
mod device;
mod forwards;
mod kept;
#[cfg(test)]
mod network_tests;
mod ports;
mod queue;
mod switch;
mod token;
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

use serde::{Deserialize, Serialize};

use crate::protocol::checksum::Sum;
use crate::protocol::dhcp::{self, Lease};
use crate::protocol::ethernet::{self, EtherType, Mac, Macs};
use crate::protocol::ip::{self, Endpoint, Net6, Protocol};
use crate::protocol::tcp::{self, ACK, FIN, Flags, PSH, RST, SYN, Seq};
use crate::protocol::{ETH, IP4, IP6, TCP, UDP, be16, dns, fragments, icmp, udp};
use crate::system::{self as os, Event, Poller, Waker, Watch, connect_nb, errno, linger_reset, set_nodelay, set_peek_off, so_error};
use crate::vm::memory::Mem;
use crate::vm::ring::{Chain, Head, Popped, Ring, Used, Vring};
use crate::vm::seg::{Seg, segs_copy, segs_iov, segs_len, segs_range, segs_read, segs_sum, segs_write};
use crate::vm::virtio::{Features, Header as VirtioHeader, Queue, VNET};
use crate::vm::{self, Link};
use connection::*;
pub use device::Dev;
use device::*;
use kept::{Kept, Spare};
use ports::{Data, Loan, Msg, Pair, Port};
pub use ports::{Net, PortId};
use queue::*;
use token::{ForwardId, TcpId, Token, UdpId};
use writer::Writer;

#[cfg(target_os = "macos")]
pub use device::Pump;
pub use forwards::*;
pub use switch::*;

/// Queue pairs offered per guest; QEMU's `queues=` picks how many are used.
pub const MAX_PAIRS: usize = 8;
/// virtio-net, Ethernet, IPv4 and TCP headers in front of the payload; `hdrs`
/// has them for either IP.
const HDRS: usize = VNET + ETH + IP4 + TCP;
/// Offered over DHCP. With 64 KiB segments either way the MTU does not limit
/// throughput much, but a large one lets the guest's congestion window, which
/// counts segments, open at once.
pub const MTU: u16 = 65520;
pub const OUR_MAC: Mac = Mac([0x52, 0x55, 0x0a, 0x00, 0x05, 0x02]);
/// Receive window per connection, and its scale.
const DEFAULT_WINDOW: u32 = 2 << 20;
/// If guests of `vz` lend us their own buffers; they have more under way.
const LENT_WINDOW: u32 = 8 << 20;
/// Data packets that arrive for another worker before the flow moves.
const MOVE_AFTER: u32 = 16;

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

/// The most payload that fits into one packet for a guest which takes segments
/// of `mss` and has the rest cut by its virtio device.
fn largest_packet(ip: &IpAddr, mss: usize) -> usize {
    (65535 - ip::len(ip) - TCP) / mss * mss
}

/// The segment size to ask a peer on this host for, or 0. Loopback delivers up
/// to 64 KiB at once, in whole segments. If that is a little more than fits into
/// a packet, every other packet for the guest has just the few bytes left over.
fn segment(guest: &IpAddr, mss: u16) -> u16 {
    /// Linux takes no larger ones (MAX_TCP_WINDOW).
    const LIMIT: usize = 32767;
    static OPTIONS: LazyLock<usize> = LazyLock::new(os::tcp_options);
    static ON: LazyLock<bool> = LazyLock::new(|| knob("NETD_SEGMENT", 1) != 0);
    if !cfg!(target_os = "linux") || !*ON {
        return 0;
    }
    let packet = largest_packet(guest, usize::from(mss.clamp(536, our_mss(guest))));
    (packet / packet.div_ceil(LIMIT - *OPTIONS) + *OPTIONS) as u16
}

/// A size that experiments can vary through the environment.
pub fn knob(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Receive window offered to the guest.
pub fn window(lent: bool) -> u32 {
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

/// What the guest's address is until its first packet.
const UNKNOWN: Mac = Mac::BROADCAST;
/// The two ends of a connection or an exchange of datagrams, as the guest sees
/// it. Pings have their number as the guest's port, and 0 as the other.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Flow {
    guest: Endpoint,
    remote: Endpoint,
}
