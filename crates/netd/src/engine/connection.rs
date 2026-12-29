//! The state of one TCP connection, without any input or output of packets: windows,
//! acknowledgments, retransmission, and what waits to be written to the socket.

use super::*;

/// Acknowledged bytes / acknowledgments after which data leaves the socket.
pub const DISCARD_BYTES: usize = 128 << 10;
/// How long packets on one queue may be overtaken by those on another before
/// the guest is told of a gap.
pub const GAP_WAIT: Duration = Duration::from_millis(2);
/// Packets kept meanwhile: enough for a whole window of the usual size.
const MAX_AHEAD: usize = 4096;
/// With IPv4.
pub const OUR_MSS: u16 = MTU - (IP4 + TCP) as u16;
pub const WSCALE: u8 = 7;
pub const DISCARD_ACKS: u32 = 16;
/// Delay before the first acknowledgment-less retransmission.
pub const RTO: Duration = Duration::from_millis(300);
/// The same once connected: the guest is microseconds away, and what is sent
/// again too early is a single packet.
pub const DATA_RTO: Duration = Duration::from_millis(20);
/// How often the unused part of a guest's window gets smaller again.
pub const RESERVE_DECAY: Duration = Duration::from_millis(200);
pub const MAX_RTO: Duration = Duration::from_secs(5);
pub const SYN_TRIES: u32 = 6;

/// Packets that a connection owes the guest.
#[derive(Clone, Copy, Default, Debug)]
pub struct Need {
    /// SYN or SYN|ACK, depending on the state.
    pub syn: bool,
    pub ack: bool,
    /// One that makes the guest tell its window.
    pub probe: bool,
}

pub fn mark(work: &mut Vec<TcpId>, tok: TcpId, c: &mut Tcp) {
    if !c.queued {
        c.queued = true;
        work.push(tok);
    }
}

/// Guest payload waiting for its host socket: a part of a guest packet, or
/// (`own`) a copy of it.
pub struct Piece {
    pub ptr: *const u8,
    pub len: usize,
    /// Set on the last piece of a packet: the TX descriptor to give back.
    pub head: Option<Head>,
    /// The same if the packet came through another queue.
    pub loan: Option<Box<Loan>>,
    pub own: Option<Box<[u8]>>,
}

impl Piece {
    pub fn copied(data: Vec<u8>) -> Self {
        let own = data.into_boxed_slice();
        Piece { ptr: own.as_ptr(), len: own.len(), head: None, loan: None, own: Some(own) }
    }
}

/// Size of all headers in front of payload.
pub fn hdrs(flow: &Flow) -> usize {
    HDRS - IP4 + ip::len(&flow.guest.ip)
}

/// The largest payload of a packet from the guest.
pub fn our_mss(flow: &Flow) -> u16 {
    OUR_MSS - (ip::len(&flow.guest.ip) - IP4) as u16
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Guest SYN seen; the host connect is in progress.
    Connecting,
    /// Host connected; SYN|ACK sent.
    SynAckSent,
    /// Port forward: SYN sent to the guest.
    SynSent,
    Open,
}

/// A packet that has overtaken others.
pub struct Ahead {
    pub seq: Seq,
    pub data: Vec<u8>,
    pub fin: bool,
}

pub struct Tcp {
    pub flow: Flow,
    pub mac: Mac,
    pub fd: OwnedFd,
    pub state: State,
    /// Waits for the guest to accept.
    pub opened: Option<SyncSender<()>>,
    /// If the guest refuses, its IPv6 address is next.
    pub or6: bool,
    pub queued: bool,
    /// On the list of connections to visit before the worker sleeps.
    pub later: bool,
    pub need: Need,

    // guest -> host
    pub irs: Seq,
    pub rcv_nxt: Seq,
    /// Last acknowledgment sent and the right edge of the window sent with it.
    pub acked: Seq,
    pub right: Seq,
    pub our_scale: u8,
    pub txq: VecDeque<Piece>,
    pub txq_bytes: usize,
    /// How much of it was there at the last tick already.
    pub old: usize,
    /// The host is slow to take it: packets are copied until `old` is gone.
    /// Guests limit what is in the queue, so a connection that nobody reads
    /// from would keep all others from sending.
    pub slow: bool,
    /// A writer thread is at work on the front of `txq`.
    pub writing: bool,
    /// The socket became writable during that write.
    pub drained: bool,
    pub writable: bool,
    pub guest_fin: bool,
    pub wr_shut: bool,

    // host -> guest
    pub snd_una: Seq,
    pub snd_nxt: Seq,
    /// Highest sequence number ever sent; ahead of snd_nxt while retransmitting.
    pub snd_max: Seq,
    pub snd_wnd: u32,
    pub scale: u8,
    pub mss: usize,
    pub readable: bool,
    /// The peer has shut down or failed: a short read is not the end.
    pub hup: bool,
    pub eof: bool,
    pub fin_sent: bool,
    pub fin_seq: Option<Seq>,
    pub fin_acked: bool,
    /// Acknowledged bytes still at the head of the socket's receive queue.
    pub discard: usize,
    pub discard_acks: u32,
    /// Without a peek offset: what has been sent from there on. The socket's
    /// queue would have to be read again from its start every time.
    pub kept: Kept,
    /// The socket's peek offset does not match snd_nxt.
    pub peek_fix: bool,
    pub dupacks: u32,
    /// The guest has dropped data that was within its window.
    pub refused: bool,
    /// Largest window seen, the part of it that stays unused since the guest
    /// has refused data, and when that last changed.
    pub max_wnd: u32,
    pub reserve: u32,
    pub reserved_at: Instant,
    /// Retransmitting until this is acknowledged, with this many packets in
    /// flight at most.
    pub recover: Option<Seq>,
    pub burst: usize,
    /// No sooner than this is the next read worth it.
    pub gather: Instant,
    pub sent_at: Instant,
    pub rto: Duration,
    pub tries: u32,
    /// Data packets that came by another worker, less those that did not.
    pub foreign: u32,
    /// The guest's packets come through several queues, so they may overtake
    /// each other.
    pub mixed: bool,
    /// Data that has overtaken other data, in order.
    pub ahead: VecDeque<Ahead>,
    pub ahead_since: Instant,
    /// Bytes of it, and the packet that came last.
    ahead_len: usize,
    ahead_last: Seq,
    /// The guest understands selective acknowledgments.
    pub sack: bool,
    /// snd_max and rcv_nxt at the last look at the load.
    pub seen: (Seq, Seq),
    /// Was moving much data then.
    pub busy: bool,
    pub settled_at: Instant,
    /// The largest window to offer to the guest.
    pub widest: u32,
}

impl Tcp {
    pub fn new(flow: Flow, mac: Mac, fd: OwnedFd, state: State, iss: Seq, now: Instant) -> Self {
        Tcp {
            flow,
            mac,
            fd,
            state,
            opened: None,
            or6: false,
            queued: false,
            later: false,
            need: Need::default(),
            irs: Seq(0),
            rcv_nxt: Seq(0),
            acked: Seq(0),
            right: Seq(0),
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
            gather: now,
            sent_at: now,
            rto: RTO,
            tries: 0,
            foreign: 0,
            mixed: false,
            ahead: VecDeque::new(),
            ahead_since: now,
            ahead_len: 0,
            ahead_last: Seq(0),
            sack: false,
            seen: (iss, Seq(0)),
            busy: false,
            settled_at: now,
            widest: DEFAULT_WINDOW,
        }
    }

    /// Takes over the guest's initial sequence number and options.
    pub fn syn(&mut self, s: &tcp::Header) {
        self.irs = s.seq;
        self.rcv_nxt = s.seq + 1;
        self.acked = self.rcv_nxt;
        self.right = self.rcv_nxt;
        self.seen.1 = self.rcv_nxt;
        self.mss = usize::from(s.mss.unwrap_or(536).clamp(88, our_mss(&self.flow)));
        self.snd_wnd = u32::from(s.wnd);
        self.sack = s.sack;
        if let Some(w) = s.wscale {
            self.scale = w;
            self.our_scale = WSCALE;
        }
    }

    pub fn inflight(&self) -> u32 {
        self.snd_nxt - self.snd_una
    }

    /// Bytes that have been read from the socket, but not sent (again).
    pub fn unsent(&self) -> usize {
        self.kept.len().saturating_sub(self.discard + self.inflight() as usize)
    }

    pub fn max_window(&self) -> u32 {
        if self.our_scale > 0 { self.widest } else { 65535 }
    }

    /// Window to advertise: what the backlog leaves free, never taking back
    /// what was offered before.
    pub fn window(&self) -> u32 {
        let free = self.max_window().saturating_sub(self.txq_bytes as u32);
        let offered = self.right - self.rcv_nxt;
        let offered = if offered > self.widest { 0 } else { offered };
        free.max(offered)
    }

    /// Go back to the first unacknowledged byte. The guest often has what was
    /// sent after the lost packet, and then acknowledges all of it at once,
    /// so start with a single packet.
    pub fn rewind(&mut self) {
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
    pub fn on_ack(&mut self, s: &tcp::Header, len: usize, now: Instant) -> bool {
        let acked = s.ack - self.snd_una;
        if acked > (self.snd_max - self.snd_una) {
            // Overtaken by a later one, or about data that was never sent.
            if !self.mixed || acked < 1 << 31 {
                self.need.ack = true;
            }
            return false;
        }
        let mut wnd = u32::from(s.wnd) << if s.flags.has(SYN) { 0 } else { self.scale };
        let edge = self.snd_una + self.snd_wnd.max(acked);
        if acked > 0 {
            let mut data = acked as usize;
            if self.state == State::SynAckSent {
                self.state = State::Open;
                data -= 1;
            }
            if self.fin_seq.is_some_and(|f| s.ack == f + 1) && !self.fin_acked {
                self.fin_acked = true;
                data -= 1;
            }
            let ahead = acked > self.inflight();
            self.snd_una = s.ack;
            match self.recover {
                Some(r) if r.is_after(s.ack) => self.burst = self.burst.saturating_mul(2),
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
        } else if len == 0 && !s.flags.has(SYN | FIN) && wnd == self.snd_wnd && self.inflight() > 0 {
            // The link keeps packets in order, so these mean a lost one. While
            // recovering they stem from the packets sent before.
            self.dupacks += 1;
            if self.dupacks == 3 && self.recover.is_none() {
                self.rewind();
            }
        }
        if self.mixed && wnd > 0 {
            // Nor does an overtaken window update take anything back.
            wnd = wnd.max((edge - self.snd_una).min(1 << 30));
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
    pub fn flush(
        &mut self,
        batch: usize,
        iov: &mut Vec<libc::iovec>,
        done: &mut Vec<Used>,
        stats: &mut Stats,
    ) -> io::Result<()> {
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
    pub fn gather(&self, batch: usize, iov: &mut Vec<libc::iovec>) -> usize {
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
    pub fn written(
        &mut self,
        want: usize,
        res: Result<usize, i32>,
        done: &mut Vec<Used>,
        stats: &mut Stats,
    ) -> io::Result<()> {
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
            done.extend(p.head.map(Used::from));
            self.txq.pop_front();
        }
        Ok(())
    }

    /// Takes acknowledged data off the socket and repairs its peek offset.
    pub fn sync_socket(
        &mut self,
        now: bool,
        peek_off: bool,
        batch: usize,
        junk: &mut Vec<u8>,
        spare: &mut Spare,
    ) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        if !peek_off {
            self.kept.drop_first(self.discard, spare);
            self.discard = 0;
            self.discard_acks = 0;
            self.peek_fix = false;
            return Ok(());
        }
        let due = now
            || self.peek_fix
            || self.discard >= batch
            || (batch == DISCARD_BYTES && self.discard_acks >= DISCARD_ACKS);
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

    pub fn borrows(&self, pair: usize) -> bool {
        self.txq.iter().any(|p| p.loan.as_ref().is_some_and(|l| l.pair == pair))
    }

    pub fn holds(&self) -> bool {
        self.txq.iter().any(|p| p.own.is_none())
    }

    /// Copies guest packets held by the backlog, collecting their descriptors.
    pub fn unhold(&mut self, done: &mut Vec<Used>) {
        if !self.holds() {
            return;
        }
        let mut data = Vec::with_capacity(self.txq_bytes);
        for p in self.txq.drain(..) {
            // SAFETY: the memory is still mapped (Dev::mem) or owned by p.
            data.extend_from_slice(unsafe { std::slice::from_raw_parts(p.ptr, p.len) });
            done.extend(p.head.map(Used::from));
        }
        self.txq.push_back(Piece::copied(data));
    }

    /// Keeps a packet from beyond a gap: one before it was lost, or is still on
    /// its way through another queue. Returns false once that takes too long.
    pub fn keep_ahead(&mut self, seq: Seq, data: Vec<u8>, fin: bool, now: Instant) -> bool {
        let dist = |s: Seq| s - self.rcv_nxt;
        if dist(seq) > self.widest
            || self.ahead_len + data.len() > self.widest as usize
            || self.ahead.len() >= MAX_AHEAD
        {
            return false;
        }
        self.ahead_last = seq;
        if self.ahead.is_empty() {
            self.ahead_since = now;
        }
        let at = self.ahead.partition_point(|a| dist(a.seq) < dist(seq));
        if self.ahead.get(at).is_none_or(|a| a.seq != seq) {
            self.ahead_len += data.len();
            self.ahead.insert(at, Ahead { seq, data, fin });
        }
        now.saturating_duration_since(self.ahead_since) < GAP_WAIT
    }

    /// Takes in what has become the next data; returns true for a FIN.
    pub fn catch_up(&mut self, now: Instant) -> bool {
        while let Some(&Ahead { seq, ref data, fin }) = self.ahead.front() {
            let old = self.rcv_nxt - seq;
            if old > 1 << 30 {
                self.ahead_since = now;
                return false;
            }
            let (old, len) = (old as usize, data.len());
            let mut d = self.ahead.pop_front().expect("just seen").data;
            self.ahead_len -= len;
            if old < len {
                d.drain(..old);
                self.rcv_nxt += d.len() as u32;
                self.txq_bytes += d.len();
                self.txq.push_back(Piece::copied(d));
            }
            if fin && old <= len {
                self.ahead.clear();
                self.ahead_len = 0;
                return true;
            }
        }
        false
    }

    /// Tells the guest what has arrived beyond a gap, so that it only repeats
    /// what has not. The range with the latest packet goes first.
    pub fn sack_options(&self) -> Vec<u8> {
        if !self.sack || self.ahead.is_empty() {
            return Vec::new();
        }
        let dist = |s: Seq| s - self.rcv_nxt;
        let mut ranges: Vec<(Seq, Seq)> = Vec::new();
        for a in &self.ahead {
            let end = a.seq + a.data.len() as u32;
            match ranges.last_mut() {
                Some(r) if dist(a.seq) <= dist(r.1) => {
                    if dist(end) > dist(r.1) {
                        r.1 = end;
                    }
                }
                _ => ranges.push((a.seq, end)),
            }
        }
        ranges.retain(|r| r.0 != r.1);
        if let Some(i) =
            ranges.iter().position(|r| dist(r.0) <= dist(self.ahead_last) && dist(self.ahead_last) < dist(r.1))
        {
            ranges[..=i].rotate_right(1);
        }
        tcp::sack_options(&ranges)
    }

    /// Resets the host side as well when the socket is closed.
    pub fn linger_reset(&self) {
        linger_reset(self.fd.as_raw_fd());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An open connection whose first byte to the guest has number 1000, and
    /// whose first one from the guest has 500.
    fn open() -> Tcp {
        let flow = Flow {
            guest: Endpoint::new(Ipv4Addr::new(192, 168, 5, 15), 40000),
            remote: Endpoint::new(Ipv4Addr::LOCALHOST, 80),
        };
        let fd = std::fs::File::open("/dev/null").unwrap().into();
        let mut t = Tcp::new(flow, UNKNOWN, fd, State::Open, Seq(1000), Instant::now());
        t.syn(&tcp::Header { wnd: 65535, ..ack(0, 0) });
        t.rcv_nxt = Seq(500);
        t.right = Seq(500);
        t
    }

    fn ack(ack: u32, wnd: u16) -> tcp::Header {
        tcp::Header {
            sport: 40000,
            dport: 80,
            seq: Seq(499),
            ack: Seq(ack),
            hlen: 20,
            flags: ACK,
            wnd,
            mss: None,
            wscale: None,
            sack: false,
        }
    }

    /// As if `n` bytes had been sent.
    fn sent(t: &mut Tcp, n: u32) {
        t.snd_nxt += n;
        t.snd_max = t.snd_nxt;
    }

    #[test]
    fn acknowledged_data_may_leave_the_socket() {
        let mut t = open();
        sent(&mut t, 3000);
        assert!(!t.on_ack(&ack(2000, 65535), 0, Instant::now()));
        assert_eq!((t.discard, t.inflight(), t.recover), (1000, 2000, None));
        // An old one, and one for data that was never sent, change nothing.
        t.on_ack(&ack(1500, 65535), 0, Instant::now());
        t.on_ack(&ack(9000, 65535), 0, Instant::now());
        assert_eq!((t.discard, t.snd_una), (1000, Seq(2000)));
        assert!(t.need.ack);
    }

    #[test]
    fn numbers_wrap_around() {
        let mut t = open();
        (t.snd_una, t.snd_nxt, t.snd_max) = (Seq(u32::MAX - 99), Seq(u32::MAX - 99), Seq(u32::MAX - 99));
        sent(&mut t, 300);
        t.on_ack(&ack(100, 65535), 0, Instant::now());
        assert_eq!((t.discard, t.inflight()), (200, 100));
    }

    #[test]
    fn the_third_repeated_acknowledgment_goes_back() {
        let mut t = open();
        sent(&mut t, 5000);
        for n in 0..3 {
            assert_eq!(t.recover, None, "after {n}");
            t.on_ack(&ack(1000, 65535), 0, Instant::now());
        }
        assert_eq!((t.recover, t.snd_nxt, t.burst), (Some(Seq(6000)), Seq(1000), 1));
        // The guest had the rest already.
        t.on_ack(&ack(6000, 65535), 0, Instant::now());
        assert_eq!((t.recover, t.snd_nxt, t.discard), (None, Seq(6000), 5000));
    }

    #[test]
    fn a_window_that_closes_on_data_means_it_was_refused() {
        let mut t = open();
        t.on_ack(&ack(1000, 65535), 0, Instant::now());
        sent(&mut t, 5000);
        assert!(t.on_ack(&ack(1000, 0), 0, Instant::now()));
        assert!(t.reserve > 0);
        assert!(!t.on_ack(&ack(1000, 0), 0, Instant::now()), "told once");
        t.on_ack(&ack(1000, 65535), 0, Instant::now());
        assert_eq!(t.snd_nxt, Seq(1000));
    }

    #[test]
    fn the_window_never_takes_back_what_it_offered() {
        let mut t = open();
        assert_eq!(t.window(), 65535);
        t.right = t.rcv_nxt + 65535;
        t.txq_bytes = 60000;
        assert_eq!(t.window(), 65535);
        t.right = t.rcv_nxt + 1000;
        assert_eq!(t.window(), 5535);
    }

    #[test]
    fn writes_give_descriptors_back_when_their_packet_is_gone() {
        let mut t = open();
        let data = [0u8; 300];
        for (head, part) in [(None, 0..100), (Some(Head(7)), 100..200), (Some(Head(8)), 200..300)] {
            t.txq.push_back(Piece { ptr: data[part.clone()].as_ptr(), len: part.len(), head, loan: None, own: None });
            t.txq_bytes += part.len();
        }
        let (mut iov, mut done) = (Vec::new(), Vec::new());
        assert_eq!(t.gather(150, &mut iov), 200);
        t.writable = true;
        t.written(300, Ok(150), &mut done, &mut Stats::default()).unwrap();
        assert_eq!((done.len(), t.txq_bytes, t.writable), (0, 150, false));
        t.written(150, Ok(60), &mut done, &mut Stats::default()).unwrap();
        assert_eq!(done, [Used::from(Head(7))]);
        // What is left is copied, so that the guest gets the last one back.
        t.unhold(&mut done);
        assert_eq!((done.len(), t.txq_bytes, t.holds()), (2, 90, false));
    }

    #[test]
    fn overtaken_data_is_put_in_order() {
        let (mut t, now) = (open(), Instant::now());
        t.sack = true;
        assert!(t.keep_ahead(Seq(520), vec![3; 10], true, now));
        assert!(t.keep_ahead(Seq(510), vec![2; 10], false, now));
        assert!(!t.keep_ahead(Seq(510), vec![2; 10], false, now + GAP_WAIT), "waits no longer");
        assert!(!t.catch_up(now), "the first part is missing");
        // It comes with some of the second one.
        t.rcv_nxt = Seq(515);
        assert!(t.catch_up(now));
        let got: Vec<u8> = t.txq.iter().flat_map(|p| p.own.as_deref().unwrap().to_vec()).collect();
        assert_eq!(got, [vec![2; 5], vec![3; 10]].concat());
        assert_eq!(t.rcv_nxt, Seq(530));
    }
}
