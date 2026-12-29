//! What a worker does for its queue pair: the main loop, timers, and the life of the device.
//! `packets` takes apart what the guest sends, `receive` and `send` are the two directions of
//! TCP, `open` begins and ends connections, `datagrams` has UDP and pings, and `between` passes
//! packets to other guests and other workers.

use super::*;

mod between;
mod datagrams;
mod open;
mod packets;
mod receive;
mod send;
#[cfg(test)]
mod tests;

use between::*;
pub use datagrams::Udp;
use datagrams::*;
use send::*;

/// With such guests: host payload read before there are buffers for it, at
/// most and with one call. With a pumped card: passes with work at hand for
/// each look for new events.
pub const READ_AHEAD: usize = 512 << 10;
pub const READ_AHEAD_ONCE: usize = 256 << 10;
pub const PUMPED_PASSES: u64 = 64;
pub const FAST_TICK: Duration = Duration::from_millis(10);
pub const SLOW_TICK: Duration = Duration::from_secs(5);
/// How often guests are told of IPv6 again, well before they forget it.
pub const ANNOUNCE: Duration = Duration::from_secs(icmp::ROUTE_SECS as u64 / 3);
/// How often busy downloads are spread over the workers, and what is busy.
pub const BALANCE: Duration = Duration::from_millis(20);
pub const BUSY_BYTES: u32 = 96 << 10;
/// A connection stays this long before it is moved to spread the load.
pub const SETTLE: Duration = Duration::from_millis(200);
/// Longest stretch of work before others get a chance at the locks.
pub const MAX_POLL: Duration = Duration::from_millis(1);

/// How the device of a guest of this program (`vm::vz`) does its share of the work.
#[derive(Clone, Copy)]
pub struct Pump {
    /// Returns whether there was work. With `true` for the last look before
    /// this thread sleeps; the device then kicks when there is more.
    pub run: extern "C" fn(*mut libc::c_void, bool) -> bool,
    pub device: *mut libc::c_void,
}

/// Counters printed every second when NETD_STATS is set.
#[derive(Default, Debug)]
pub struct Stats {
    wakeups: u64,
    passes: u64,
    events: u64,
    /// Guest packets, those copied because the TX ring was too full to hold
    /// them, and writes to host sockets, incl. how often one was full.
    tx_pkts: u64,
    tx_copied: u64,
    /// Backlogs copied because the host took nothing or little.
    tx_unheld: u64,
    pub tx_bytes: u64,
    pub tx_writes: u64,
    pub tx_full: u64,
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

/// A flow that is to go to another worker.
#[derive(Clone, Copy)]
pub enum Moving {
    Tcp(TcpId),
    Udp(UdpId),
}

pub struct Dev {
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
    moving: Option<Moving>,
    balanced_at: Instant,
    fwd: VecDeque<Passing>,
    /// Ports without room for them, and when that began.
    full: HashMap<PortId, Instant>,
    /// When a packet was last passed to another guest or worker.
    fwd_at: Option<Instant>,

    /// The backlog's pieces point into this.
    mem: Option<Arc<Mem>>,
    /// Guest packets held by the backlogs.
    held: usize,
    /// How many of them connections may hold, so that acknowledgements get in.
    hold: usize,
    vrings: [Arc<Mutex<Vring>>; 2],
    /// Signalled when the guest has added buffers to a queue.
    kicks: [Option<OwnedFd>; 2],
    /// The last forward that is being watched.
    listening: ForwardId,
    tx_signalled: Option<u16>,
    /// The TX queue was stopped after processing some packets.
    stopped: bool,
    features: Features,
    guest_mac: Mac,
    mac_warned: bool,

    pub poller: Arc<Poller>,
    pub waker: Arc<Waker>,
    events: Vec<Event>,
    /// The current timer interval and its end.
    tick: Option<(Duration, Instant)>,
    now: Instant,
    peek_off: bool,
    /// Buffers are not the guest's own memory; someone copies from them next.
    pub bounce: bool,
    /// They are, of a card that lends them.
    pub lent: bool,
    pub window: u32,
    /// Moves packets between the guest's queues and ours, on this thread.
    pub pump: Option<Pump>,
    tx_batch: usize,
    rx_batch: usize,
    discard: usize,
    max_inflight: usize,
    ack_bytes: usize,
    late_irq: bool,
    no_reserve: bool,
    gather: Duration,
    gather_bytes: usize,
    /// Print the state of busy connections, too.
    stats_conns: bool,
    next_tok: u64,
    next_port: u16,
    /// Queue pair that got the last forwarded connection.
    last_pair: usize,
    isn: Seq,

    tcp: HashMap<TcpId, Tcp>,
    tcp_flows: HashMap<Flow, TcpId>,
    udp: HashMap<UdpId, Udp>,
    udp_flows: HashMap<Flow, UdpId>,
    /// Those from outside, by forward.
    peers: HashMap<(ForwardId, SocketAddr), UdpId>,
    frames: VecDeque<Vec<u8>>,
    /// Connections to service now / when RX buffers arrive / before sleeping.
    work: Vec<TcpId>,
    starved: Vec<TcpId>,
    /// They may be because others have to get buffers first.
    leaves: bool,
    later: Vec<TcpId>,
    /// Descriptors of dropped connections, to be given back.
    orphans: Vec<Used>,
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
    pub fn new(cfg: &Config, net: Arc<Net>, port: Arc<Port>, pair: usize, forwards: Arc<Forwards>) -> io::Result<Self> {
        let poller = Arc::new(Poller::new()?);
        let waker = Arc::new(Waker::new(&poller, Token::Wake.into())?);
        let vrings = [(); 2].map(|()| Arc::new(Mutex::new(Vring::default())));
        port.pairs[pair].inbox.reset(Some(waker.clone()));
        if pair == 0 {
            *forwards.waker.lock().unwrap() = Some(waker.clone());
        }
        port.pairs[pair].rx.lock().unwrap().vring = Some(vrings[Queue::Rx as usize].clone());
        Ok(Dev {
            stats: Stats::default(),
            stats_at: std::env::var_os("NETD_STATS").map(|_| Instant::now()),
            lease: Lease { guest: port.ip, gateway: cfg.gateway, dns: cfg.dns, prefix: cfg.prefix, mtu: cfg.mtu },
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
            full: HashMap::new(),
            fwd_at: None,
            mem: None,
            held: 0,
            hold: 0,
            vrings,
            kicks: [None, None],
            listening: ForwardId(0),
            tx_signalled: None,
            stopped: false,
            features: Features::default(),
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
            gather: Duration::from_micros(knob("NETD_GATHER", GATHER_US) as u64),
            gather_bytes: knob("NETD_GATHER_BYTES", GATHER_BYTES),
            late_irq: knob("NETD_LATE_IRQ", 0) != 0,
            next_tok: 1,
            // The guest may still have connections of an earlier netd.
            next_port: os::random() as u16,
            last_pair: MAX_PAIRS - 1,
            isn: Seq(os::random()),
            tcp: HashMap::new(),
            tcp_flows: HashMap::new(),
            udp: HashMap::new(),
            udp_flows: HashMap::new(),
            peers: HashMap::new(),
            frames: VecDeque::new(),
            work: Vec::new(),
            starved: Vec::new(),
            leaves: false,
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

    fn has(&self, feature: Features) -> bool {
        self.features.has(feature)
    }

    pub fn vring(&self, queue: Queue) -> MutexGuard<'_, Vring> {
        self.vrings[queue as usize].lock().unwrap()
    }

    pub fn set_features(&mut self, features: Features) {
        self.features = features;
        self.me().rx.lock().unwrap().features = features;
        for q in Queue::BOTH {
            self.vring(q).event_idx = features.has(Features::EVENT_IDX);
        }
    }

    pub fn set_memory(&mut self, mem: Arc<Mem>) {
        self.release_held();
        self.me().rx.lock().unwrap().mem = Some(mem.clone());
        self.mem = Some(mem);
    }

    pub fn start_queue(&mut self, queue: Queue, kick: Option<OwnedFd>) -> io::Result<()> {
        if let Some(fd) = &kick {
            self.poller.add(fd.as_raw_fd(), Watch::Read, Token::Kick(queue).into())?;
        }
        if let Some(old) = std::mem::replace(&mut self.kicks[queue as usize], kick) {
            self.poller.remove(old.as_raw_fd());
        }
        let mem = self.mem.clone().unwrap_or_default();
        let mut v = self.vring(queue);
        let ring = v
            .ring(&mem)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "vhost-user: queue is not in guest memory"))?;
        v.next_used = ring.used_idx();
        v.ready = true;
        Ok(())
    }

    /// Returns where the queue is to continue.
    pub fn stop_queue(&mut self, queue: Queue) -> u16 {
        self.stop_vring(queue);
        if let Some(old) = self.kicks[queue as usize].take() {
            self.poller.remove(old.as_raw_fd());
        }
        let mut v = self.vring(queue);
        v.ready = false;
        v.call = None;
        v.next_avail
    }

    /// Works until there is nothing to do, or for long enough; then returns
    /// true to be called again soon. Takes the events that ended the wait.
    pub fn run(&mut self, events: &[Event]) -> bool {
        self.now = Instant::now();
        self.handle_events(events);
        let Some(mem) = self.mem.clone() else { return false };
        let mut sig = self.tx_signalled;
        let vrings = self.vrings.clone();
        let again = {
            let mut txq = Virtqueue::new(&vrings[Queue::Tx as usize], &mem, &mut sig);
            // The driver only starts over at zero after a guest reset, which
            // ended all of its connections.
            if std::mem::take(&mut self.stopped) && txq.st.next_avail == 0 {
                self.guest_restarted();
            }
            self.run_queues(&vrings[Queue::Rx as usize], &mut txq)
        };
        self.tx_signalled = sig;
        self.print_stats();
        again
    }

    /// When to run at the latest.
    pub fn deadline(&self) -> Option<Instant> {
        self.mem.as_ref()?;
        [self.tick.map(|t| t.1), self.announce_at].into_iter().flatten().min()
    }

    fn run_queues(&mut self, rx: &Mutex<Vring>, txq: &mut Virtqueue) -> bool {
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
            if self.pair == 0 && self.listening.0 != self.forwards.last.load(Ordering::SeqCst) {
                self.take_forwards();
            }
            if self.tick.is_some_and(|t| t.1 <= self.now) {
                self.on_tick();
            }
            if self.announce_at.is_some_and(|t| t <= self.now) {
                self.announce();
                // A guest that netd has come back to has no reason to show it.
                self.ask_address();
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
            eprintln!(
                "netd: stats {}/{} {:?} tcp={} udp={}",
                self.port.ip,
                self.pair,
                self.stats,
                self.tcp.len(),
                self.udp.len()
            );
        }
        if self.stats_conns {
            for c in self.tcp.values().filter(|c| c.snd_una != c.snd_max || c.readable || c.txq_bytes > 0) {
                eprintln!(
                    "netd: conn {:?} {:?} inflight={}/{} wnd={} max={} reserve={} rto={:?} waited={:?} readable={} eof={} hup={} refused={} recover={:?} burst={} mixed={} queued={} discard={} need={:?} mss={} txq={} writable={} writing={}",
                    c.flow,
                    c.state,
                    c.inflight(),
                    (c.snd_max - c.snd_una),
                    c.snd_wnd,
                    c.max_wnd,
                    c.reserve,
                    c.rto,
                    self.now.saturating_duration_since(c.sent_at),
                    c.readable,
                    c.eof,
                    c.hup,
                    c.refused,
                    c.recover.map(|r| r - c.snd_una),
                    c.burst,
                    c.mixed,
                    c.queued,
                    c.discard,
                    c.need,
                    c.mss,
                    c.txq_bytes,
                    c.writable,
                    c.writing
                );
            }
            let v = self.vring(Queue::Rx);
            let avail = self.mem.as_ref().and_then(|m| v.ring(m)).map(|r| r.avail_idx());
            eprintln!(
                "netd: queue {} rx next={} avail={avail:?} starved={} work={} tick={:?}",
                self.pair,
                v.next_avail,
                self.starved.len(),
                self.work.len(),
                self.tick
            );
        }
        self.stats = Stats::default();
        self.stats_at = Some(Instant::now());
    }

    fn mark(&mut self, tok: TcpId) {
        if let Some(c) = self.tcp.get_mut(&tok) {
            mark(&mut self.work, tok, c);
        }
    }

    fn requeue_starved(&mut self) {
        for tok in std::mem::take(&mut self.starved) {
            self.mark(tok);
        }
    }

    /// Copies held guest packets out and gives their descriptors back: the
    /// queue is about to stop or the memory to go away.
    fn release_held(&mut self) {
        self.reap(true);
        let mut done = std::mem::take(&mut self.orphans);
        for c in self.tcp.values_mut() {
            c.unhold(&mut done);
        }
        // Lost, as on a real network; the sender's TCP repeats them.
        done.extend(self.fwd.drain(..).map(|f| Used::from(f.head)));
        done.extend(self.me().inbox.returned().into_iter().map(Used::from));
        // The others are on loan.
        self.held -= done.len();
        if let (false, Some(mem)) = (done.is_empty(), &self.mem) {
            let mut q = Virtqueue::new(&self.vrings[Queue::Tx as usize], mem, &mut self.tx_signalled);
            q.publish(&done);
            q.signal();
        }
    }

    /// Copies what is on loan from another worker of this guest, whose queue
    /// is about to stop.
    pub fn end_loans(&mut self, pair: usize) {
        self.reap(true);
        for c in self.tcp.values_mut().filter(|c| c.borrows(pair)) {
            c.unhold(&mut self.orphans);
        }
        self.me().inbox.end_loans(pair);
    }

    fn stop_vring(&mut self, queue: Queue) {
        if queue == Queue::Tx {
            self.release_held();
            debug_assert_eq!(self.held, 0, "loans must have ended");
            self.me().inbox.end_term();
            self.held = 0;
            self.stopped = true;
        }
        if queue == Queue::Tx {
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
        self.tcp_flows.clear();
        self.udp.clear();
        self.udp_flows.clear();
        self.peers.clear();
        self.frames.clear();
        self.announce_at = self.announce_at.map(|_| self.now);
        self.work.clear();
        self.starved.clear();
        self.later.clear();
    }

    fn arm_timer(&mut self) {
        if self.tick.is_some_and(|t| t.0 == FAST_TICK) {
            return;
        }
        let outstanding = |c: &Tcp| {
            c.snd_una != c.snd_max
                || c.state == State::SynSent
                || (c.snd_wnd == 0 && (c.readable || c.unsent() > 0))
                || c.holds()
        };
        let left = self.leaves && !(self.starved.is_empty() && self.frames.is_empty());
        let want = if left || !self.fwd.is_empty() || self.tcp.values().any(outstanding) {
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
            let (down, up) = ((c.snd_max - c.seen.0), (c.rcv_nxt - c.seen.1));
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
        let Some((to, l)) = others.map(|(i, p)| (i, p.load.load(Ordering::Relaxed))).min_by_key(|x| x.1) else {
            return;
        };
        if l + 2 <= load {
            self.port.pairs[to].load.fetch_add(1, Ordering::Relaxed);
            self.me().load.fetch_sub(1, Ordering::Relaxed);
            self.migrate(Moving::Tcp(tok), to);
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
                c.need.syn = true;
            } else if c.snd_una != c.snd_max {
                self.stats.retransmits += 1;
                c.rewind();
                if c.snd_wnd == 0 {
                    // Nothing can be sent. The guest may have opened the
                    // window and the report been overtaken by an older one.
                    c.need.probe = true;
                }
            } else if c.snd_wnd == 0 && (c.readable || c.unsent() > 0) {
                c.need.probe = true;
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
        let idle: Vec<UdpId> = self
            .udp
            .iter()
            .filter(|(_, u)| now.saturating_duration_since(u.used) > UDP_IDLE)
            .map(|(&t, _)| t)
            .collect();
        for tok in idle {
            self.close_udp(tok);
        }
        self.balance();
    }

    fn pump(&self, sleep: bool) -> bool {
        self.pump.is_some_and(|p| (p.run)(p.device, sleep))
    }

    fn poll_sockets(&mut self) {
        let mut events = std::mem::take(&mut self.events);
        self.poller.wait(&mut events, Some(Duration::ZERO));
        self.handle_events(&events);
        self.events = events;
    }

    fn tcp_event(&mut self, tok: TcpId, ev: &Event) {
        let Some(c) = self.tcp.get_mut(&tok) else { return };
        if c.state == State::Connecting {
            if ev.writable {
                match so_error(c.fd.as_raw_fd()) {
                    0 => self.connected(tok),
                    _ => self.abort(tok, true),
                }
            }
            return;
        }
        c.hup |= ev.hup;
        c.readable |= ev.readable;
        c.writable |= ev.writable;
        c.drained |= ev.writable;
        mark(&mut self.work, tok, c);
    }

    fn handle_events(&mut self, events: &[Event]) {
        self.stats.events += events.len() as u64;
        for ev in events {
            match Token::from(ev.tok) {
                Token::Tcp(tok) => self.tcp_event(tok, ev),
                Token::Udp(tok) => self.udp_readable(tok),
                Token::Listener(id) => self.accept_forward(id),
                Token::Kick(queue) => {
                    if let Some(fd) = &self.kicks[queue as usize] {
                        os::drain(fd.as_raw_fd());
                    }
                    if queue == Queue::Rx {
                        self.me().wake_waiters();
                    }
                }
                Token::Wake => self.waker.clear(),
            }
        }
    }
}
