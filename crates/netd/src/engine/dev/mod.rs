//! What a worker does for its queue pair: the main loop, timers, and the life of the device.
//! `packets` takes apart what the guest sends, `receive` and `send` are the two directions of
//! TCP, `open` begins and ends connections, `udp` has datagrams and pings, and `between` passes
//! packets to other guests and other workers.

use super::*;

mod between;
mod open;
mod packets;
mod receive;
mod send;
#[cfg(test)]
mod tests;
mod udp;

use between::*;
use send::*;
pub(super) use udp::Udp;
use udp::*;

/// With such guests: host payload read before there are buffers for it, at
/// most and with one call. With a pumped card: passes with work at hand for
/// each look for new events.
pub(super) const READ_AHEAD: usize = 512 << 10;
pub(super) const READ_AHEAD_ONCE: usize = 256 << 10;
pub(super) const PUMPED_PASSES: u64 = 64;
pub(super) const FAST_TICK: Duration = Duration::from_millis(10);
pub(super) const SLOW_TICK: Duration = Duration::from_secs(5);
/// How often guests are told of IPv6 again, well before they forget it.
pub(super) const ANNOUNCE: Duration = Duration::from_secs(wire::ROUTE_SECS as u64 / 3);
/// How often busy downloads are spread over the workers, and what is busy.
pub(super) const BALANCE: Duration = Duration::from_millis(20);
pub(super) const BUSY_BYTES: u32 = 96 << 10;
/// A connection stays this long before it is moved to spread the load.
pub(super) const SETTLE: Duration = Duration::from_millis(200);
pub(super) const YIELD_TOK: u64 = 0;
pub(super) const LISTENER_BIT: u64 = 1 << 63;
/// The guest has kicked the queue in the low bits.
pub(super) const KICK_BIT: u64 = 1 << 61;
/// Longest stretch of work before others get a chance at the locks.
pub(super) const MAX_POLL: Duration = Duration::from_millis(1);

/// How a card in this program (hooks/vz) does its share of the work.
#[derive(Clone, Copy)]
pub(super) struct Pump {
    /// Returns whether there was work. With `true` for the last look before
    /// this thread sleeps; the card then kicks when there is more.
    pub run: extern "C" fn(*mut libc::c_void, bool) -> bool,
    pub card: *mut libc::c_void,
}

/// Counters printed every second when NETD_STATS is set.
#[derive(Default, Debug)]
pub(super) struct Stats {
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

pub(super) struct Dev {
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
    pub(in crate::engine) fn new(cfg: &Config, net: Arc<Net>, port: Arc<Port>, pair: usize, forwards: Arc<Forwards>) -> io::Result<Self> {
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

    pub(in crate::engine) fn vring(&self, queue: usize) -> MutexGuard<'_, Vring> {
        self.vrings[queue].lock().unwrap()
    }

    pub(in crate::engine) fn set_features(&mut self, features: u64) {
        self.features = features;
        self.me().rx.lock().unwrap().features = features;
        for q in [RXQ, TXQ] {
            self.vring(q).event_idx = features & 1 << vn::F_EVENT_IDX != 0;
        }
    }

    pub(in crate::engine) fn set_memory(&mut self, mem: Arc<Mem>) {
        self.release_held();
        self.me().rx.lock().unwrap().mem = Some(mem.clone());
        self.mem = Some(mem);
    }

    pub(in crate::engine) fn start_queue(&mut self, queue: usize, kick: Option<OwnedFd>) -> io::Result<()> {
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
    pub(in crate::engine) fn stop_queue(&mut self, queue: usize) -> u16 {
        self.stop_vring(queue);
        if let Some(old) = self.kicks[queue].take() {
            self.poller.remove(old.as_raw_fd());
        }
        let mut v = self.vring(queue);
        v.ready = false;
        v.call = None;
        v.next_avail
    }

    /// Works until there is nothing to do, or for long enough; then returns
    /// true to be called again soon. Takes the events that ended the wait.
    pub(in crate::engine) fn run(&mut self, events: &[Event]) -> bool {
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
    pub(in crate::engine) fn deadline(&self) -> Option<Instant> {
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
    pub(in crate::engine) fn end_loans(&mut self, pair: usize) {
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

    fn pump(&self, sleep: bool) -> bool {
        self.pump.is_some_and(|p| (p.run)(p.card, sleep))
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
}
