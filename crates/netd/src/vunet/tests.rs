//! Drives the device through real virtqueues with a scripted guest.

use super::*;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};

const QSIZE: u16 = 256;
const BUF: u64 = 4096;
const RX_BUFS: u64 = 0x10_0000;
const TX_BUFS: u64 = 0x100_0000;
const TX_SLOT: u64 = 0x1_0000 + 256;
const GUEST_MAC: Mac = [0x52, 0x54, 0, 1, 2, 3];
const HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 5, 2);
const GUEST: Ipv4Addr = Ipv4Addr::new(192, 168, 5, 15);
const NET6: Net6 = {
    const fn at(i: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd6e, 0x6574, 0x6400, 0, 0, 0, 0, i)
    }
    Net6 { prefix: at(0), gateway: at(2), dns: at(3) }
};
const GUEST6: Ipv6Addr = Ipv6Addr::new(0xfd6e, 0x6574, 0x6400, 0, 0x5054, 0xff, 0xfe01, 0x203);
const ALL: u32 = 1 << vn::F_CSUM
    | 1 << vn::F_GUEST_CSUM
    | 1 << vn::F_GUEST_TSO4
    | 1 << vn::F_GUEST_TSO6
    | 1 << vn::F_HOST_TSO4
    | 1 << vn::F_HOST_TSO6
    | 1 << vn::F_MRG_RXBUF;

struct Guest {
    dev: Dev,
    mem: Arc<Mem>,
    avail: [u16; 2],
    used: [u16; 2],
    /// TX descriptors given back so far.
    tx_done: usize,
}

struct Packet {
    vnet: [u8; VNET],
    frame: Vec<u8>,
}

impl Packet {
    fn ip(&self) -> wire::Ip {
        let p = &self.frame[ETH..];
        match wire::be16(&self.frame, 12) {
            wire::ETHERTYPE_IP4 => wire::parse_ip4(p).unwrap().any(),
            wire::ETHERTYPE_IP6 => wire::parse_ip6(p).unwrap().any(),
            t => panic!("{t:x}"),
        }
    }

    fn tcp(&self) -> (wire::Seg, &[u8]) {
        let ip = self.ip();
        assert_eq!(ip.total + ETH, self.frame.len());
        let t = &self.frame[ETH + ip.hlen..];
        let s = wire::parse_tcp(t).unwrap();
        // The checksum is complete, or the pseudo header's for NEEDS_CSUM.
        let pseudo = wire::pseudo(ip.src, ip.dst, wire::PROTO_TCP, t.len());
        if self.vnet[0] == 1 {
            assert_eq!(wire::be16(t, 16), wire::fold(pseudo));
        } else {
            assert_eq!(wire::fold(wire::sum(pseudo, t)), 0xffff);
        }
        let hlen = s.hlen;
        (s, &t[hlen..])
    }
}

// Queue q: descriptors at q * 0x10000, avail ring at +0x4000, used at +0x8000.
fn ring(q: usize) -> u64 {
    0x1_0000 * (q as u64 + 1)
}

impl Guest {
    fn new(features: u32, forwards: Vec<(TcpListener, u16)>) -> Self {
        Self::on(Net::new([GUEST]), 0, 0, features, forwards)
    }

    fn on(net: Arc<Net>, index: usize, pair: usize, features: u32, forwards: Vec<(TcpListener, u16)>) -> Self {
        let cfg = Config {
            gateway: HOST,
            prefix: 24,
            names: Arc::default(),
            loopback: true,
            dns: Ipv4Addr::new(192, 168, 5, 3),
            resolver: "127.0.0.1:53".parse().unwrap(),
            net6: Some(NET6),
            aliases: vec![HOST.into(), NET6.gateway.into()],
            busy_poll: Duration::ZERO,
        };
        let shared = Arc::new(Forwards::default());
        forwards.into_iter().for_each(|(l, p)| shared.add(l, p).unwrap());
        let mut dev = Dev::new(&cfg, net.clone(), net.port(index).unwrap(), pair, shared).unwrap();
        dev.announce_at = None;
        let mem = Arc::new(Mem::anonymous(&[(0, 64 << 20)]).unwrap());
        dev.set_memory(mem.clone());
        dev.set_features(u64::from(features) | 1 << vn::F_EVENT_IDX);
        for q in [RXQ, TXQ] {
            *dev.vring(q) = Vring {
                size: QSIZE,
                desc: ring(q),
                avail: ring(q) + 0x4000,
                used: ring(q) + 0x8000,
                enabled: true,
                event_idx: true,
                ..Vring::default()
            };
            dev.start_queue(q, None).unwrap();
        }
        let mut g = Guest { dev, mem, avail: [0; 2], used: [0; 2], tx_done: 0 };
        for i in 0..QSIZE {
            g.post(RXQ, i, RX_BUFS + u64::from(i) * BUF, BUF as u32, 2);
        }
        g
    }

    fn post(&mut self, q: usize, id: u16, addr: u64, len: u32, flags: u16) {
        let m = self.mem.clone();
        let d = ring(q) + 16 * u64::from(id);
        m.write_obj(addr, d);
        m.write_obj(len, d + 8);
        m.write_obj(flags, d + 12);
        let a = ring(q) + 0x4000;
        m.write_obj(id, a + 4 + 2 * u64::from(self.avail[q] % QSIZE));
        self.avail[q] = self.avail[q].wrapping_add(1);
        m.write_obj(self.avail[q], a + 2);
    }

    fn used(&mut self, q: usize) -> Option<(u16, u32)> {
        let m = self.mem.clone();
        let u = ring(q) + 0x8000;
        if m.read_obj::<u16>(u + 2) == self.used[q] {
            return None;
        }
        let e: u64 = m.read_obj(u + 4 + 8 * u64::from(self.used[q] % QSIZE));
        self.used[q] = self.used[q].wrapping_add(1);
        Some((e as u16, (e >> 32) as u32))
    }

    fn run(&mut self) {
        self.dev.run(&[]);
        while self.used(TXQ).is_some() {
            self.tx_done += 1;
        }
    }

    /// Sends a raw frame, in a TX buffer that must be free again.
    fn send_raw(&mut self, frame: &[u8]) {
        assert!(usize::from(self.avail[TXQ]) - self.tx_done < usize::from(QSIZE), "TX ring full");
        let id = self.avail[TXQ] % QSIZE;
        let at = TX_BUFS + u64::from(id) * TX_SLOT;
        let m = self.mem.clone();
        m.write_slice(&[0u8; VNET], at);
        m.write_slice(frame, at + VNET as u64);
        self.post(TXQ, id, at, (VNET + frame.len()) as u32, 0);
    }

    fn recv(&mut self) -> Vec<Packet> {
        let mut out = Vec::new();
        while let Some((id, len)) = self.used(RXQ) {
            let mut b = Vec::new();
            let mut take = |g: &mut Guest, id: u16, len: u32| {
                let at = b.len();
                b.resize(at + len as usize, 0);
                g.mem.read_slice(&mut b[at..], RX_BUFS + u64::from(id) * BUF);
                g.post(RXQ, id, RX_BUFS + u64::from(id) * BUF, BUF as u32, 2);
                u16::from_le_bytes([b[10], b[11]])
            };
            for _ in 1..take(self, id, len) {
                let (id, len) = self.used(RXQ).expect("a packet must be published as a whole");
                take(self, id, len);
            }
            out.push(Packet { vnet: b[..VNET].try_into().unwrap(), frame: b[VNET..].to_vec() });
        }
        out
    }

    /// Runs the device until `f` returns something.
    fn until<T>(&mut self, mut f: impl FnMut(&mut Guest) -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            self.run();
            if let Some(v) = f(self) {
                return v;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        panic!("timed out; {:?}", self.dev.stats);
    }
}

/// The guest's side of one connection.
struct Peer {
    sport: u16,
    dst: (IpAddr, u16),
    seq: u32,
    ack: u32,
    wnd: u16,
    data: Vec<u8>,
    fin: bool,
    reset: bool,
    scale: bool,
}

impl Peer {
    fn new(sport: u16, port: u16) -> Self {
        // Close to wrapping, to cover sequence arithmetic.
        Peer { sport, dst: (HOST.into(), port), seq: u32::MAX - 5000, ack: 0, wnd: 0x4000, data: vec![], fin: false, reset: false, scale: true }
    }

    fn send(&mut self, g: &mut Guest, flags: u8, opts: &[u8], data: &[u8]) {
        let l4 = TCP + opts.len() + data.len();
        let mut f = vec![0u8; ETH + wire::ip_len(&self.dst.0) + l4];
        let src = if self.dst.0.is_ipv4() { GUEST.into() } else { GUEST6.into() };
        let at = wire::eth_ip(&mut f, (OUR_MAC, GUEST_MAC), src, self.dst.0, wire::PROTO_TCP, l4);
        let t = &mut f[at..];
        wire::tcp(t, self.sport, self.dst.1, self.seq, self.ack, flags, self.wnd);
        t[12] = (((TCP + opts.len()) / 4) as u8) << 4;
        t[TCP..TCP + opts.len()].copy_from_slice(opts);
        t[TCP + opts.len()..].copy_from_slice(data);
        g.send_raw(&f);
        self.seq = self.seq.wrapping_add(data.len() as u32 + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0));
    }

    fn connect(&mut self, g: &mut Guest, mss: u16) {
        let opts = wire::syn_options(mss, self.scale.then_some(7));
        self.send(g, SYN, &opts, &[]);
        let s = g.until(|g| g.recv().first().map(|p| p.tcp().0));
        if s.flags & RST != 0 {
            self.reset = true;
            assert_eq!(s.ack, self.seq);
            return;
        }
        assert_eq!((s.flags, s.ack), (SYN | ACK, self.seq));
        assert_eq!(s.wscale, self.scale.then_some(WSCALE));
        assert_eq!(s.mss, Some(if self.dst.0.is_ipv4() { OUR_MSS } else { OUR_MSS - 20 }));
        self.ack = s.seq.wrapping_add(1);
        self.send(g, ACK, &[], &[]);
    }

    /// Takes in what netd sent, acknowledging every packet like a receiver
    /// that has lost the ones `lose` picks.
    fn receive(&mut self, g: &mut Guest, mut lose: impl FnMut() -> bool) {
        for p in g.recv() {
            let (s, d) = p.tcp();
            if s.flags & RST != 0 {
                self.reset = true;
                continue;
            }
            if d.is_empty() && s.flags & FIN == 0 || lose() {
                continue;
            }
            if s.seq == self.ack {
                self.data.extend_from_slice(d);
                self.ack = self.ack.wrapping_add(d.len() as u32);
                if s.flags & FIN != 0 {
                    self.fin = true;
                    self.ack = self.ack.wrapping_add(1);
                }
            }
            self.send(g, ACK, &[], &[]);
            if usize::from(g.avail[TXQ]) - g.tx_done > usize::from(QSIZE) / 2 {
                g.run();
            }
        }
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + i / 253) as u8).collect()
}

fn listener() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    (l, p)
}

fn connected(g: &mut Guest, mss: u16) -> (Peer, TcpStream) {
    connected_with(g, mss, 0x4000)
}

/// The guest offers `wnd` from the start.
fn connected_with(g: &mut Guest, mss: u16, wnd: u16) -> (Peer, TcpStream) {
    let (l, port) = listener();
    let mut p = Peer::new(40000, port);
    p.wnd = wnd;
    accepted(g, l, p, mss)
}

/// The same over IPv6.
fn connected6(g: &mut Guest, mss: u16) -> (Peer, TcpStream) {
    let l = TcpListener::bind("[::1]:0").unwrap();
    let mut p = Peer::new(40000, l.local_addr().unwrap().port());
    p.dst.0 = NET6.gateway.into();
    accepted(g, l, p, mss)
}

fn accepted(g: &mut Guest, l: TcpListener, mut p: Peer, mss: u16) -> (Peer, TcpStream) {
    p.connect(g, mss);
    g.run();
    let s = l.accept().unwrap().0;
    // Fail rather than hang.
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    (p, s)
}

#[test]
fn upload_then_clean_close() {
    upload(connected);
    upload(connected6);
}

fn upload(connected: fn(&mut Guest, u16) -> (Peer, TcpStream)) {
    let mut g = Guest::new(ALL, vec![]);
    let (mut p, mut s) = connected(&mut g, OUR_MSS);
    let data = pattern(1_000_000);
    let reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        s.read_to_end(&mut v).unwrap();
        s.write_all(b"bye").unwrap();
        v
    });
    for c in data.chunks(60_000) {
        p.send(&mut g, ACK, &[], c);
        g.run();
    }
    p.send(&mut g, FIN | ACK, &[], &[]);
    g.until(|g| {
        p.receive(g, || false);
        p.fin.then_some(())
    });
    assert_eq!(reader.join().unwrap(), data);
    assert_eq!(p.data, b"bye");
    g.until(|g| g.dev.tcp.is_empty().then_some(()));
    assert_eq!((g.dev.held, g.tx_done), (0, usize::from(g.avail[TXQ])));
    assert!(g.dev.keys.is_empty());
}

/// Several uploads, some written by another thread; one connection is cut.
#[test]
fn uploads_share_the_writing() {
    let mut g = Guest::new(ALL, vec![]);
    g.dev.offload = 1;
    let mut conns: Vec<_> = (0..4)
        .map(|i| {
            let (l, port) = listener();
            let mut p = Peer::new(41_000 + i, port);
            p.connect(&mut g, OUR_MSS);
            g.run();
            (p, l.accept().unwrap().0)
        })
        .collect();
    let (mut cut, cut_sock) = conns.pop().unwrap();
    let data = pattern(3_000_000);
    let (peers, socks): (Vec<_>, Vec<_>) = conns.into_iter().unzip();
    let mut peers: Vec<Peer> = peers;
    let readers: Vec<_> = socks
        .into_iter()
        .map(|mut s: TcpStream| {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            std::thread::spawn(move || {
                let mut v = Vec::new();
                s.read_to_end(&mut v).map(|_| v)
            })
        })
        .collect();
    for (i, c) in data.chunks(60_000).enumerate() {
        g.until(|g| (usize::from(g.avail[TXQ]) - g.tx_done + 8 < usize::from(QSIZE)).then_some(()));
        for p in &mut peers {
            p.send(&mut g, ACK, &[], c);
        }
        if i < 10 {
            cut.send(&mut g, ACK, &[], c);
        } else if i == 10 {
            cut.send(&mut g, RST, &[], &[]);
        }
        g.run();
    }
    for p in &mut peers {
        p.send(&mut g, FIN | ACK, &[], &[]);
    }
    g.until(|g| {
        let _ = g.recv();
        (g.dev.held == 0 && g.dev.tcp.values().all(|c| c.wr_shut)).then_some(())
    });
    for r in readers {
        assert!(r.join().unwrap().unwrap() == data, "data arrives complete and in order");
    }
    assert!(g.dev.stats.tx_offloaded > 0);
    assert_eq!((g.dev.tcp.len(), g.tx_done), (3, usize::from(g.avail[TXQ])));
    drop(cut_sock);
}

/// Stopping the queue waits for writes in progress and returns everything.
#[test]
fn stop_waits_for_other_writers() {
    let mut g = Guest::new(ALL, vec![]);
    g.dev.offload = 1;
    let (l, port) = listener();
    let mut conns = Vec::new();
    for i in 0..3 {
        let mut p = Peer::new(42_000 + i, port);
        p.connect(&mut g, OUR_MSS);
        g.run();
        conns.push((p, l.accept().unwrap().0));
    }
    let chunk = pattern(60_000);
    while g.dev.held < 6 {
        for (p, _) in &mut conns {
            p.send(&mut g, ACK, &[], &chunk);
        }
        g.run();
        let _ = g.recv();
    }
    g.dev.stop_vring(TXQ);
    while g.used(TXQ).is_some() {
        g.tx_done += 1;
    }
    assert!(g.dev.tcp.values().all(|c| !c.writing));
    assert_eq!((g.dev.held, g.tx_done), (0, usize::from(g.avail[TXQ])));
}

fn download(features: u32, peek_off: bool, mss: u16, lose_every: usize) {
    // Matters without a peek offset only.
    for bounce in [false, true] {
        download_to(connected, features, peek_off, bounce, mss, lose_every);
        download_to(connected6, features, peek_off, bounce, mss, lose_every);
        if peek_off && os::probe_peek_off() {
            break;
        }
    }
}

fn download_to(connected: fn(&mut Guest, u16) -> (Peer, TcpStream), features: u32, peek_off: bool, bounce: bool, mss: u16, lose_every: usize) {
    let mut g = Guest::new(features, vec![]);
    g.dev.peek_off &= peek_off;
    g.dev.bounce = bounce;
    let (mut p, mut s) = connected(&mut g, mss);
    let data = pattern(1_500_000);
    let d2 = data.clone();
    let writer = std::thread::spawn(move || {
        s.write_all(&d2).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        s.read_to_end(&mut Vec::new()).unwrap();
    });
    let mut n = 0;
    g.until(|g| {
        p.receive(g, || {
            n += 1;
            lose_every > 0 && n % lose_every == 0
        });
        p.fin.then_some(())
    });
    assert_eq!(p.data.len(), data.len());
    assert!(p.data == data);
    let sent = g.dev.stats.rx_bytes as usize;
    // This guest drops all that follows a gap, which Linux does not. How much
    // that is depends on the host's socket buffers, which are larger on macOS.
    assert!(sent < 4 * data.len(), "{sent} bytes sent for {}", data.len());
    p.send(&mut g, FIN | ACK, &[], &[]);
    g.until(|g| g.dev.tcp.is_empty().then_some(()));
    writer.join().unwrap();
}

#[test]
fn download_large_segments() {
    download(ALL, true, OUR_MSS, 0);
    download(ALL, true, 1460, 0);
}

#[test]
fn download_recovers_from_loss() {
    download(ALL, true, OUR_MSS, 7);
    download(ALL, true, 1460, 5);
}

#[test]
fn download_without_peek_offset() {
    download(ALL, false, OUR_MSS, 0);
    download(ALL, false, OUR_MSS, 7);
}

#[test]
fn download_without_offloads() {
    download(0, true, 1460, 0);
    download(1 << vn::F_MRG_RXBUF, true, OUR_MSS, 6);
}

#[test]
fn full_socket_holds_packets_and_closes_the_window() {
    for (scale, stop) in [(true, false), (true, true), (false, false)] {
        let mut g = Guest::new(ALL, vec![]);
        let (l, port) = listener();
        let mut p = Peer::new(40000, port);
        p.scale = scale;
        p.connect(&mut g, OUR_MSS);
        g.run();
        let mut s = l.accept().unwrap().0;
        // Send until the advertised window closes.
        let mut right = p.seq.wrapping_add(65535);
        let mut sent = Vec::new();
        let (mut quiet, mut held) = (0, 0);
        while quiet < 50 {
            for q in g.recv() {
                let t = q.tcp().0;
                assert_eq!(t.flags & RST, 0);
                right = t.ack.wrapping_add(u32::from(t.wnd) << if scale { WSCALE } else { 0 });
            }
            let room = right.wrapping_sub(p.seq).min(60_000) as usize;
            if room > 0 {
                let d = pattern(room);
                p.send(&mut g, ACK, &[], &d);
                sent.extend(d);
                quiet = 0;
            } else {
                quiet += 1;
            }
            g.run();
            held = held.max(g.dev.held);
            assert!(sent.len() < 64 << 20);
        }
        assert!(held > 0 && held <= usize::from(QSIZE) / 2);
        if stop {
            // All descriptors return with the queue; the data must survive.
            g.dev.stop_vring(TXQ);
            g.run();
            assert_eq!((g.dev.held, g.tx_done), (0, usize::from(g.avail[TXQ])));
        } else {
            // Nobody reads, but the guest needs its buffers for others.
            g.until(|g| (g.dev.held == 0 && g.tx_done == usize::from(g.avail[TXQ])).then_some(()));
        }
        let want = sent.len();
        let reader = std::thread::spawn(move || {
            let mut v = vec![0; want];
            s.read_exact(&mut v).unwrap();
            (v, s)
        });
        // The window must reopen without the guest doing anything.
        g.until(|g| {
            for q in g.recv() {
                let t = q.tcp().0;
                right = t.ack.wrapping_add(u32::from(t.wnd) << if scale { WSCALE } else { 0 });
            }
            (right.wrapping_sub(p.seq) > 20_000).then_some(())
        });
        g.until(|_| reader.is_finished().then_some(()));
        assert!(reader.join().unwrap().0 == sent);
    }
}

#[test]
fn data_and_fin_in_one_event() {
    let mut g = Guest::new(ALL, vec![]);
    let (mut p, mut s) = connected(&mut g, OUR_MSS);
    s.write_all(b"k").unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    g.until(|g| {
        p.receive(g, || false);
        p.fin.then_some(())
    });
    assert_eq!(p.data, b"k");
}

#[test]
fn zero_window_is_probed_and_resumes() {
    let mut g = Guest::new(ALL, vec![]);
    let (mut p, mut s) = connected(&mut g, OUR_MSS);
    p.wnd = 0;
    p.send(&mut g, ACK, &[], &[]);
    g.run();
    s.write_all(b"late").unwrap();
    let probe = g.until(|g| g.recv().iter().map(|q| q.tcp().0).find(|t| t.seq == p.ack.wrapping_sub(1)));
    assert_eq!(probe.flags, ACK);
    p.wnd = 100;
    p.send(&mut g, ACK, &[], &[]);
    g.until(|g| {
        p.receive(g, || false);
        (p.data == b"late").then_some(())
    });
}

/// Another thread's write fills the socket, which drains before the result is
/// looked at: there is no further event to wait for.
#[test]
fn a_socket_that_drains_during_a_write_stays_writable() {
    let mut g = Guest::new(ALL, vec![]);
    let (mut p, mut s) = connected(&mut g, OUR_MSS);
    g.dev.offload = 1;
    let data = vec![7u8; 60_000];
    // Until the socket is full, and a write by the other thread is under way.
    let mut sent = 0;
    let tok = loop {
        g.dev.run(&[]);
        let (&tok, c) = g.dev.tcp.iter().next().unwrap();
        if !c.writable {
            break tok;
        }
        assert!(sent < 100 << 20, "the socket never fills");
        p.send(&mut g, ACK, &[], &data);
        sent += data.len();
        while g.used(TXQ).is_some() {
            g.tx_done += 1;
        }
    };
    g.dev.tcp.get_mut(&tok).unwrap().writable = true;
    g.dev.offload(&[tok]);
    assert!(g.dev.tcp[&tok].writing);
    g.dev.writers[0].wait();
    // Drains now; the event comes before the result.
    let reader = std::thread::spawn(move || {
        let mut b = vec![0; 1 << 20];
        let mut n = 0;
        while n < sent {
            n += s.read(&mut b).unwrap();
        }
        s
    });
    g.dev.handle_events(&[Event { tok, writable: true, ..Event::default() }]);
    g.dev.reap(true);
    assert!(g.dev.tcp[&tok].writable);
    g.until(|_| reader.is_finished().then_some(()));
}

/// Sends more than the guest's window, of which it drops everything after the
/// first packet; returns the guest once netd has filled the window.
fn dropped_tail() -> (Guest, Peer, TcpStream, Vec<u8>) {
    let mut g = Guest::new(ALL, vec![]);
    // 102400 bytes, less than the host socket's buffer.
    let (mut p, mut s) = connected_with(&mut g, OUR_MSS, 800);
    let data = pattern(400_000);
    s.write_all(&data).unwrap();
    let mut seen = 0;
    g.until(|g| {
        for q in g.recv() {
            let (t, d) = q.tcp();
            if t.seq == p.ack && p.data.is_empty() {
                p.data.extend_from_slice(d);
                p.ack = p.ack.wrapping_add(d.len() as u32);
            }
            seen += d.len();
        }
        (seen == 102_400).then_some(())
    });
    (g, p, s, data)
}

fn finish(mut g: Guest, mut p: Peer, data: &[u8]) -> Guest {
    g.until(|g| {
        p.receive(g, || false);
        (p.data.len() >= data.len()).then_some(())
    });
    assert!(p.data == data);
    g
}

#[test]
fn refused_data_is_resent_when_the_window_reopens() {
    let (mut g, mut p, _s, data) = dropped_tail();
    // No room for the rest, reported along with what was taken.
    p.wnd = 0;
    p.send(&mut g, ACK, &[], &[]);
    g.run();
    assert_eq!(g.dev.stats.refused, 1);
    // Smaller than what is in flight by netd's count.
    p.wnd = 250;
    p.send(&mut g, ACK, &[], &[]);
    g.run();
    let first = g.recv().first().map(|q| q.tcp().0.seq);
    assert_eq!(first, Some(p.ack), "must not wait for the timer");
    let g = finish(g, p, &data);
    assert_eq!(g.dev.stats.refused, 1);
}

/// The guest refuses data and opens its window again, but that report comes
/// first, on another queue: netd has to ask.
#[test]
fn asks_about_a_window_closed_on_unacknowledged_data() {
    let (mut g, mut p, _s, data) = dropped_tail();
    p.wnd = 0;
    p.send(&mut g, ACK, &[], &[]);
    p.wnd = 800;
    let probe = p.ack.wrapping_sub(1);
    g.until(|g| g.recv().iter().any(|q| q.tcp().0.seq == probe).then_some(()));
    p.send(&mut g, ACK, &[], &[]);
    finish(g, p, &data);
}

/// The guest once offered far more than it does after refusing data, so the
/// reserve is larger than its window.
#[test]
fn a_small_window_after_a_refusal_does_not_stall() {
    let (mut g, mut p, _s, data) = dropped_tail();
    g.dev.tcp.values_mut().for_each(|c| c.max_wnd = 8 << 20);
    p.wnd = 0;
    p.send(&mut g, ACK, &[], &[]);
    g.run();
    p.wnd = 250;
    p.send(&mut g, ACK, &[], &[]);
    let start = Instant::now();
    finish(g, p, &data);
    assert!(start.elapsed() < RTO, "{:?}", start.elapsed());
}

/// Downloads `total` bytes to a guest that offers more room than it has;
/// returns how often it had to refuse data.
fn overcommitted(no_reserve: bool, total: usize) -> usize {
    const WINDOW: usize = 4000 << 7;
    const ROOM: usize = 400_000;
    let mut g = Guest::new(ALL, vec![]);
    g.dev.no_reserve = no_reserve;
    let (mut p, mut s) = connected(&mut g, OUR_MSS);
    p.wnd = 4000;
    p.send(&mut g, ACK, &[], &[]);
    let data = pattern(total);
    let d = data.clone();
    let writer = std::thread::spawn(move || {
        s.write_all(&d).unwrap();
        s
    });
    let (mut unread, mut refusals, mut closed) = (0usize, 0, false);
    g.until(|g| {
        for q in g.recv() {
            let (t, d) = q.tcp();
            if d.is_empty() || t.seq != p.ack {
                continue;
            }
            if unread + d.len() > ROOM {
                refusals += usize::from(!closed);
                closed = true;
                p.wnd = 0;
            } else if !closed {
                unread += d.len();
                p.data.extend_from_slice(d);
                p.ack = p.ack.wrapping_add(d.len() as u32);
                p.wnd = ((WINDOW - unread) >> 7) as u16;
            }
            p.send(g, ACK, &[], &[]);
        }
        // The application reads a little, slower than the data comes.
        unread = unread.saturating_sub(50_000);
        if !closed || unread < ROOM / 2 {
            closed = false;
            p.wnd = ((WINDOW - unread) >> 7) as u16;
            p.send(g, ACK, &[], &[]);
        }
        (p.data.len() == total).then_some(())
    });
    assert!(p.data == data);
    drop(writer.join().unwrap());
    refusals
}

#[test]
fn part_of_the_window_stays_unused_after_refusals() {
    let (without, with) = (overcommitted(true, 20_000_000), overcommitted(false, 20_000_000));
    assert!(with * 4 < without * 3, "{with} refusals, {without} without a reserve");
}

/// The reserve must not stall a stream whose window never grows beyond it.
#[test]
fn a_reserve_beyond_the_window_does_not_stall() {
    let mut g = Guest::new(ALL, vec![]);
    let (mut p, mut s) = connected(&mut g, OUR_MSS);
    p.wnd = 1000; // 128000 bytes
    p.send(&mut g, ACK, &[], &[]);
    g.run();
    g.dev.tcp.values_mut().for_each(|c| c.reserve = 1 << 20);
    let data = pattern(500_000);
    s.write_all(&data).unwrap();
    finish(g, p, &data);
}

#[test]
fn silent_loss_of_the_tail_is_repaired_quickly() {
    let (mut g, mut p, _s, data) = dropped_tail();
    let start = Instant::now();
    p.send(&mut g, ACK, &[], &[]);
    let g = finish(g, p, &data);
    assert!(g.dev.stats.retransmits > 0);
    assert!(start.elapsed() < RTO, "{:?}", start.elapsed());
}

#[test]
fn refuses_closed_ports_and_host_loopback() {
    let mut g = Guest::new(ALL, vec![]);
    let (l, port) = listener();
    let mut p = Peer::new(1, port);
    p.dst.0 = Ipv4Addr::LOCALHOST.into();
    p.connect(&mut g, 1460);
    assert!(p.reset);
    p = Peer::new(2, port);
    p.dst.0 = Ipv4Addr::UNSPECIFIED.into();
    p.connect(&mut g, 1460);
    assert!(p.reset);
    for (i, ip) in ["::1", "::", "::ffff:127.0.0.1", "::127.0.0.1", "fe80::1", "ff02::1", "fd6e:6574:6400::99"].iter().enumerate() {
        p = Peer::new(10 + i as u16, port);
        p.dst.0 = ip.parse().unwrap();
        p.connect(&mut g, 1460);
        assert!(p.reset, "{ip}");
    }
    drop(l);
    p = Peer::new(3, port);
    p.connect(&mut g, 1460);
    assert!(p.reset);
    assert!(g.dev.tcp.is_empty());
}

#[test]
fn resets_travel_both_ways() {
    let mut g = Guest::new(ALL, vec![]);
    let (mut p, mut s) = connected(&mut g, OUR_MSS);
    p.send(&mut g, RST, &[], &[]);
    g.run();
    assert_eq!(s.read(&mut [0; 1]).unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    assert!(g.dev.tcp.is_empty());

    let (mut p, s) = connected(&mut g, OUR_MSS);
    linger_reset(s.as_raw_fd());
    drop(s);
    g.until(|g| {
        p.receive(g, || false);
        p.reset.then_some(())
    });
    assert!(g.dev.tcp.is_empty());
}

#[test]
fn port_reuse_replaces_the_old_connection() {
    let mut g = Guest::new(ALL, vec![]);
    let (l, port) = listener();
    let mut p = Peer::new(40000, port);
    p.connect(&mut g, OUR_MSS);
    let mut q = Peer::new(40000, port);
    q.seq = 77;
    q.connect(&mut g, OUR_MSS);
    assert!(!q.reset);
    assert_eq!(g.dev.tcp.len(), 1);
    drop(l);
}

/// Netd asks a guest that it has not heard of for its address.
fn introduce(g: &mut Guest) {
    let ask = g.until(|g| g.recv().pop()).frame;
    assert_eq!(ask, wire::arp_request((OUR_MAC, HOST), GUEST));
    g.send_raw(&wire::arp_reply(&ask[ETH..], GUEST_MAC, |ip| ip == GUEST).unwrap());
}

#[test]
fn forwards_reach_the_guest() {
    let (l, port) = listener();
    l.set_nonblocking(true).unwrap();
    let mut g = Guest::new(ALL, vec![(l, 80)]);
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"hello").unwrap();
    introduce(&mut g);
    let syn = g.until(|g| g.recv().first().map(|p| p.tcp().0));
    assert_eq!((syn.flags, syn.dport), (SYN, 80));
    let mut p = Peer::new(80, syn.sport);
    p.ack = syn.seq.wrapping_add(1);
    p.send(&mut g, SYN | ACK, &wire::syn_options(OUR_MSS, Some(7)), &[]);
    g.until(|g| {
        p.receive(g, || false);
        (p.data == b"hello").then_some(())
    });
    p.send(&mut g, ACK, &[], b"world");
    g.run();
    let mut b = [0; 5];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"world");
}

#[test]
fn forwards_come_and_go() {
    let mut g = Guest::new(ALL, vec![]);
    let forwards = g.dev.forwards.clone();
    g.run();
    let (l, port) = listener();
    let addr = l.local_addr().unwrap();
    forwards.add(l, 80).unwrap();
    let _s = TcpStream::connect(addr).unwrap();
    introduce(&mut g);
    let syn = g.until(|g| g.recv().first().map(|p| p.tcp().0));
    assert_eq!((syn.flags, syn.dport), (SYN, 80));
    assert!(!forwards.remove(Proto::Udp, addr) && forwards.remove(Proto::Tcp, addr));
    assert!(!forwards.remove(Proto::Tcp, addr));
    assert!(TcpStream::connect(addr).is_err());
    // The port is free at once; what was accepted before stays.
    forwards.add(TcpListener::bind(("127.0.0.1", port)).unwrap(), 81).unwrap();
    assert_eq!(g.dev.tcp.len(), 1);
    let _t = TcpStream::connect(addr).unwrap();
    g.until(|g| g.recv().iter().any(|p| p.tcp().0.dport == 81).then_some(()));
}

#[test]
fn a_connection_left_by_an_earlier_netd_is_reset() {
    let (l, port) = listener();
    l.set_nonblocking(true).unwrap();
    let mut g = Guest::new(ALL, vec![(l, 80)]);
    let _s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    introduce(&mut g);
    let syn = g.until(|g| g.recv().first().map(|p| p.tcp().0));
    let mut p = Peer::new(80, syn.sport);
    // The guest's answer to a SYN in the middle of a connection.
    p.ack = syn.seq.wrapping_sub(12345);
    p.send(&mut g, ACK, &[], &[]);
    let rst = g.until(|g| g.recv().first().map(|p| p.tcp().0));
    assert_eq!((rst.flags, rst.seq), (RST, p.ack));
    // The next try finds the port free.
    let again = g.until(|g| g.recv().first().map(|p| p.tcp().0));
    assert_eq!((again.flags, again.seq), (SYN, syn.seq));
}

#[test]
fn udp_round_trip_and_expiry() {
    let mut g = Guest::new(ALL, vec![]);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    let f = wire::udp_frame((OUR_MAC, GUEST_MAC), (GUEST, 5000), (HOST, port), b"ping");
    g.send_raw(&f);
    g.run();
    let mut b = [0; 16];
    let (n, from) = s.recv_from(&mut b).unwrap();
    assert_eq!(&b[..n], b"ping");
    s.send_to(b"pong", from).unwrap();
    let r = g.until(|g| g.recv().pop());
    assert_eq!(r.frame, wire::udp_frame((GUEST_MAC, OUR_MAC), (HOST, port), (GUEST, 5000), b"pong"));
    g.dev.now += UDP_IDLE + Duration::from_secs(1);
    g.dev.on_tick();
    assert!(g.dev.udp.is_empty() && g.dev.udp_keys.is_empty());
}

#[test]
fn udp_over_ipv6() {
    let mut g = Guest::new(ALL, vec![]);
    let s = UdpSocket::bind("[::1]:0").unwrap();
    let port = s.local_addr().unwrap().port();
    g.send_raw(&wire::udp_frame((OUR_MAC, GUEST_MAC), (GUEST6, 5000), (NET6.gateway, port), b"ping"));
    g.run();
    let mut b = [0; 16];
    let (n, from) = s.recv_from(&mut b).unwrap();
    assert_eq!(&b[..n], b"ping");
    s.send_to(b"pong", from).unwrap();
    let r = g.until(|g| g.recv().pop());
    assert_eq!(r.frame, wire::udp_frame((GUEST_MAC, OUR_MAC), (NET6.gateway, port), (GUEST6, 5000), b"pong"));
}

/// Datagrams that exceed the MTU of the guest, whose pieces come through two
/// queues, and answers of the same size.
#[test]
fn large_datagrams_travel_in_pieces() {
    for (features, limit) in [(ALL, 65520), (0, 1500)] {
        for (six, n) in [(false, 1473), (false, 9500), (false, 65507), (true, 2000), (true, 65507)] {
            let (mut a, mut b) = two_queues(vec![]);
            (a.dev.features, b.dev.features) = (features.into(), features.into());
            let s = UdpSocket::bind(if six { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
            os::large_datagrams(&s);
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let port = s.local_addr().unwrap().port();
            let (guest, host): (IpAddr, IpAddr) = if six { (GUEST6.into(), NET6.gateway.into()) } else { (GUEST.into(), HOST.into()) };
            let data = pattern(n);
            let f = wire::udp_frame((OUR_MAC, GUEST_MAC), (guest, 5000), (host, port), &data);
            for (i, p) in frag::split(f, 1500, 9).iter().enumerate() {
                let g = if i % 3 == 1 { &mut b } else { &mut a };
                g.send_raw(p);
                g.run();
            }
            let mut d = vec![0; 65536];
            let (len, from) = s.recv_from(&mut d).unwrap();
            assert!(d[..len] == data);
            s.send_to(&data, from).unwrap();
            let want = wire::udp_frame((GUEST_MAC, OUR_MAC), (host, port), (guest, 5000), &data);
            let mut pieces = frag::Pieces::default();
            let got = a.until(|a| {
                b.run();
                a.recv().into_iter().chain(b.recv()).find_map(|p| {
                    assert!(p.frame.len() <= ETH + limit);
                    let Some(h) = frag::parse(wire::be16(&p.frame, 12), &p.frame[ETH..]) else { return Some(p.frame) };
                    let d = pieces.add(&h, p.frame[ETH + h.at..][..h.len].to_vec(), Instant::now())?;
                    frag::whole(&h, &d, (GUEST_MAC, OUR_MAC))
                })
            });
            assert!(got == want);
        }
    }
}

/// Two on the host use a forwarded UDP port of the guest, which answers
/// through another queue.
#[test]
fn udp_forwards_reach_the_guest_and_lead_back() {
    let (mut a, mut b) = two_queues(vec![]);
    let forwards = a.dev.forwards.clone();
    let l = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    forwards.add(l, 53).unwrap();
    assert_eq!(forwards.list(), [((Proto::Udp, addr), 53.into())]);
    let clients = [(); 2].map(|()| {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s
    });
    // Nobody knows yet where the guest is.
    clients[0].send(b"lost").unwrap();
    introduce(&mut a);
    a.run();
    let mut ports = Vec::new();
    for (i, c) in clients.iter().enumerate() {
        for round in 0..2 * MOVE_AFTER as u8 {
            c.send(&[i as u8, round]).unwrap();
            let f = a.until(|a| a.recv().pop()).frame;
            let sport = wire::be16(&f, ETH + IP4);
            assert_eq!(f, wire::udp_frame((GUEST_MAC, OUR_MAC), (HOST, sport), (GUEST, 53), &[i as u8, round]));
            if round == 0 {
                ports.push(sport);
            }
            assert_eq!(ports[i], sport);
            b.send_raw(&wire::udp_frame((OUR_MAC, GUEST_MAC), (GUEST, 53), (HOST, sport), &[round, i as u8]));
            b.run();
            a.run();
            let mut d = [0; 9];
            assert_eq!((c.recv(&mut d).unwrap(), &d[..2]), (2, &[round, i as u8][..]));
        }
    }
    assert!(ports[0] != ports[1] && a.dev.udp.len() == 2 && b.dev.udp.is_empty());
    // The port is free at once, and what the guest still sends goes nowhere.
    assert!(!forwards.remove(Proto::Tcp, addr) && forwards.remove(Proto::Udp, addr));
    let again = UdpSocket::bind(addr).unwrap();
    a.send_raw(&wire::udp_frame((OUR_MAC, GUEST_MAC), (GUEST, 53), (HOST, ports[0]), b"late"));
    a.run();
    a.dev.now += UDP_IDLE + Duration::from_secs(1);
    a.dev.on_tick();
    assert!(a.dev.udp.is_empty() && a.dev.udp_keys.is_empty() && a.dev.peers.is_empty());
    drop(again);
}

#[test]
fn guests_learn_of_ipv6() {
    let mut g = Guest::new(ALL, vec![]);
    let local: Ipv6Addr = "fe80::5054:ff:fe01:203".parse().unwrap();
    let ask = |g: &mut Guest, src: Ipv6Addr, icmp: &[u8]| {
        g.send_raw(&wire::icmp_frame((OUR_MAC, GUEST_MAC), src.into(), "ff02::2".parse().unwrap(), icmp));
        g.run();
        g.recv().pop().map(|p| (p.ip(), p.frame[ETH + IP6..].to_vec()))
    };
    let (ip, ra) = ask(&mut g, local, &[133, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    assert_eq!((ip.src, ip.dst.to_string().as_str(), ra[0]), (Net6::ROUTER.into(), "ff02::1", 134));
    assert!(ra.windows(16).any(|w| w == NET6.prefix.octets()) && ra.ends_with(&NET6.dns.octets()));
    let who = |ip: Ipv6Addr| [&[135, 0, 0, 0, 0, 0, 0, 0][..], &ip.octets()].concat();
    for ip in [NET6.gateway, NET6.dns, Net6::ROUTER] {
        let (from, na) = ask(&mut g, GUEST6, &who(ip)).unwrap();
        assert_eq!((from.src, from.dst, na[0], na[4]), (ip.into(), GUEST6.into(), 136, 0xe0));
        assert_eq!((&na[8..24], &na[26..32]), (&ip.octets()[..], &OUR_MAC[..]));
        // A guest that would like to have it is told, too.
        assert_eq!(ask(&mut g, Ipv6Addr::UNSPECIFIED, &who(ip)).unwrap().0.dst.to_string(), "ff02::1");
    }
    assert!(ask(&mut g, GUEST6, &who(GUEST6)).is_none());
    // Without a question at the start, after a reset, and now and then.
    g.dev.announce_at = Some(Instant::now());
    g.run();
    assert_eq!(g.recv().pop().unwrap().frame[ETH + IP6], 134);
    let next = g.dev.deadline().unwrap();
    assert!(next > Instant::now() + ANNOUNCE / 2);
    g.dev.guest_restarted();
    assert!(g.dev.deadline().unwrap() <= Instant::now());

    g.dev.net6 = None;
    assert!(ask(&mut g, local, &[133, 0, 0, 0, 0, 0, 0, 0]).is_none());
}

/// Options of a DHCPv6 message.
fn options6(m: &[u8]) -> HashMap<u16, Vec<u8>> {
    let (mut o, mut all) = (&m[4..], HashMap::new());
    while !o.is_empty() {
        let len = usize::from(wire::be16(o, 2));
        all.insert(wire::be16(o, 0), o[4..4 + len].to_vec());
        o = &o[4 + len..];
    }
    all
}

#[test]
fn guests_get_the_ipv6_address_with_their_digits() {
    for (n, ip) in [(15, "fd6e:6574:6400::15"), (254, "fd6e:6574:6400::254"), (123_456, "fd6e:6574:6400::12:3456")] {
        assert_eq!(NET6.guest(n).to_string(), ip);
    }
    let mut g = Guest::new(ALL, vec![]);
    let local: Ipv6Addr = "fe80::5054:ff:fe01:203".parse().unwrap();
    let ip = g.dev.lease6().unwrap();
    assert!(g.dev.port.ip.to_string().ends_with(&format!(".{}", ip.to_string().rsplit(':').next().unwrap())));
    let known = |g: &Guest| *g.dev.port.guest6.lock().unwrap();
    let option = |code: u16, v: &[u8]| [&code.to_be_bytes()[..], &(v.len() as u16).to_be_bytes(), v].concat();
    let client = option(1, b"client");
    let ia = |ip: Option<Ipv6Addr>| option(3, &[&[0, 0, 0, 9][..], &[0; 8], &ip.map_or(vec![], |ip| option(5, &[&ip.octets()[..], &[0; 8]].concat()))].concat());
    let ask = |g: &mut Guest, kind: u8, options: &[&[u8]]| {
        let m = [&[kind, 1, 2, 3][..], &options.concat()].concat();
        let f = wire::udp_frame(([0x33, 0x33, 0, 1, 0, 2], GUEST_MAC), (local, 546), ("ff02::1:2".parse::<Ipv6Addr>().unwrap(), 547), &m);
        assert!(wire::is_dhcp(&f));
        g.send_raw(&f);
        g.run();
        g.recv().pop().map(|p| {
            assert_eq!(p.frame, wire::udp_frame((GUEST_MAC, OUR_MAC), (Net6::ROUTER, 547), (local, 546), &p.frame[ETH + IP6 + UDP..]));
            let m = p.frame[ETH + IP6 + UDP..].to_vec();
            assert_eq!(m[1..4], [1, 2, 3]);
            (m[0], options6(&m))
        })
    };
    let (kind, o) = ask(&mut g, 1, &[&client, &ia(None)]).unwrap();
    assert_eq!((kind, &o[&1][..], &o[&3][..4], &o[&3][16..32], &o[&23][..]), (2, &b"client"[..], &[0, 0, 0, 9][..], &ip.octets()[..], &NET6.dns.octets()[..]));
    assert_eq!(known(&g), None);
    let us = option(2, &o[&2]);
    assert!(ask(&mut g, 3, &[&client, &option(2, b"other"), &ia(None)]).is_none());
    // One from another network is taken back.
    let (kind, o) = ask(&mut g, 3, &[&client, &us, &ia(Some("fd00::9".parse().unwrap()))]).unwrap();
    assert_eq!((kind, o[&3].len(), &o[&3][o[&3].len() - 8..]), (7, 12 + 2 * 28, &[0; 8][..]));
    assert_eq!(known(&g), Some(ip));
    // At once, if the guest likes.
    assert_eq!(ask(&mut g, 1, &[&client, &ia(None), &option(14, &[])]).unwrap().0, 7);
    let confirm = |g: &mut Guest, ip| ask(g, 4, &[&client, &ia(Some(ip))]).unwrap().1[&13].clone();
    assert_eq!((confirm(&mut g, ip), confirm(&mut g, GUEST6)), (vec![0, 0], vec![0, 4]));
    // Only wants to know the DNS server.
    assert!(!ask(&mut g, 11, &[]).unwrap().1.contains_key(&3));
    // Whatever is cut off does no harm.
    let whole = [&client[..], &us, &ia(Some(ip))].concat();
    for n in 0..whole.len() {
        ask(&mut g, 3, &[&whole[..n]]);
    }
    // The address stays the known one while the guest has others too.
    g.send_raw(&wire::icmp_frame((OUR_MAC, GUEST_MAC), GUEST6.into(), NET6.gateway.into(), &[&[135, 0, 0, 0, 0, 0, 0, 0][..], &NET6.gateway.octets()].concat()));
    g.run();
    assert_eq!(known(&g), Some(ip));
}

/// The same for one without DHCPv6, whose address is seen.
#[test]
fn forwards_reach_ipv6_addresses() {
    let mut g = Guest::new(ALL, vec![]);
    let forwards = g.dev.forwards.clone();
    let l = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    forwards.add(l, To { port: 53, ip6: true }).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let web = tcp.local_addr().unwrap();
    forwards.add(tcp, To { port: 80, ip6: true }).unwrap();
    let c = UdpSocket::bind("127.0.0.1:0").unwrap();
    c.connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    // Its address is not known yet, so it is asked for that.
    c.send(b"lost").unwrap();
    assert_eq!(g.until(|g| g.recv().pop()).frame, wire::ping_all(OUR_MAC, NET6.gateway));
    assert!(g.dev.udp.is_empty());
    // It asks whether somebody has a temporary address already, then its own,
    // and another temporary one.
    for ip in [Ipv6Addr::from(u128::from(GUEST6) ^ 77), GUEST6, Ipv6Addr::from(u128::from(GUEST6) ^ 78)] {
        let icmp = [&[135, 0, 0, 0, 0, 0, 0, 0][..], &ip.octets()].concat();
        g.send_raw(&wire::icmp_frame((OUR_MAC, GUEST_MAC), Ipv6Addr::UNSPECIFIED.into(), "ff02::1:ff01:203".parse().unwrap(), &icmp));
        g.run();
    }
    assert_eq!(*g.dev.port.guest6.lock().unwrap(), Some(GUEST6));
    c.send(b"hi").unwrap();
    let f = g.until(|g| g.recv().pop()).frame;
    let sport = wire::be16(&f, ETH + IP6);
    assert_eq!(f, wire::udp_frame((GUEST_MAC, OUR_MAC), (NET6.gateway, sport), (GUEST6, 53), b"hi"));
    g.send_raw(&wire::udp_frame((OUR_MAC, GUEST_MAC), (GUEST6, 53), (NET6.gateway, sport), b"you"));
    g.run();
    let mut d = [0; 9];
    assert_eq!((c.recv(&mut d).unwrap(), &d[..3]), (3, &b"you"[..]));
    let _client = TcpStream::connect(web).unwrap();
    let f = g.until(|g| g.recv().pop()).frame;
    let (ip, s) = (wire::parse_ip6(&f[ETH..]).unwrap(), wire::parse_tcp(&f[ETH + IP6..]).unwrap());
    assert_eq!((ip.src, ip.dst, s.dport, s.flags), (NET6.gateway, GUEST6, 80, SYN));
}

#[test]
fn pings_are_answered_and_passed_on() {
    // This system may have the address that guests have in the other tests.
    let mut g = Guest::on(Net::new([Ipv4Addr::new(10, 255, 255, 254)]), 0, 0, ALL, vec![]);
    let mut ping = |src: IpAddr, dst: IpAddr| {
        let (request, reply) = wire::echo(&src);
        let icmp = [&[request, 0, 0, 0, 0x12, 0x34, 0, 7][..], b"payload"].concat();
        g.send_raw(&wire::icmp_frame((OUR_MAC, GUEST_MAC), src, dst, &icmp));
        g.run();
        let mut want = icmp.clone();
        want[0] = reply;
        (g.recv().pop().map(|p| p.frame), wire::icmp_frame((GUEST_MAC, OUR_MAC), dst, src, &want))
    };
    for (src, dst) in [(GUEST.into(), HOST.into()), (GUEST6.into(), NET6.gateway.into()), (GUEST6.into(), NET6.dns.into())] {
        let (got, want) = ping(src, dst);
        assert_eq!(got, Some(want));
    }
    // Any other address that answers: the one that this system would use to
    // reach the internet, if there is one and pings are allowed.
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    let Some(IpAddr::V4(own)) = s.connect("192.0.2.1:9").ok().and_then(|()| s.local_addr().ok()).map(|a| a.ip()) else { return };
    if os::ping_socket((own, 0).into()).is_err() {
        eprintln!("no pings on this system");
        return;
    }
    let (got, want) = ping(GUEST.into(), own.into());
    let got = got.unwrap_or_else(|| g.until(|g| g.recv().pop()).frame);
    assert_eq!(got, want);
    // UDP to port 0 is not a ping.
    g.send_raw(&wire::udp_frame((OUR_MAC, GUEST_MAC), (GUEST, 0x1234), (own, 0), b"x"));
    g.run();
    assert_eq!(g.dev.udp.len(), 1);
}

#[test]
fn garbage_is_ignored() {
    // Mutated addresses must not lead anywhere real.
    garbage(HOST.into(), IP4, 16, &[127, 0, 0, 1]);
    garbage(NET6.gateway.into(), IP6, 24, &Ipv6Addr::LOCALHOST.octets());
}

fn garbage(to: IpAddr, hlen: usize, at_dst: usize, dst: &[u8]) {
    let mut g = Guest::new(ALL, vec![]);
    let (_l, port) = listener();
    let good = {
        let mut p = Peer::new(9, port);
        p.dst.0 = to;
        p.send(&mut g, SYN, &wire::syn_options(1460, Some(7)), &[]);
        let at = TX_BUFS + VNET as u64;
        let mut f = vec![0; ETH + hlen + TCP + 8];
        g.mem.read_slice(&mut f, at);
        f
    };
    g.run();
    let mut x = 12345u32;
    for i in 0..20_000 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        let mut f = good.clone();
        f[(x >> 8) as usize % good.len()] = x as u8;
        f[ETH + (x >> 16) as usize % (hlen + 20)] ^= (x >> 24) as u8;
        f.truncate(good.len() - if i % 3 == 0 { (x >> 5) as usize % good.len() } else { 0 });
        if f.len() >= ETH + hlen {
            f[ETH + at_dst..ETH + hlen].copy_from_slice(dst);
        }
        g.send_raw(&f);
        g.run();
        g.recv();
    }
    assert_eq!(g.tx_done, usize::from(g.avail[TXQ]));
}

const PEER_MAC: Mac = [0x52, 0x54, 0, 9, 9, 9];
const PEER_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 5, 16);

fn pair(features: u32) -> (Guest, Guest) {
    let net = Net::new([GUEST, PEER_IP]);
    let mut a = Guest::on(net.clone(), 0, 0, ALL, vec![]);
    let mut b = Guest::on(net, 1, 0, features, vec![]);
    a.run();
    // The peer announces itself.
    b.run();
    b.send_raw(&wire::udp_frame(([0xff; 6], PEER_MAC), (PEER_IP, 1), (Ipv4Addr::BROADCAST, 9), b"hi"));
    b.run();
    let got = a.recv();
    assert_eq!((got.len(), got[0].frame.ends_with(b"hi")), (1, true));
    (a, b)
}

fn to_peer(n: usize) -> Vec<u8> {
    wire::udp_frame((PEER_MAC, GUEST_MAC), (GUEST, 1), (PEER_IP, 2), &pattern(n))
}

#[test]
fn guests_exchange_packets() {
    let (mut a, mut b) = pair(ALL);
    let sent: Vec<_> = [1, 1000, 5000, 60_000].map(to_peer).into();
    for f in &sent {
        a.send_raw(f);
    }
    a.run();
    assert_eq!(b.recv().into_iter().map(|p| p.frame).collect::<Vec<_>>(), sent);
    assert_eq!((a.dev.held, a.tx_done), (0, sent.len()));
    // Nothing for the host side, and nothing comes back.
    assert!(a.recv().is_empty() && a.dev.udp.is_empty());
}

/// A guest behind a socket link gets checksums that the sender left open.
#[test]
fn checksums_are_completed_for_guests_without_offloads() {
    let (mut a, mut b) = pair(ALL & !(1 << vn::F_GUEST_CSUM));
    for n in [0, 1, 1000, 5001, 60_000] {
        let mut f = to_peer(n);
        let l4 = ETH + IP4;
        let pseudo = wire::pseudo(GUEST, PEER_IP, wire::PROTO_UDP, UDP + n);
        f[l4 + 6..l4 + 8].copy_from_slice(&wire::fold(pseudo).to_be_bytes());
        let id = a.avail[TXQ] % QSIZE;
        a.send_raw(&f);
        let mut h = [0; VNET];
        (h[0], h[6], h[8]) = (vn::HDR_F_NEEDS_CSUM, l4 as u8, 6);
        a.mem.write_slice(&h, TX_BUFS + u64::from(id) * TX_SLOT);
        a.run();
        let got = b.recv();
        assert_eq!((got.len(), got[0].vnet[0], got[0].frame.len()), (1, 0, f.len()));
        assert_eq!(wire::fold(wire::sum(pseudo, &got[0].frame[l4..])), 0xffff);
        f[l4 + 6..l4 + 8].copy_from_slice(&got[0].frame[l4 + 6..l4 + 8]);
        assert!(got[0].frame == f, "nothing else changes");
    }
}

#[test]
fn sums_do_not_depend_on_the_pieces() {
    let mut d = pattern(5000);
    let whole = wire::fold(wire::sum(0, &d[7..4990]));
    for n in [1, 2, 3, 64, 999, 4096] {
        let segs: Vec<_> = d.chunks_mut(n).map(|c| crate::seg::Seg { ptr: c.as_mut_ptr(), len: c.len() }).collect();
        assert_eq!(wire::fold(wire::segs_sum(&segs, 7, 4983)), whole, "{n}");
    }
}

#[test]
fn packets_wait_for_a_guest_without_buffers() {
    let (mut a, mut b) = pair(ALL);
    // 256 buffers of 4 KiB take 16 of these; the others have to wait.
    let f = to_peer(60_000);
    for _ in 0..40 {
        a.send_raw(&f);
    }
    a.run();
    assert_eq!((a.dev.held, a.dev.stats.fwd_dropped), (40 - a.tx_done, 0));
    assert!(a.dev.held > 0);
    assert!(a.dev.stats.passes < 20, "must sleep instead of spinning");
    let mut got = 0;
    a.until(|_| {
        got += b.recv().iter().filter(|p| p.frame == f).count();
        (got == 40).then_some(())
    });
    assert_eq!(a.dev.held, 0);

    // A guest that never comes back only delays the sender for a while.
    for _ in 0..40 {
        a.send_raw(&f);
    }
    a.until(|g| (g.tx_done == 80).then_some(()));
    assert_eq!(a.dev.held, 0);

    // One that is gone does not hold anything up.
    a.dev.net.detach(1);
    a.send_raw(&f);
    a.run();
    assert_eq!((a.dev.held, a.tx_done), (0, 81));
}

#[test]
fn stop_returns_waiting_packets() {
    let (mut a, _b) = pair(ALL);
    for _ in 0..40 {
        a.send_raw(&to_peer(60_000));
    }
    a.run();
    a.dev.stop_vring(TXQ);
    a.run();
    assert_eq!((a.dev.held, a.tx_done), (0, 40));
}

#[test]
fn guests_cannot_take_over_addresses() {
    let (mut a, mut b) = pair(ALL);
    a.send_raw(&to_peer(10));
    a.run();
    b.recv();
    // The peer pretends to be the first guest, then to be the gateway.
    for mac in [GUEST_MAC, OUR_MAC] {
        b.send_raw(&wire::udp_frame((OUR_MAC, mac), (PEER_IP, 1), (HOST, 9), b"x"));
        b.run();
    }
    assert!(b.dev.udp.is_empty());
    assert_eq!(b.dev.net.find(&GUEST_MAC), Some(0));
}

/// Two queue pairs of one guest.
fn two_queues(forwards: Vec<(TcpListener, u16)>) -> (Guest, Guest) {
    let net = Net::new([GUEST]);
    let mut a = Guest::on(net.clone(), 0, 0, ALL, forwards);
    let mut b = Guest::on(net, 0, 1, ALL, vec![]);
    b.run();
    a.run();
    (a, b)
}

#[test]
fn connections_follow_the_data() {
    let (mut a, mut b) = two_queues(vec![]);
    let (mut p, mut s) = connected(&mut a, OUR_MSS);
    let data = pattern(40 * 1000);
    let (first, rest) = data.split_at(2000);
    p.send(&mut a, ACK, &[], first);
    a.run();
    for (i, d) in rest.chunks(1000).enumerate() {
        p.send(&mut b, ACK, &[], d);
        // Also with several under way, and with the parties taking turns.
        if i % 3 == 0 {
            b.run();
            a.run();
        }
    }
    for _ in 0..5 {
        b.run();
        a.run();
    }
    assert_eq!((a.dev.tcp.len(), b.dev.tcp.len()), (0, 1));
    assert!(b.dev.stats.relayed >= u64::from(MOVE_AFTER));
    let mut got = vec![0; data.len()];
    s.read_exact(&mut got).unwrap();
    assert!(got == data);
    // What comes back uses the new queue; the peer sees one stream.
    a.recv().iter().for_each(|q| assert!(q.tcp().1.is_empty()));
    s.write_all(&data).unwrap();
    b.until(|b| {
        p.receive(b, || false);
        (p.data == data).then_some(())
    });
    assert!(a.recv().is_empty());
    // It ends properly from the wrong side as well.
    drop(s);
    b.until(|b| {
        p.receive(b, || false);
        p.fin.then_some(())
    });
    p.send(&mut a, FIN | ACK, &[], &[]);
    a.run();
    b.until(|b| b.dev.tcp.is_empty().then_some(()));
    assert_eq!(a.dev.port.owner(&(false, (GUEST.into(), p.sport, HOST.into(), p.dst.1)), 0, false), None);
}

#[test]
fn packets_may_precede_a_connection_that_comes_back() {
    let (mut a, mut b) = two_queues(vec![]);
    let (mut p, mut s) = connected(&mut a, OUR_MSS);
    let tok = *a.dev.tcp.keys().next().unwrap();
    // Waits for the first queue, which gives the connection away and gets it
    // back before it looks.
    p.send(&mut b, ACK, &[], b"early");
    b.run();
    a.dev.migrate(tok, 1);
    b.run();
    let tok = *b.dev.tcp.keys().next().unwrap();
    b.dev.migrate(tok, 0);
    a.run();
    assert_eq!((a.dev.tcp.len(), b.dev.tcp.len()), (1, 0));
    let mut got = [0; 5];
    s.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"early");
    p.receive(&mut a, || false);
    assert!(!p.reset);
}

#[test]
fn acknowledgments_through_the_other_queue() {
    let (mut a, mut b) = two_queues(vec![]);
    let (mut p, mut s) = connected(&mut a, OUR_MSS);
    let data = pattern(3_000_000);
    let d2 = data.clone();
    let writer = std::thread::spawn(move || {
        s.write_all(&d2).unwrap();
        s
    });
    a.until(|a| {
        // On a busy machine this test can take longer than netd waits.
        let timeouts = a.dev.stats.retransmits;
        for (i, q) in a.recv().iter().enumerate() {
            let (t, d) = q.tcp();
            assert!(t.seq == p.ack || timeouts > 0, "nothing may be sent twice without a timeout");
            if t.seq != p.ack {
                continue;
            }
            p.data.extend_from_slice(d);
            p.ack = p.ack.wrapping_add(d.len() as u32);
            // Every other one goes the long way and arrives late.
            p.send(if i % 2 == 0 { &mut b } else { &mut *a }, ACK, &[], &[]);
        }
        a.run();
        b.run();
        (p.data.len() == data.len()).then_some(())
    });
    assert!(p.data == data);
    assert_eq!((a.dev.tcp.len(), b.dev.tcp.len()), (1, 0));
    assert!(b.dev.stats.relayed > 0);
    writer.join().unwrap();
}

#[test]
fn moving_gives_descriptors_back() {
    let (mut a, mut b) = two_queues(vec![]);
    let (mut p, mut s) = connected(&mut a, OUR_MSS);
    // Fill the socket until packets are held in the first queue.
    let chunk = pattern(60_000);
    let mut sent = 0;
    while a.dev.held < 4 {
        p.send(&mut a, ACK, &[], &chunk);
        sent += 1;
        a.run();
    }
    let tok = *a.dev.tcp.keys().next().unwrap();
    a.dev.migrate(tok, 1);
    a.run();
    assert_eq!((a.dev.held, a.tx_done), (0, usize::from(a.avail[TXQ])));
    let reader = std::thread::spawn(move || {
        let mut got = vec![0; sent * 60_000];
        s.read_exact(&mut got).unwrap();
        got
    });
    b.until(|b| b.dev.tcp.values().all(|c| c.txq_bytes == 0).then_some(()));
    assert_eq!(b.dev.tcp.len(), 1);
    assert!(reader.join().unwrap().chunks(60_000).all(|c| c == chunk));
}

#[test]
fn forwards_are_spread_over_the_queues() {
    let (l, port) = listener();
    l.set_nonblocking(true).unwrap();
    let (mut a, mut b) = two_queues(vec![(l, 80)]);
    let _s: Vec<_> = (0..4).map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap()).collect();
    a.until(|a| {
        b.run();
        (a.dev.tcp.len() + b.dev.tcp.len() == 4).then_some(())
    });
    assert_eq!((a.dev.tcp.len(), b.dev.tcp.len()), (2, 2));
    assert_eq!((a.recv().len(), b.recv().len()), (2, 2));
}

#[test]
fn udp_keeps_its_socket_across_queues() {
    let (mut a, mut b) = two_queues(vec![]);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    let f = wire::udp_frame((OUR_MAC, GUEST_MAC), (GUEST, 5000), (HOST, port), b"ping");
    a.send_raw(&f);
    a.run();
    let mut buf = [0; 16];
    let (_, from) = s.recv_from(&mut buf).unwrap();
    for _ in 0..2 * MOVE_AFTER {
        b.send_raw(&f);
        b.run();
        a.run();
        b.run();
        assert_eq!(s.recv_from(&mut buf).unwrap(), (4, from));
    }
    assert_eq!((a.dev.udp.len(), b.dev.udp.len()), (0, 1));
    s.send_to(b"pong", from).unwrap();
    b.until(|b| b.recv().pop());
}

#[test]
fn overtaken_packets_are_waited_for() {
    let (mut a, mut b) = two_queues(vec![]);
    let (mut p, mut s) = connected(&mut a, OUR_MSS);
    let data = pattern(50_000);
    p.send(&mut a, ACK, &[], &data[..10_000]);
    let first = p.seq;
    p.seq = first.wrapping_add(10_000);
    for d in data[20_000..].chunks(10_000) {
        p.send(&mut b, ACK, &[], d);
    }
    p.send(&mut b, FIN | ACK, &[], &[]);
    b.run();
    a.run();
    let end = p.seq;
    assert!(a.recv().iter().all(|q| q.tcp().0.ack == first), "nothing beyond the gap is acknowledged");
    // The missing packet turns up on the first queue.
    p.seq = first;
    p.send(&mut a, ACK, &[], &data[10_000..20_000]);
    a.run();
    let last = a.recv().pop().unwrap().tcp().0;
    assert_eq!(last.ack, end);
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    assert!(got == data);

    // A gap that stays is reported.
    let (mut p, _s) = connected(&mut a, OUR_MSS);
    p.seq = p.seq.wrapping_add(1000);
    p.send(&mut b, ACK, &[], b"x");
    b.run();
    a.run();
    assert!(a.recv().is_empty());
    std::thread::sleep(GAP_WAIT);
    p.send(&mut b, ACK, &[], b"y");
    b.run();
    a.run();
    assert_eq!(a.recv().len(), 1);
}

#[test]
fn busy_downloads_are_spread() {
    let (mut a, _b) = two_queues(vec![]);
    let mut c: Vec<_> = (0..2)
        .map(|i| {
            let (l, port) = listener();
            let mut p = Peer::new(41000 + i, port);
            p.connect(&mut a, OUR_MSS);
            a.run();
            (p, l.accept().unwrap().0)
        })
        .collect();
    for (_, s) in &mut c {
        s.set_nonblocking(true).unwrap();
        let _ = s.write(&pattern(200_000));
    }
    a.until(|a| a.dev.tcp.values().all(|c| c.inflight() > BUSY_BYTES).then_some(()));
    a.dev.balanced_at -= BALANCE;
    a.dev.on_tick();
    assert_eq!(a.dev.tcp.len(), 2, "not right after they were opened");
    let tick = |a: &mut Guest| {
        a.dev.balanced_at -= BALANCE;
        a.dev.tcp.values_mut().for_each(|c| {
            c.settled_at -= SETTLE;
            c.seen.0 = c.snd_una;
            c.recover = None; // from a timeout, if the test was slow
        });
        a.dev.on_tick();
    };
    tick(&mut a);
    assert_eq!((a.dev.tcp.len(), a.dev.port.pairs[1].load.load(Ordering::Relaxed)), (1, 1));
    // One each: they stay.
    tick(&mut a);
    assert_eq!(a.dev.tcp.len(), 1);
    // Nor does a lone one move, even to a queue without any.
    a.dev.port.pairs[1].load.store(0, Ordering::Relaxed);
    tick(&mut a);
    assert_eq!(a.dev.tcp.len(), 1);
}

/// A TCP echo through a guest that sends its frames over a socket.
fn echo_over_link(link: link::Link, send: impl Fn(&[u8]), recv: impl Fn() -> Vec<u8>, hang_up: impl FnOnce()) {
    let cfg = Config {
        gateway: HOST,
        prefix: 24,
        net6: None,
        names: Arc::default(),
        loopback: true,
        dns: Ipv4Addr::new(192, 168, 5, 3),
        resolver: "127.0.0.1:53".parse().unwrap(),
        aliases: vec![IpAddr::V4(HOST)],
        busy_poll: Duration::ZERO,
    };
    let net = Net::new([GUEST]);
    let w = Worker::new(Dev::new(&cfg, net.clone(), net.port(0).unwrap(), 0, Arc::default()).unwrap());
    let (l, port) = listener();
    let (mut seq, mut ack) = (1000u32, 0u32);
    let frame = |seq: u32, ack: u32, flags: u8, opts: &[u8], data: &[u8]| {
        let l4 = TCP + opts.len() + data.len();
        let mut f = vec![0u8; ETH + IP4 + l4];
        wire::eth(&mut f, OUR_MAC, GUEST_MAC, wire::ETHERTYPE_IP4);
        wire::ip4(&mut f[ETH..], GUEST, HOST, wire::PROTO_TCP, IP4 + l4);
        let t = &mut f[ETH + IP4..];
        wire::tcp(t, 5555, port, seq, ack, flags, 0x4000);
        t[12] = (((TCP + opts.len()) / 4) as u8) << 4;
        t[TCP..TCP + opts.len()].copy_from_slice(opts);
        t[TCP + opts.len()..].copy_from_slice(data);
        f
    };
    let parse = |f: Vec<u8>| {
        let p = Packet { vnet: [0; VNET], frame: f };
        let (s, d) = p.tcp(); // checks the checksum
        (s, d.to_vec())
    };
    std::thread::scope(|s| {
        s.spawn(|| w.run());
        let served = s.spawn(|| link.run(&w, &AtomicBool::new(false)));
        send(&frame(seq, 0, SYN, &wire::syn_options(OUR_MSS, Some(7)), &[]));
        let (syn, _) = parse(recv());
        assert_eq!(syn.flags, SYN | ACK);
        (seq, ack) = (seq + 1, syn.seq.wrapping_add(1));
        send(&frame(seq, ack, ACK, &[], &[]));
        let mut host = l.accept().unwrap().0;
        host.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // More than there are buffers, in the largest frames.
        let data = pattern(200 * usize::from(OUR_MSS));
        let echo = s.spawn(move || {
            let mut b = vec![0; usize::from(OUR_MSS)];
            for _ in 0..200 {
                host.read_exact(&mut b).unwrap();
                host.write_all(&b).unwrap();
            }
            host
        });
        let mut back = Vec::new();
        for d in data.chunks(OUR_MSS.into()) {
            send(&frame(seq, ack, ACK | PSH, &[], d));
            seq = seq.wrapping_add(d.len() as u32);
            while back.len() + 4 * usize::from(OUR_MSS) < (seq - 1001) as usize || seq - 1001 == data.len() as u32 && back.len() < data.len() {
                let (s, d) = parse(recv());
                if s.seq == ack && !d.is_empty() {
                    ack = ack.wrapping_add(d.len() as u32);
                    back.extend(d);
                    send(&frame(seq, ack, ACK, &[], &[]));
                }
            }
        }
        assert!(back == data);
        // Leaves while there is more for it than the socket takes.
        let mut host = echo.join().unwrap();
        host.set_nonblocking(true).unwrap();
        while host.write(&[0; 1 << 16]).is_ok() {}
        std::thread::sleep(Duration::from_millis(50));
        hang_up();
        served.join().unwrap().unwrap();
        w.stop();
    });
}

#[test]
fn serves_a_guest_over_a_stream() {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    theirs.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let send = |f: &[u8]| {
        // In pieces, to cover partial reads.
        (&theirs).write_all(&(f.len() as u32).to_be_bytes()[..3]).unwrap();
        (&theirs).write_all(&[&[f.len() as u8], f].concat()).unwrap();
    };
    let recv = || {
        let mut len = [0; 4];
        (&theirs).read_exact(&mut len).unwrap();
        let mut f = vec![0; u32::from_be_bytes(len) as usize];
        (&theirs).read_exact(&mut f).unwrap();
        f
    };
    echo_over_link(link::Link::Stream(ours), send, recv, || theirs.shutdown(std::net::Shutdown::Both).unwrap());
}

#[cfg(target_os = "macos")]
#[test]
fn serves_a_guest_over_datagrams() {
    let path = |n: &str| std::env::temp_dir().join(format!("netd-dgram-{}-{n}", std::process::id()));
    let (a, b) = (path("a"), path("b"));
    let _ = (std::fs::remove_file(&a), std::fs::remove_file(&b));
    let theirs = std::os::unix::net::UnixDatagram::bind(&b).unwrap();
    link::set_buffers(theirs.as_raw_fd());
    theirs.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let to = a.clone();
    let accept = std::thread::spawn(move || link::Link::accept(link::Listening::bind(to.to_str().unwrap(), true).unwrap()).unwrap());
    while theirs.connect(&a).is_err() {
        std::thread::yield_now();
    }
    theirs.send(b"VFKT").unwrap();
    let ours = accept.join().unwrap();
    let theirs = std::cell::RefCell::new(Some(theirs));
    let send = |f: &[u8]| {
        while theirs.borrow().as_ref().unwrap().send(f).is_err_and(|e| e.raw_os_error() == Some(libc::ENOBUFS)) {
            std::thread::yield_now();
        }
    };
    let recv = || {
        let mut f = vec![0; 70_000];
        let n = theirs.borrow().as_ref().unwrap().recv(&mut f).unwrap();
        f.truncate(n);
        f
    };
    echo_over_link(ours, send, recv, || drop(theirs.take()));
    let _ = (std::fs::remove_file(&a), std::fs::remove_file(&b));
}

#[test]
fn fixes_receive_buffers_for_local_peers_only() {
    assert_eq!(super::local_rcvbuf(None), 0);
    assert_eq!(super::local_rcvbuf(Some(212_992)), 0);
    assert_eq!(super::local_rcvbuf(Some(super::LOCAL_RCVBUF)), super::LOCAL_RCVBUF);
    let size = |peer: &str| {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let get = || {
            let (mut v, mut len) = (0i32, 4u32);
            let p = (&mut v as *mut i32).cast();
            assert_eq!(unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, p, &mut len) }, 0);
            v as usize
        };
        let before = get();
        super::set_buffers(s.as_raw_fd(), peer.parse().unwrap());
        (before, get())
    };
    let (before, after) = size("192.0.2.1");
    assert_eq!(before, after);
    let (before, after) = size("127.0.0.1");
    // Linux reports twice what was asked for.
    assert_eq!(after, if *super::RCVBUF > 0 { (if cfg!(target_os = "linux") { 2 } else { 1 }) * *super::RCVBUF } else { before });
}

/// Large packets that come through another queue are not copied, and their
/// descriptors return to it.
#[test]
fn packets_are_lent_to_the_other_worker() {
    let (mut a, mut b) = two_queues(vec![]);
    let (mut p, mut s) = connected(&mut a, OUR_MSS);
    let data = pattern(3 * 60_000);
    let mut got = vec![0; 60_000];
    let mut parts = data.chunks(60_000);
    p.send(&mut b, ACK, &[], parts.next().unwrap());
    b.run();
    assert_eq!((b.dev.held, b.dev.stats.lent, b.tx_done), (1, 1, 0));
    a.run();
    b.run();
    assert_eq!((b.dev.held, a.dev.stats.tx_copied, b.tx_done), (0, 0, usize::from(b.avail[TXQ])));
    s.read_exact(&mut got).unwrap();
    assert!(got == data[..60_000]);
    // The queue stops before the other worker has seen the packet.
    p.send(&mut b, ACK, &[], parts.next().unwrap());
    b.run();
    assert_eq!(b.dev.held, 1);
    a.dev.end_loans(1);
    b.run();
    assert_eq!((b.dev.held, b.tx_done), (0, usize::from(b.avail[TXQ])));
    a.run();
    s.read_exact(&mut got).unwrap();
    assert!(got == data[60_000..120_000]);
    // Lost with its connection.
    p.send(&mut b, ACK, &[], parts.next().unwrap());
    b.run();
    let tok = *a.dev.tcp.keys().next().unwrap();
    a.dev.remove(tok);
    a.run();
    b.run();
    assert_eq!((b.dev.held, b.tx_done), (0, usize::from(b.avail[TXQ])));
}

/// A connection that nobody reads from holds no other queue's descriptors.
#[test]
fn lent_packets_of_a_stuck_connection() {
    let (mut a, mut b) = two_queues(vec![]);
    let (mut p, mut s) = connected(&mut a, OUR_MSS);
    let tok = *a.dev.tcp.keys().next().unwrap();
    let chunk = pattern(60_000);
    let mut sent = 0;
    while b.dev.held < 4 {
        // Both, or the connection would move.
        for g in [&mut a, &mut b] {
            p.send(g, ACK, &[], &chunk);
            g.run();
            sent += 1;
        }
        a.run();
        b.run();
    }
    assert!(a.dev.tcp[&tok].borrows(1));
    a.dev.end_loans(1);
    a.run();
    b.run();
    assert_eq!((b.dev.held, b.tx_done), (0, usize::from(b.avail[TXQ])));
    let reader = std::thread::spawn(move || {
        let mut got = vec![0; sent * 60_000];
        s.read_exact(&mut got).unwrap();
        got
    });
    a.until(|a| a.dev.tcp.values().all(|c| c.txq_bytes == 0).then_some(()));
    assert!(reader.join().unwrap().chunks(60_000).all(|c| c == chunk));
}
