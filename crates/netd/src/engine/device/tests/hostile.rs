//! Guests that send nonsense on purpose. Whatever they do, netd has to go on: it
//! serves others, too.
//!
//! `HOSTILE_SECS` and `HOSTILE_SEED` make these tests go on for longer, and do
//! other things.

use super::*;

/// The same numbers in every run.
struct Random(u64);

impl Random {
    fn new() -> Self {
        let seed = std::env::var("HOSTILE_SEED").map_or(1, |s| s.parse().unwrap());
        Random(0x6e65_7464_2121_0000 ^ seed)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 8) as usize % n
    }

    /// Mostly of what makes a difference.
    fn number(&mut self) -> u16 {
        match self.below(4) {
            0 => self.next() as u16,
            1 => [0, 1, 7, 8, 0x7fff, 0x8000, 0xfff8, 0xffff][self.below(8)],
            _ => self.below(1600) as u16,
        }
    }

    fn damage(&mut self, f: &mut Vec<u8>) {
        for _ in 0..=self.below(4) {
            // Rather the headers than what is in the packet.
            let len = if self.below(4) == 0 { f.len() } else { f.len().min(ETH + 80) };
            let at = self.below(len.max(1));
            match self.below(6) {
                0 => f.truncate(at),
                1 => f.resize(f.len() + self.below(3000), self.0 as u8),
                2 if at + 2 <= f.len() => f[at..at + 2].copy_from_slice(&self.number().to_be_bytes()),
                _ if at < f.len() => f[at] = self.next() as u8,
                _ => {}
            }
        }
    }
}

fn end() -> Instant {
    Instant::now()
        + std::env::var("HOSTILE_SECS").map_or(Duration::from_millis(1500), |s| Duration::from_secs(s.parse().unwrap()))
}

/// Lets a packet only go to `port` of this computer, wherever it was going, or
/// be of one of its pings.
fn tame(f: &mut [u8], port: u16) {
    if f.len() < ETH + 40 {
        return;
    }
    let kind = ethernet::read(f).1;
    match kind {
        EtherType::IP4 => f[ETH + 12..ETH + 20].copy_from_slice(&[GUEST.octets(), HOST.octets()].concat()),
        EtherType::IP6 => f[ETH + 8..ETH + 40].copy_from_slice(&[GUEST6.octets(), NET6.gateway.octets()].concat()),
        _ => return,
    }
    let ip = &f[ETH..];
    let l4 = match fragments::parse(kind, ip) {
        Some(p) => p.at,
        None if kind == EtherType::IP4 => usize::from(ip[0] & 15) * 4,
        None => IP6,
    };
    if let Some(p) = f.get_mut(ETH + l4..ETH + l4 + 4) {
        // From one address and a few ports only: other tests need sockets, too.
        p[0] = 2;
        p[1] &= 31;
        p[2..].copy_from_slice(&port.to_be_bytes());
    }
}

/// One of each kind that netd takes apart.
fn samples(port: u16) -> Vec<Vec<u8>> {
    let macs = Macs { to: OUR_MAC, from: GUEST_MAC };
    let mut all = vec![ethernet::arp_request(GUEST_MAC, GUEST, HOST)];
    for (src, dst) in [(IpAddr::V4(GUEST), IpAddr::V4(HOST)), (GUEST6.into(), NET6.gateway.into())] {
        for flags in [SYN, ACK, ACK | PSH, FIN | ACK, RST, SYN | ACK] {
            let opts = tcp::syn_options(OUR_MSS, Some(7), true);
            let mut f = vec![1u8; ETH + ip::len(&dst) + TCP + opts.len() + 100];
            let at = ip::write(&mut f, macs, src, dst, Protocol::TCP, TCP + opts.len() + 100);
            tcp::Header {
                sport: 700,
                dport: port,
                seq: Seq(1),
                ack: Seq(1),
                hlen: TCP + opts.len(),
                flags,
                wnd: 100,
                ..Default::default()
            }
            .write(&mut f[at..]);
            f[at + TCP..at + TCP + opts.len()].copy_from_slice(&opts);
            all.push(f);
        }
        let d = udp::frame(macs, Endpoint::new(src, 701), Endpoint::new(dst, port), &pattern(3000));
        all.extend(fragments::split(d.clone(), packets::SMALL_MTU, 77));
        all.push(d);
        let mut ping = vec![0; 64];
        ping[0] = icmp::echo(&src).0;
        all.push(icmp::frame(macs, src, dst, &ping));
    }
    let mut ask = [0; 24];
    ask[0] = icmp::NEIGHBOR_SOLICITATION;
    ask[8..].copy_from_slice(&NET6.gateway.octets());
    all.push(icmp::frame(macs, GUEST6.into(), NET6.gateway.into(), &ask));
    all
}

#[test]
fn damaged_packets_do_no_harm() {
    let mut r = Random::new();
    let (l, port) = listener();
    let u = UdpSocket::bind(("127.0.0.1", port));
    let mut g = Guest::new(ALL, vec![]);
    let samples = samples(port);
    let end = end();
    let mut n = 0;
    while Instant::now() < end {
        for _ in 0..32 {
            let mut f = samples[r.below(samples.len())].clone();
            r.damage(&mut f);
            tame(&mut f, port);
            g.send_raw(&f);
            n += 1;
        }
        g.run();
        g.recv();
    }
    assert!(n > 1000, "{n}");
    drop((l, u));
    // It works as before.
    g.send_raw(&ethernet::arp_request(GUEST_MAC, GUEST, HOST));
    g.until(|g| g.recv().iter().any(|p| ethernet::read(&p.frame).1 == EtherType::ARP).then_some(()));
    let (mut p, mut s) = connected(&mut g, OUR_MSS);
    p.send(&mut g, ACK, &[], b"hello");
    g.run();
    let mut b = [0; 5];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"hello");
}

#[test]
fn pieces_within_pieces_are_not_unpacked() {
    let mut g = Guest::new(ALL, vec![]);
    // Each says that the next header is one like itself.
    let mut p = [44u8, 0, 0, 0, 0, 0, 0, 1].repeat(8000);
    let mut f = vec![0; ETH + IP6];
    ip::write(
        &mut f,
        Macs { to: OUR_MAC, from: GUEST_MAC },
        GUEST6.into(),
        NET6.gateway.into(),
        Protocol::FRAGMENT,
        p.len(),
    );
    f.append(&mut p);
    let t = Instant::now();
    g.send_raw(&f);
    g.run();
    assert!(t.elapsed() < Duration::from_millis(100), "{:?}", t.elapsed());
}

#[test]
fn nonsense_in_the_queues_does_no_harm() {
    let mut r = Random::new();
    let end = end();
    let mut rounds = 0;
    while Instant::now() < end {
        let mut g = Guest::new(ALL, vec![]);
        // Something to do in both directions meanwhile.
        let (mut p, mut s) = connected(&mut g, OUR_MSS);
        s.set_nonblocking(true).unwrap();
        for _ in 0..30 {
            let _ = s.write(&[7; 100_000]);
            p.send(&mut g, ACK, &[], &[8; 2000]);
            for q in Queue::BOTH {
                for _ in 0..r.below(20) {
                    let d = ring(q) + 16 * r.below(usize::from(QSIZE)) as u64;
                    match r.below(5) {
                        // An address: anywhere, at the end of the memory, or in the ring.
                        0 => g.mem.write_obj([r.next(), (64 << 20) - r.below(5000) as u64, d][r.below(3)], d),
                        1 => {
                            g.mem.write_obj([r.next() as u32, u32::MAX, 0, 16 * r.below(40) as u32][r.below(4)], d + 8)
                        }
                        2 => g.mem.write_obj(r.below(8) as u16, d + 12),
                        3 => g.mem.write_obj(r.number() % (QSIZE + 2), d + 14),
                        _ => g.mem.write_obj(r.number(), ring(q) + 0x4000 + 4 + 2 * r.below(usize::from(QSIZE)) as u64),
                    }
                }
                if r.below(8) == 0 {
                    g.mem.write_obj(r.next() as u16, ring(q) + 0x4000 + 2);
                }
            }
            g.dev.run(&[]);
            g.tx_done = usize::from(g.avail[Queue::Tx as usize]);
        }
        for q in Queue::BOTH {
            g.dev.stop_queue(q);
        }
        rounds += 1;
    }
    assert!(rounds > 1, "{rounds}");
}

#[test]
fn damaged_questions_do_no_harm() {
    let mut r = Random::new();
    let lease = Lease { guest: GUEST, gateway: HOST, dns: HOST, prefix: 24, mtu: MTU };
    let mut hello = vec![0u8; 240];
    hello[0] = 1;
    hello[236..].copy_from_slice(&[99, 130, 83, 99]);
    hello.extend([53, 1, 3, 50, 4, 192, 168, 5, 15, 255]);
    let mut hello6 = vec![3, 1, 2, 3, 0, 1, 0, 4, 1, 2, 3, 4, 0, 3, 0, 40, 0, 0, 0, 9];
    hello6.extend([0; 8]);
    hello6.extend([0, 5, 0, 24]);
    hello6.extend([1; 24]);
    let name = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x04host\x04lima\x08internal\0\0\x01\0\x01".to_vec();
    for i in 0..100_000 {
        let mut q = [&hello, &hello6, &name][i % 3].clone();
        r.damage(&mut q);
        dhcp::reply(&q, OUR_MAC, &lease);
        dhcp::reply6(&q, (GUEST_MAC, GUEST6), OUR_MAC, GUEST6, NET6.dns);
        dns::reply(&q, |_| Some(vec![HOST.into()]));
        tcp::Header::parse(&q);
        // Asked about frames only.
        dhcp::is_dhcp(&[&[0; ETH + IP4][..], &q].concat());
    }
}
