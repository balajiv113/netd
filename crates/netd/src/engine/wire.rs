//! Packet formats for the vhost-user-net device: parsing and building of
//! Ethernet, ARP, IP, TCP, UDP, ICMP, neighbour discovery and DHCP. No I/O and
//! no state.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::seg::{self, segs_range};

pub type Mac = [u8; 6];

pub const ETH: usize = 14;
pub const IP4: usize = 20;
pub const IP6: usize = 40;
pub const TCP: usize = 20;
pub const UDP: usize = 8;
pub const ETHERTYPE_IP4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IP6: u16 = 0x86dd;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMP6: u8 = 58;

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const PSH: u8 = 8;
pub const ACK: u8 = 16;

pub fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

pub fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Adds `b` to a ones'-complement sum. Only the last piece of a sum may have
/// an odd length.
pub fn sum(mut acc: u64, b: &[u8]) -> u64 {
    // The sum of larger words folds to the same, in either byte order; plain
    // additions of native words are what compilers turn into vector code.
    let (words, rest) = b.as_chunks::<4>();
    let mut native = 0u64;
    for w in words {
        native += u64::from(u32::from_ne_bytes(*w));
    }
    acc += u64::from(u16::from_be(fold(native)));
    let (words, rest) = rest.as_chunks::<2>();
    for w in words {
        acc += u64::from(u16::from_be_bytes(*w));
    }
    if let [x] = rest {
        acc += u64::from(*x) << 8;
    }
    acc
}

pub fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// `sum` of the byte range `off..off + len` of `segs`.
pub fn segs_sum(segs: &[seg::Seg], off: usize, len: usize) -> u64 {
    let (mut acc, mut odd) = (0, false);
    segs_range(segs, off, len, |p, n| {
        // SAFETY: guest memory, mapped while there are pieces of it.
        let part = fold(sum(0, unsafe { std::slice::from_raw_parts(p, n) }));
        acc += u64::from(if odd { part.swap_bytes() } else { part });
        odd ^= n % 2 == 1;
    });
    acc
}

/// Unfolded sum of the pseudo header; folded, it is what a checksum field
/// holds when the checksum is left to the receiver (virtio NEEDS_CSUM).
pub fn pseudo(src: impl Into<IpAddr>, dst: impl Into<IpAddr>, proto: u8, l4_len: usize) -> u64 {
    let add = |acc, ip| match ip {
        IpAddr::V4(ip) => sum(acc, &ip.octets()),
        IpAddr::V6(ip) => sum(acc, &ip.octets()),
    };
    add(add(0, src.into()), dst.into()) + u64::from(proto) + l4_len as u64
}

pub fn eth(b: &mut [u8], dst: Mac, src: Mac, ethertype: u16) {
    b[..6].copy_from_slice(&dst);
    b[6..12].copy_from_slice(&src);
    b[12..14].copy_from_slice(&ethertype.to_be_bytes());
}

pub fn ip4(b: &mut [u8], src: Ipv4Addr, dst: Ipv4Addr, proto: u8, total: usize) {
    b[..IP4].fill(0);
    b[0] = 0x45;
    b[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    b[6] = 0x40; // don't fragment
    b[8] = 64;
    b[9] = proto;
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    let c = !fold(sum(0, &b[..IP4]));
    b[10..12].copy_from_slice(&c.to_be_bytes());
}

fn ip6(b: &mut [u8], src: Ipv6Addr, dst: Ipv6Addr, proto: u8, l4_len: usize) {
    b[..4].copy_from_slice(&[0x60, 0, 0, 0]);
    b[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    b[6] = proto;
    // What neighbour discovery needs.
    b[7] = if proto == PROTO_ICMP6 { 255 } else { 64 };
    b[8..24].copy_from_slice(&src.octets());
    b[24..40].copy_from_slice(&dst.octets());
}

/// Size of the IP header in front of packets for `ip`.
pub fn ip_len(ip: &IpAddr) -> usize {
    if ip.is_ipv4() { IP4 } else { IP6 }
}

/// Writes Ethernet and IP headers for two addresses of a kind, and returns
/// their size. `macs` are those of the receiver and the sender.
pub fn eth_ip(b: &mut [u8], macs: (Mac, Mac), src: IpAddr, dst: IpAddr, proto: u8, l4_len: usize) -> usize {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            eth(b, macs.0, macs.1, ETHERTYPE_IP4);
            ip4(&mut b[ETH..], s, d, proto, IP4 + l4_len);
            ETH + IP4
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            eth(b, macs.0, macs.1, ETHERTYPE_IP6);
            ip6(&mut b[ETH..], s, d, proto, l4_len);
            ETH + IP6
        }
        _ => unreachable!("addresses of a packet are of a kind"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ip<A = IpAddr> {
    pub src: A,
    pub dst: A,
    pub proto: u8,
    pub hlen: usize,
    pub total: usize,
}

/// Parses an IPv4 header; None for anything malformed or fragmented.
pub fn parse_ip4(b: &[u8]) -> Option<Ip<Ipv4Addr>> {
    if b.len() < IP4 || b[0] >> 4 != 4 {
        return None;
    }
    let hlen = usize::from(b[0] & 15) * 4;
    let total = usize::from(be16(b, 2));
    if hlen < IP4 || total < hlen || be16(b, 6) & 0x3fff != 0 {
        return None;
    }
    let ip = |o: usize| Ipv4Addr::new(b[o], b[o + 1], b[o + 2], b[o + 3]);
    Some(Ip { src: ip(12), dst: ip(16), proto: b[9], hlen, total })
}

/// Parses an IPv6 header. Packets with extension headers, fragments among them,
/// have a `proto` that nobody handles.
pub fn parse_ip6(b: &[u8]) -> Option<Ip<Ipv6Addr>> {
    if b.len() < IP6 || b[0] >> 4 != 6 {
        return None;
    }
    let ip = |o: usize| <[u8; 16]>::try_from(&b[o..o + 16]).unwrap().into();
    Some(Ip { src: ip(8), dst: ip(24), proto: b[6], hlen: IP6, total: IP6 + usize::from(be16(b, 4)) })
}

impl<A: Into<IpAddr>> Ip<A> {
    pub fn any(self) -> Ip {
        Ip { src: self.src.into(), dst: self.dst.into(), proto: self.proto, hlen: self.hlen, total: self.total }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Seg {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub hlen: usize,
    pub flags: u8,
    pub wnd: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
}

/// Parses a TCP header; options are only looked at on SYN segments.
pub fn parse_tcp(b: &[u8]) -> Option<Seg> {
    if b.len() < TCP {
        return None;
    }
    let hlen = usize::from(b[12] >> 4) * 4;
    if hlen < TCP || hlen > b.len() {
        return None;
    }
    let mut s = Seg {
        sport: be16(b, 0),
        dport: be16(b, 2),
        seq: be32(b, 4),
        ack: be32(b, 8),
        hlen,
        flags: b[13],
        wnd: be16(b, 14),
        ..Default::default()
    };
    if s.flags & SYN != 0 {
        let mut o = &b[TCP..hlen];
        while let [kind, rest @ ..] = o {
            match kind {
                0 => break,
                1 => o = rest,
                _ => {
                    let len = usize::from(*rest.first()?);
                    if len < 2 || len > o.len() {
                        break;
                    }
                    match (kind, len) {
                        (2, 4) => s.mss = Some(be16(o, 2)),
                        (3, 3) => s.wscale = Some(o[2].min(14)),
                        _ => {}
                    }
                    o = &o[len..];
                }
            }
        }
    }
    Some(s)
}

/// Writes a TCP header without options and a zero checksum.
pub fn tcp(b: &mut [u8], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, wnd: u16) {
    b[..TCP].fill(0);
    b[..2].copy_from_slice(&sport.to_be_bytes());
    b[2..4].copy_from_slice(&dport.to_be_bytes());
    b[4..8].copy_from_slice(&seq.to_be_bytes());
    b[8..12].copy_from_slice(&ack.to_be_bytes());
    b[12] = 5 << 4;
    b[13] = flags;
    b[14..16].copy_from_slice(&wnd.to_be_bytes());
}

/// SYN options: MSS and, if `wscale`, a window scale.
pub fn syn_options(mss: u16, wscale: Option<u8>) -> Vec<u8> {
    let mut o = vec![2, 4];
    o.extend_from_slice(&mss.to_be_bytes());
    if let Some(w) = wscale {
        o.extend_from_slice(&[1, 3, 3, w]);
    }
    o
}

/// Builds a UDP frame with a complete checksum.
pub fn udp_frame(macs: (Mac, Mac), src: (impl Into<IpAddr>, u16), dst: (impl Into<IpAddr>, u16), data: &[u8]) -> Vec<u8> {
    let (src, dst) = ((src.0.into(), src.1), (dst.0.into(), dst.1));
    let l4 = UDP + data.len();
    let mut b = vec![0u8; ETH + ip_len(&src.0) + l4];
    let at = eth_ip(&mut b, macs, src.0, dst.0, PROTO_UDP, l4);
    let u = &mut b[at..];
    u[..2].copy_from_slice(&src.1.to_be_bytes());
    u[2..4].copy_from_slice(&dst.1.to_be_bytes());
    u[4..6].copy_from_slice(&(l4 as u16).to_be_bytes());
    u[UDP..].copy_from_slice(data);
    let c = match !fold(sum(pseudo(src.0, dst.0, PROTO_UDP, l4), u)) {
        0 => 0xffff, // zero means "no checksum"
        c => c,
    };
    u[6..8].copy_from_slice(&c.to_be_bytes());
    b
}

/// Answers an ARP request for an address that is `ours`.
pub fn arp_reply(p: &[u8], us: Mac, ours: impl Fn(Ipv4Addr) -> bool) -> Option<Vec<u8>> {
    if p.len() < 28 || p[..8] != [0, 1, 8, 0, 6, 4, 0, 1] {
        return None;
    }
    let target = Ipv4Addr::new(p[24], p[25], p[26], p[27]);
    if !ours(target) {
        return None;
    }
    let sender: Mac = p[8..14].try_into().unwrap();
    let mut b = vec![0u8; ETH + 28];
    eth(&mut b, sender, us, ETHERTYPE_ARP);
    let a = &mut b[ETH..];
    a[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    a[8..14].copy_from_slice(&us);
    a[14..18].copy_from_slice(&p[24..28]);
    a[18..28].copy_from_slice(&p[8..18]);
    Some(b)
}

/// Asks who has `ip`.
pub fn arp_request(us: (Mac, Ipv4Addr), ip: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![0u8; ETH + 28];
    eth(&mut b, [0xff; 6], us.0, ETHERTYPE_ARP);
    let a = &mut b[ETH..];
    a[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    a[8..14].copy_from_slice(&us.0);
    a[14..18].copy_from_slice(&us.1.octets());
    a[24..28].copy_from_slice(&ip.octets());
    b
}

/// Builds a frame with an ICMP message, whose checksum is filled in.
pub fn icmp_frame(macs: (Mac, Mac), src: IpAddr, dst: IpAddr, icmp: &[u8]) -> Vec<u8> {
    let proto = if src.is_ipv4() { PROTO_ICMP } else { PROTO_ICMP6 };
    let mut b = vec![0u8; ETH + ip_len(&src) + icmp.len()];
    let at = eth_ip(&mut b, macs, src, dst, proto, icmp.len());
    let p = &mut b[at..];
    p.copy_from_slice(icmp);
    icmp_checksum(p, if src.is_ipv4() { 0 } else { pseudo(src, dst, proto, icmp.len()) });
    b
}

/// Fills in the checksum of an ICMP message. Only the one of IPv6 has a
/// `pseudo` header, which the system adds for sockets.
pub fn icmp_checksum(p: &mut [u8], pseudo: u64) {
    p[2..4].fill(0);
    let c = !fold(sum(pseudo, p));
    p[2..4].copy_from_slice(&c.to_be_bytes());
}

/// The types of an ICMP echo request and its reply.
pub fn echo(ip: &IpAddr) -> (u8, u8) {
    if ip.is_ipv4() { (8, 0) } else { (128, 129) }
}

/// Answers an ICMP echo request.
pub fn echo_reply(macs: (Mac, Mac), ip: &Ip, icmp: &[u8]) -> Option<Vec<u8>> {
    let (request, reply) = echo(&ip.src);
    if icmp.len() < 8 || icmp[0] != request {
        return None;
    }
    let mut p = icmp.to_vec();
    p[0] = reply;
    Some(icmp_frame(macs, ip.dst, ip.src, &p))
}

pub const ROUTER_SOLICITATION: u8 = 133;
pub const NEIGHBOR_SOLICITATION: u8 = 135;
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ALL_NODES_MAC: Mac = [0x33, 0x33, 0, 0, 0, 1];

/// What guests use of IPv6. They get an address over DHCPv6, and those that do
/// not ask make up their own.
#[derive(Clone, Copy, Debug)]
pub struct Net6 {
    /// Of 64 bits.
    pub prefix: Ipv6Addr,
    pub gateway: Ipv6Addr,
    pub dns: Ipv6Addr,
}

impl Net6 {
    /// The gateway's address on the link, as routers need one.
    pub const ROUTER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

    /// The address for the guest that has number `n` in the IPv4 network. It has
    /// the same digits: 192.168.5.15 is ::15.
    pub fn guest(&self, n: u32) -> Ipv6Addr {
        let digits = n.to_string().bytes().fold(0u128, |x, d| x << 4 | u128::from(d - b'0'));
        (u128::from(self.prefix) | digits).into()
    }

    /// The one that a guest makes up from its MAC address.
    pub fn made_up(&self, m: Mac) -> Ipv6Addr {
        let id = u64::from_be_bytes([m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]);
        (u128::from(self.prefix) | u128::from(id)).into()
    }

    pub fn contains(&self, ip: &Ipv6Addr) -> bool {
        ip.octets()[..8] == self.prefix.octets()[..8]
    }
}

/// How long guests keep the route unless it is announced again, in seconds.
pub const ROUTE_SECS: u16 = 9000;

/// Tells all nodes of the prefix, the route and the DNS server.
pub fn router_advert(us: Mac, n: &Net6) -> Vec<u8> {
    // There is DHCPv6, for addresses and the DNS server.
    let mut p = vec![134, 0, 0, 0, 64, 0xc0];
    p.extend(ROUTE_SECS.to_be_bytes());
    p.extend([0; 8]);
    p.extend([1, 1]);
    p.extend(us);
    // On the link, and for addresses; for ever.
    p.extend([3, 4, 64, 0xc0]);
    p.extend([0xff; 8]);
    p.extend([0; 4]);
    p.extend(n.prefix.octets());
    p.extend([25, 3, 0, 0]);
    p.extend(u32::from(ROUTE_SECS).to_be_bytes());
    p.extend(n.dns.octets());
    icmp_frame((ALL_NODES_MAC, us), Net6::ROUTER.into(), ALL_NODES.into(), &p)
}

/// Has everybody show their address.
pub fn ping_all(us: Mac, ip: Ipv6Addr) -> Vec<u8> {
    icmp_frame((ALL_NODES_MAC, us), ip.into(), ALL_NODES.into(), &[128, 0, 0, 0, 0, 0, 0, 0])
}

/// Answers the question who has an address that is `ours`.
pub fn neighbor_advert(p: &[u8], from: (Mac, Ipv6Addr), us: Mac, ours: impl Fn(Ipv6Addr) -> bool) -> Option<Vec<u8>> {
    let target: Ipv6Addr = <[u8; 16]>::try_from(p.get(8..24)?).unwrap().into();
    if !ours(target) {
        return None;
    }
    // From a router, and not to be doubted; solicited unless the guest asks
    // whether it may have the address itself.
    let nameless = from.1.is_unspecified();
    let mut a = vec![136, 0, 0, 0, if nameless { 0xa0 } else { 0xe0 }, 0, 0, 0];
    a.extend(target.octets());
    a.extend([2, 1]);
    a.extend(us);
    let to = if nameless { (ALL_NODES_MAC, ALL_NODES) } else { from };
    Some(icmp_frame((to.0, us), target.into(), to.1.into(), &a))
}

/// Whether an Ethernet frame is for a DHCP server.
pub fn is_dhcp(f: &[u8]) -> bool {
    let (ip, port) = match be16(f, 12) {
        ETHERTYPE_IP4 => (parse_ip4(&f[ETH..]).map(Ip::any), 67),
        ETHERTYPE_IP6 => (parse_ip6(&f[ETH..]).map(Ip::any), DHCP6),
        _ => return false,
    };
    ip.is_some_and(|ip| ip.proto == PROTO_UDP && f.len() >= ETH + ip.hlen + 4 && be16(f, ETH + ip.hlen + 2) == port)
}

/// The port of DHCPv6 servers.
pub const DHCP6: u16 = 547;

/// Answers a DHCPv6 client `to` with the address `ip`, and tells whether it has
/// that from now on.
pub fn dhcp6_reply(q: &[u8], to: (Mac, Ipv6Addr), us: Mac, ip: Ipv6Addr, dns: Ipv6Addr) -> Option<(Vec<u8>, bool)> {
    const SOLICIT: u8 = 1;
    const ADVERTISE: u8 = 2;
    const REQUEST: u8 = 3;
    const CONFIRM: u8 = 4;
    const RENEW: u8 = 5;
    const REBIND: u8 = 6;
    const REPLY: u8 = 7;
    const RELEASE: u8 = 8;
    const DECLINE: u8 = 9;
    const INFORMATION: u8 = 11;
    let mut id = vec![0, 3, 0, 1];
    id.extend(us);
    let kind = *q.first()?;
    let (mut client, mut server, mut wanted, mut held, mut rapid) = (None, None, None, None, false);
    let mut o = q.get(4..)?;
    while !o.is_empty() {
        let v = o.get(4..4 + usize::from(be16(o.get(..4)?, 2)))?;
        match be16(o, 0) {
            1 => client = Some(v),
            2 => server = Some(v),
            3 if wanted.is_none() => {
                wanted = Some(v.get(..4)?);
                // The first address in it.
                held = v.get(12..).filter(|a| a.len() >= 20 && be16(a, 0) == 5).map(|a| &a[4..20]);
            }
            14 => rapid = true,
            _ => {}
        }
        o = &o[4 + v.len()..];
    }
    if server.is_some_and(|s| s != id) || (client.is_none() && kind != INFORMATION) {
        return None; // the client chose another server
    }
    let mut r = vec![if kind == SOLICIT && !rapid { ADVERTISE } else { REPLY }];
    r.extend(&q[1..4]);
    let mut opt = |code: u16, v: &[u8]| {
        r.extend(code.to_be_bytes());
        r.extend((v.len() as u16).to_be_bytes());
        r.extend(v);
    };
    if let Some(c) = client {
        opt(1, c);
    }
    opt(2, &id);
    let status = |code: u16| code.to_be_bytes();
    let mut bound = false;
    match kind {
        SOLICIT | REQUEST | RENEW | REBIND => {
            if let Some(iaid) = wanted {
                // For a day, to be renewed after half of it.
                let mut ia = iaid.to_vec();
                for n in [43200u32, 69120] {
                    ia.extend(n.to_be_bytes());
                }
                let mut address = |ip: &[u8], secs: u32| {
                    ia.extend([0, 5, 0, 24]);
                    ia.extend(ip);
                    ia.extend(secs.to_be_bytes());
                    ia.extend(secs.to_be_bytes());
                };
                address(&ip.octets(), 86400);
                // The guest is to give up one from elsewhere.
                if let Some(h) = held.filter(|h| *h != ip.octets() && kind != SOLICIT) {
                    address(h, 0);
                }
                opt(3, &ia);
                bound = kind != SOLICIT || rapid;
            }
            if kind == SOLICIT && rapid {
                opt(14, &[]);
            }
        }
        // Whether what it has is right here; if not, it asks anew.
        CONFIRM => opt(13, &status(if held? == ip.octets() { 0 } else { 4 })),
        RELEASE | DECLINE => opt(13, &status(0)),
        INFORMATION => {}
        _ => return None,
    }
    opt(23, &dns.octets());
    Some((udp_frame((to.0, us), (Net6::ROUTER, DHCP6), (to.1, 546), &r), bound))
}

/// Answers a DNS query for a name that `find` knows, given in lower case.
pub fn dns_reply(q: &[u8], find: impl Fn(&str) -> Option<IpAddr>) -> Option<Vec<u8>> {
    const A: u16 = 1;
    const AAAA: u16 = 28;
    const INTERNET: u16 = 1;
    // One question of a standard query.
    if q.len() < 12 || q[2] & 0xf8 != 0 || be16(q, 4) != 1 {
        return None;
    }
    let (mut name, mut at) = (String::new(), 12);
    loop {
        let len = usize::from(*q.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || name.len() > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(q.get(at..at + len)?).ok()?);
        at += len;
    }
    if q.len() < at + 4 || be16(q, at + 2) != INTERNET {
        return None;
    }
    let ip = find(&name.to_ascii_lowercase())?;
    let kind = if ip.is_ipv4() { A } else { AAAA };
    let known = be16(q, at) == kind;
    // Authoritative, and with the client's wish for recursion.
    let mut r = vec![q[0], q[1], 0x84 | q[2] & 1, 0x80, 0, 1, 0, known.into(), 0, 0, 0, 0];
    r.extend_from_slice(&q[12..at + 4]);
    if known {
        // The question's name, for 5 seconds.
        r.extend_from_slice(&[0xc0, 12, 0, kind as u8, 0, 1, 0, 0, 0, 5, 0]);
        match ip {
            IpAddr::V4(ip) => r.extend([&[4][..], &ip.octets()].concat()),
            IpAddr::V6(ip) => r.extend([&[16][..], &ip.octets()].concat()),
        }
    }
    Some(r)
}

/// What the DHCP server hands out.
#[derive(Clone, Copy, Debug)]
pub struct Lease {
    pub guest: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub prefix: u8,
    pub mtu: u16,
}

/// Answers DISCOVER with OFFER and REQUEST with ACK (NAK for another address).
pub fn dhcp_reply(q: &[u8], us: Mac, l: &Lease) -> Option<Vec<u8>> {
    const COOKIE: [u8; 4] = [99, 130, 83, 99];
    if q.len() < 240 || q[0] != 1 || q[236..240] != COOKIE {
        return None;
    }
    let (mut kind, mut wanted, mut server) = (0, None, None);
    let mut o = &q[240..];
    while let [code, rest @ ..] = o {
        match code {
            0 => o = rest,
            255 => break,
            _ => {
                let len = usize::from(*rest.first()?);
                let v = rest.get(1..1 + len)?;
                let addr = || <[u8; 4]>::try_from(v).ok().map(Ipv4Addr::from);
                match code {
                    53 => kind = *v.first()?,
                    50 => wanted = addr(),
                    54 => server = addr(),
                    _ => {}
                }
                o = &rest[1 + len..];
            }
        }
    }
    if server.is_some_and(|s| s != l.gateway) {
        return None; // the client chose another server
    }
    let ciaddr = Ipv4Addr::new(q[12], q[13], q[14], q[15]);
    let reply = match kind {
        1 => 2,
        3 if wanted.unwrap_or(ciaddr) == l.guest => 5,
        3 => 6,
        _ => return None,
    };
    let mut r = vec![0u8; 240];
    r[0] = 2;
    r[1..3].copy_from_slice(&q[1..3]);
    r[4..8].copy_from_slice(&q[4..8]);
    r[10..12].copy_from_slice(&q[10..12]);
    r[28..44].copy_from_slice(&q[28..44]);
    r[236..240].copy_from_slice(&COOKIE);
    r.extend_from_slice(&[53, 1, reply, 54, 4]);
    r.extend_from_slice(&l.gateway.octets());
    if reply != 6 {
        r[16..20].copy_from_slice(&l.guest.octets());
        r[20..24].copy_from_slice(&l.gateway.octets());
        let mask = u32::MAX.checked_shl(32 - u32::from(l.prefix)).unwrap_or(0);
        let mut opt = |code: u8, v: &[u8]| {
            r.extend_from_slice(&[code, v.len() as u8]);
            r.extend_from_slice(v);
        };
        opt(51, &86400u32.to_be_bytes());
        opt(1, &mask.to_be_bytes());
        opt(3, &l.gateway.octets());
        opt(6, &l.dns.octets());
        opt(26, &l.mtu.to_be_bytes());
    }
    r.push(255);
    r.resize(r.len().max(300), 0);
    let mac: Mac = q[28..34].try_into().unwrap();
    Some(udp_frame((mac, us), (l.gateway, 67), (Ipv4Addr::BROADCAST, 68), &r))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_like_the_definition() {
        let data: Vec<u8> = (0..70_000u32).map(|i| (i.wrapping_mul(i) >> 7) as u8).collect();
        for r in [0..0, 0..1, 1..4, 3..10, 5..65_540, 0..70_000] {
            let b = &data[r];
            let want: u64 = b.chunks(2).map(|c| u64::from(c[0]) << 8 | u64::from(*c.get(1).unwrap_or(&0))).sum();
            assert_eq!(fold(sum(7, b)), fold(7 + want));
        }
    }

    #[test]
    fn dns_answers_for_known_names() {
        let query = |name: &str, kind: u8| {
            let mut q = vec![7, 8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for l in name.split('.') {
                q.push(l.len() as u8);
                q.extend(l.bytes());
            }
            q.extend([0, 0, kind, 0, 1]);
            q
        };
        let find = |n: &str| (n == "host.lima.internal").then_some(Ipv4Addr::new(1, 2, 3, 4).into());
        let q = query("Host.lima.internal", 1);
        let r = dns_reply(&q, find).unwrap();
        assert_eq!((&r[..8], &r[12..q.len()]), (&[7, 8, 0x85, 0x80, 0, 1, 0, 1][..], &q[12..]));
        assert_eq!(r[q.len()..], [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 1, 2, 3, 4]);
        // No IPv6 address, but the name exists.
        let r = dns_reply(&query("host.lima.internal", 28), find).unwrap();
        assert_eq!((r[3] & 15, r[7], r.len()), (0, 0, q.len()));
        assert!(dns_reply(&query("other.internal", 1), find).is_none());
        let q = query("six", 28);
        let r = dns_reply(&q, |_| Some(Ipv6Addr::LOCALHOST.into())).unwrap();
        assert_eq!((r[7], &r[q.len()..q.len() + 12], &r[q.len() + 12..]), (1, &[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16][..], &Ipv6Addr::LOCALHOST.octets()[..]));
        for n in 0..q.len() {
            assert!(dns_reply(&q[..n], |_| Some(Ipv4Addr::LOCALHOST.into())).is_none(), "{n}");
        }
    }

    const US: Mac = [2, 0, 0, 0, 0, 1];
    const GUEST: Mac = [2, 0, 0, 0, 0, 2];

    fn lease() -> Lease {
        Lease {
            guest: Ipv4Addr::new(192, 168, 5, 15),
            gateway: Ipv4Addr::new(192, 168, 5, 2),
            dns: Ipv4Addr::new(192, 168, 5, 3),
            prefix: 24,
            mtu: 65520,
        }
    }

    #[test]
    fn ip_header_roundtrip_and_checksum() {
        let (s, d) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let mut b = [0u8; IP4];
        ip4(&mut b, s, d, PROTO_TCP, 1234);
        assert_eq!(fold(sum(0, &b)), 0xffff);
        assert_eq!(parse_ip4(&b), Some(Ip { src: s, dst: d, proto: PROTO_TCP, hlen: IP4, total: 1234 }));
        b[7] = 1; // a fragment
        assert_eq!(parse_ip4(&b), None);
    }

    #[test]
    fn tcp_header_roundtrip_with_options() {
        let mut b = vec![0u8; TCP];
        tcp(&mut b, 1, 2, 3, 4, SYN | ACK, 5);
        b.extend(syn_options(1460, Some(7)));
        b[12] = ((b.len() / 4) as u8) << 4;
        let s = parse_tcp(&b).unwrap();
        assert_eq!((s.sport, s.dport, s.seq, s.ack, s.flags, s.wnd), (1, 2, 3, 4, SYN | ACK, 5));
        assert_eq!((s.mss, s.wscale), (Some(1460), Some(7)));
        // A truncated or zero-length option ends parsing instead of looping.
        b[TCP + 1] = 0;
        assert_eq!(parse_tcp(&b).unwrap().mss, None);
    }

    #[test]
    fn udp_checksum_verifies() {
        for data in [&b"odd"[..], b"even"] {
            let (s, d) = (Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8));
            let f = udp_frame((GUEST, US), (s, 53), (d, 9), data);
            let u = &f[ETH + IP4..];
            assert_eq!(fold(sum(pseudo(s, d, PROTO_UDP, u.len()), u)), 0xffff);
        }
    }

    #[test]
    fn arp_answers_for_our_addresses_only() {
        let mut p = vec![0, 1, 8, 0, 6, 4, 0, 1];
        p.extend(GUEST);
        p.extend([192, 168, 5, 15]);
        p.extend([0; 6]);
        p.extend([192, 168, 5, 2]);
        let r = arp_reply(&p, US, |ip| ip == lease().gateway).unwrap();
        assert_eq!(&r[ETH + 8..ETH + 18], &[2, 0, 0, 0, 0, 1, 192, 168, 5, 2]);
        p[27] = 15;
        assert!(arp_reply(&p, US, |ip| ip == lease().gateway).is_none());
    }

    fn dhcp(kind: u8, wanted: Option<[u8; 4]>) -> Vec<u8> {
        let mut q = vec![0u8; 240];
        q[0] = 1;
        q[4..8].copy_from_slice(b"xid!");
        q[28..34].copy_from_slice(&GUEST);
        q[236..240].copy_from_slice(&[99, 130, 83, 99]);
        q.extend([53, 1, kind]);
        if let Some(w) = wanted {
            q.extend([50, 4]);
            q.extend(w);
        }
        q.push(255);
        q
    }

    #[test]
    fn dhcp_offers_acks_and_naks() {
        let kind = |f: &[u8]| f[ETH + IP4 + UDP + 242];
        let offer = dhcp_reply(&dhcp(1, None), US, &lease()).unwrap();
        assert_eq!(kind(&offer), 2);
        let body = &offer[ETH + IP4 + UDP..];
        assert_eq!(&body[4..8], b"xid!");
        assert_eq!(&body[16..20], &[192, 168, 5, 15]);
        assert!(body.windows(6).any(|w| w == [1, 4, 255, 255, 255, 0]));
        assert_eq!(kind(&dhcp_reply(&dhcp(3, Some([192, 168, 5, 15])), US, &lease()).unwrap()), 5);
        assert_eq!(kind(&dhcp_reply(&dhcp(3, Some([10, 0, 0, 1])), US, &lease()).unwrap()), 6);
        assert!(dhcp_reply(&dhcp(7, None), US, &lease()).is_none());
        // Truncated options must not panic.
        let q = dhcp(1, Some([1, 2, 3, 4]));
        for n in 0..q.len() {
            let _ = dhcp_reply(&q[..n], US, &lease());
        }
    }
}
