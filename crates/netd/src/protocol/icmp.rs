//! Pings, and what IPv6 finds its neighbours and routers with.

use std::net::{IpAddr, Ipv6Addr};

use super::ETH;
use super::checksum::Sum;
use super::ethernet::{Mac, Macs};
use super::ip::{self, Net6, Protocol};

/// Builds a frame with an ICMP message, whose checksum is filled in.
pub fn frame(macs: Macs, src: IpAddr, dst: IpAddr, icmp: &[u8]) -> Vec<u8> {
    let proto = if src.is_ipv4() { Protocol::ICMP } else { Protocol::ICMP6 };
    let mut b = vec![0u8; ETH + ip::len(&src) + icmp.len()];
    let at = ip::write(&mut b, macs, src, dst, proto, icmp.len());
    let p = &mut b[at..];
    p.copy_from_slice(icmp);
    fill_checksum(p, if src.is_ipv4() { Sum::default() } else { Sum::pseudo(src, dst, proto, icmp.len()) });
    b
}

/// Fills in the checksum of an ICMP message. Only the one of IPv6 has a
/// `pseudo` header, which the system adds for sockets.
pub fn fill_checksum(p: &mut [u8], pseudo: Sum) {
    p[2..4].fill(0);
    let c = pseudo.with(p).checksum();
    p[2..4].copy_from_slice(&c.to_be_bytes());
}

/// The types of an ICMP echo request and its reply.
pub fn echo(ip: &IpAddr) -> (u8, u8) {
    if ip.is_ipv4() { (8, 0) } else { (128, 129) }
}

/// Answers an ICMP echo request.
pub fn echo_reply(macs: Macs, ip: &ip::Header, icmp: &[u8]) -> Option<Vec<u8>> {
    let (request, reply) = echo(&ip.src);
    if icmp.len() < 8 || icmp[0] != request {
        return None;
    }
    let mut p = icmp.to_vec();
    p[0] = reply;
    Some(frame(macs, ip.dst, ip.src, &p))
}

pub const ROUTER_SOLICITATION: u8 = 133;
pub const NEIGHBOR_SOLICITATION: u8 = 135;
const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ALL_NODES_MAC: Mac = Mac([0x33, 0x33, 0, 0, 0, 1]);

/// How long guests keep the route unless it is announced again, in seconds.
pub const ROUTE_SECS: u16 = 9000;

/// Tells all nodes of the prefix, the route and the DNS server.
pub fn router_advert(us: Mac, n: &Net6) -> Vec<u8> {
    // There is DHCPv6, for addresses and the DNS server.
    let mut p = vec![134, 0, 0, 0, 64, 0xc0];
    p.extend(ROUTE_SECS.to_be_bytes());
    p.extend([0; 8]);
    p.extend([1, 1]);
    p.extend(us.0);
    // On the link, and for addresses; for ever.
    p.extend([3, 4, 64, 0xc0]);
    p.extend([0xff; 8]);
    p.extend([0; 4]);
    p.extend(n.prefix.octets());
    p.extend([25, 3, 0, 0]);
    p.extend(u32::from(ROUTE_SECS).to_be_bytes());
    p.extend(n.dns.octets());
    frame(Macs { to: ALL_NODES_MAC, from: us }, Net6::ROUTER.into(), ALL_NODES.into(), &p)
}

/// Has everybody show their address.
pub fn ping_all(us: Mac, ip: Ipv6Addr) -> Vec<u8> {
    frame(Macs { to: ALL_NODES_MAC, from: us }, ip.into(), ALL_NODES.into(), &[128, 0, 0, 0, 0, 0, 0, 0])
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
    a.extend(us.0);
    let to = if nameless { (ALL_NODES_MAC, ALL_NODES) } else { from };
    Some(frame(Macs { to: to.0, from: us }, target.into(), to.1.into(), &a))
}
