//! IPv4 and IPv6.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::checksum::Sum;
use super::ethernet::{self, EtherType, Mac, Macs};
use super::{ETH, IP4, IP6, be16};

/// What is in an IP packet.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Protocol(pub u8);

impl Protocol {
    pub const ICMP: Self = Protocol(1);
    pub const TCP: Self = Protocol(6);
    pub const UDP: Self = Protocol(17);
    /// The next header of IPv6 for a piece of a packet.
    pub const FRAGMENT: Self = Protocol(44);
    pub const ICMP6: Self = Protocol(58);
}

/// An address and a port.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl Endpoint {
    pub fn new(ip: impl Into<IpAddr>, port: u16) -> Self {
        Endpoint { ip: ip.into(), port }
    }
}

pub fn write4(b: &mut [u8], src: Ipv4Addr, dst: Ipv4Addr, proto: Protocol, total: usize) {
    b[..IP4].fill(0);
    b[0] = 0x45;
    b[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    b[6] = 0x40; // don't fragment
    b[8] = 64;
    b[9] = proto.0;
    b[12..16].copy_from_slice(&src.octets());
    b[16..20].copy_from_slice(&dst.octets());
    fill_checksum4(b);
}

fn write6(b: &mut [u8], src: Ipv6Addr, dst: Ipv6Addr, proto: Protocol, l4_len: usize) {
    b[..4].copy_from_slice(&[0x60, 0, 0, 0]);
    b[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    b[6] = proto.0;
    // What neighbour discovery needs.
    b[7] = if proto == Protocol::ICMP6 { 255 } else { 64 };
    b[8..24].copy_from_slice(&src.octets());
    b[24..40].copy_from_slice(&dst.octets());
}

/// Computes the checksum of an IPv4 header.
pub fn fill_checksum4(b: &mut [u8]) {
    b[10..12].fill(0);
    let c = Sum::of(&b[..IP4]).checksum();
    b[10..12].copy_from_slice(&c.to_be_bytes());
}

/// Size of the IP header in front of packets for `ip`.
pub fn len(ip: &IpAddr) -> usize {
    if ip.is_ipv4() { IP4 } else { IP6 }
}

/// Writes Ethernet and IP headers for two addresses of a kind, and returns
/// their size.
pub fn write(b: &mut [u8], macs: Macs, src: IpAddr, dst: IpAddr, proto: Protocol, l4_len: usize) -> usize {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            ethernet::write(b, macs, EtherType::IP4);
            write4(&mut b[ETH..], s, d, proto, IP4 + l4_len);
            ETH + IP4
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            ethernet::write(b, macs, EtherType::IP6);
            write6(&mut b[ETH..], s, d, proto, l4_len);
            ETH + IP6
        }
        _ => unreachable!("addresses of a packet are of a kind"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<A = IpAddr> {
    pub src: A,
    pub dst: A,
    pub proto: Protocol,
    pub hlen: usize,
    pub total: usize,
}

/// Parses an IPv4 header; None for anything malformed or fragmented.
pub fn parse4(b: &[u8]) -> Option<Header<Ipv4Addr>> {
    if b.len() < IP4 || b[0] >> 4 != 4 {
        return None;
    }
    let hlen = usize::from(b[0] & 15) * 4;
    let total = usize::from(be16(b, 2));
    if hlen < IP4 || total < hlen || be16(b, 6) & 0x3fff != 0 {
        return None;
    }
    let ip = |o: usize| Ipv4Addr::new(b[o], b[o + 1], b[o + 2], b[o + 3]);
    Some(Header { src: ip(12), dst: ip(16), proto: Protocol(b[9]), hlen, total })
}

/// Parses an IPv6 header. Packets with extension headers, fragments among them,
/// have a `proto` that nobody handles.
pub fn parse6(b: &[u8]) -> Option<Header<Ipv6Addr>> {
    if b.len() < IP6 || b[0] >> 4 != 6 {
        return None;
    }
    let ip = |o: usize| <[u8; 16]>::try_from(&b[o..o + 16]).unwrap().into();
    Some(Header { src: ip(8), dst: ip(24), proto: Protocol(b[6]), hlen: IP6, total: IP6 + usize::from(be16(b, 4)) })
}

impl<A: Into<IpAddr>> Header<A> {
    pub fn any(self) -> Header {
        Header { src: self.src.into(), dst: self.dst.into(), proto: self.proto, hlen: self.hlen, total: self.total }
    }
}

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
    pub fn made_up(&self, Mac(m): Mac) -> Ipv6Addr {
        let id = u64::from_be_bytes([m[0] ^ 2, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]]);
        (u128::from(self.prefix) | u128::from(id)).into()
    }

    pub fn contains(&self, ip: &Ipv6Addr) -> bool {
        ip.octets()[..8] == self.prefix.octets()[..8]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_checksum() {
        let (s, d) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let mut b = [0u8; IP4];
        write4(&mut b, s, d, Protocol::TCP, 1234);
        assert!(Sum::of(&b).is_good());
        assert_eq!(parse4(&b), Some(Header { src: s, dst: d, proto: Protocol::TCP, hlen: IP4, total: 1234 }));
        b[7] = 1; // a fragment
        assert_eq!(parse4(&b), None);
    }
}
