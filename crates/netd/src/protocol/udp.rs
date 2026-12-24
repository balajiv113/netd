//! UDP.

use super::checksum::Sum;
use super::ethernet::Macs;
use super::ip::{self, Endpoint, Protocol};
use super::{ETH, UDP, be16};

/// Of a datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub sport: u16,
    pub dport: u16,
    /// Bytes of data.
    pub len: usize,
}

impl Header {
    /// Parses the header of a datagram that has `room` bytes in its packet.
    pub fn parse(b: &[u8], room: usize) -> Option<Self> {
        if b.len() < UDP {
            return None;
        }
        let len = usize::from(be16(b, 4));
        (UDP..=room).contains(&len).then(|| Header { sport: be16(b, 0), dport: be16(b, 2), len: len - UDP })
    }
}

/// Builds a frame with a complete checksum.
pub fn frame(macs: Macs, src: Endpoint, dst: Endpoint, data: &[u8]) -> Vec<u8> {
    let l4 = UDP + data.len();
    let mut b = vec![0u8; ETH + ip::len(&src.ip) + l4];
    let at = ip::write(&mut b, macs, src.ip, dst.ip, Protocol::UDP, l4);
    let u = &mut b[at..];
    u[..2].copy_from_slice(&src.port.to_be_bytes());
    u[2..4].copy_from_slice(&dst.port.to_be_bytes());
    u[4..6].copy_from_slice(&(l4 as u16).to_be_bytes());
    u[UDP..].copy_from_slice(data);
    let c = never_zero(Sum::pseudo(src.ip, dst.ip, Protocol::UDP, l4).with(u).checksum());
    u[6..8].copy_from_slice(&c.to_be_bytes());
    b
}

/// Zero would mean that there is no checksum.
pub fn never_zero(c: u16) -> u16 {
    if c == 0 { 0xffff } else { c }
}

/// Whether a datagram, header included, is undamaged as far as it tells.
pub fn is_good(b: &[u8], src: std::net::IpAddr, dst: std::net::IpAddr) -> bool {
    b.len() < UDP || be16(b, 6) == 0 || Sum::pseudo(src, dst, Protocol::UDP, b.len()).with(b).is_good()
}

#[cfg(test)]
mod tests {
    use super::super::IP4;
    use super::super::ethernet::Mac;
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn checksum_verifies() {
        for data in [&b"odd"[..], b"even"] {
            let (s, d) = (Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8));
            let macs = Macs { to: Mac([2, 0, 0, 0, 0, 2]), from: Mac([2, 0, 0, 0, 0, 1]) };
            let mut f = frame(macs, Endpoint::new(s, 53), Endpoint::new(d, 9), data);
            let u = &mut f[ETH + IP4..];
            assert_eq!(Header::parse(u, u.len()), Some(Header { sport: 53, dport: 9, len: data.len() }));
            assert_eq!(Header::parse(u, u.len() - 1), None);
            assert!(is_good(u, s.into(), d.into()));
            u[UDP] ^= 1;
            assert!(!is_good(u, s.into(), d.into()));
        }
    }
}
