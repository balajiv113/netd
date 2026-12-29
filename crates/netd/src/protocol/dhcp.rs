//! Addresses for guests: DHCP and DHCPv6.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::ethernet::{self, EtherType, Mac, Macs};
use super::ip::{self, Endpoint, Net6, Protocol};
use super::{ETH, be16, dns, udp};

/// The ports of DHCP servers and clients.
pub const SERVER: u16 = 67;
const CLIENT: u16 = 68;
/// The port of DHCPv6 servers.
pub const SERVER6: u16 = 547;
const CLIENT6: u16 = 546;

/// Whether an Ethernet frame is for a DHCP server.
pub fn is_dhcp(f: &[u8]) -> bool {
    let (ip, port) = match ethernet::read(f).1 {
        EtherType::IP4 => (ip::parse4(&f[ETH..]).map(ip::Header::any), SERVER),
        EtherType::IP6 => (ip::parse6(&f[ETH..]).map(ip::Header::any), SERVER6),
        _ => return false,
    };
    ip.is_some_and(|ip| ip.proto == Protocol::UDP && f.len() >= ETH + ip.hlen + 4 && be16(f, ETH + ip.hlen + 2) == port)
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
pub fn reply(q: &[u8], us: Mac, l: &Lease) -> Option<Vec<u8>> {
    const DISCOVER: u8 = 1;
    const OFFER: u8 = 2;
    const REQUEST: u8 = 3;
    const ACK: u8 = 5;
    const NAK: u8 = 6;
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
        DISCOVER => OFFER,
        REQUEST if wanted.unwrap_or(ciaddr) == l.guest => ACK,
        REQUEST => NAK,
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
    if reply != NAK {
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
        opt(15, dns::DOMAIN.as_bytes());
        opt(26, &l.mtu.to_be_bytes());
    }
    r.push(255);
    r.resize(r.len().max(300), 0);
    let to = Mac(q[28..34].try_into().unwrap());
    Some(udp::frame(
        Macs { to, from: us },
        Endpoint::new(l.gateway, SERVER),
        Endpoint::new(Ipv4Addr::BROADCAST, CLIENT),
        &r,
    ))
}

/// Answers a DHCPv6 client `to` with the address `ip`, and tells whether it has
/// that from now on.
pub fn reply6(q: &[u8], to: (Mac, Ipv6Addr), us: Mac, ip: Ipv6Addr, dns: Ipv6Addr) -> Option<(Vec<u8>, bool)> {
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
    id.extend(us.0);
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
    Some((
        udp::frame(Macs { to: to.0, from: us }, Endpoint::new(Net6::ROUTER, SERVER6), Endpoint::new(to.1, CLIENT6), &r),
        bound,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::{IP4, UDP};
    use super::*;

    const US: Mac = Mac([2, 0, 0, 0, 0, 1]);
    const GUEST: Mac = Mac([2, 0, 0, 0, 0, 2]);

    fn lease() -> Lease {
        Lease {
            guest: Ipv4Addr::new(192, 168, 5, 15),
            gateway: Ipv4Addr::new(192, 168, 5, 2),
            dns: Ipv4Addr::new(192, 168, 5, 3),
            prefix: 24,
            mtu: 65520,
        }
    }

    fn query(kind: u8, wanted: Option<[u8; 4]>) -> Vec<u8> {
        let mut q = vec![0u8; 240];
        q[0] = 1;
        q[4..8].copy_from_slice(b"xid!");
        q[28..34].copy_from_slice(&GUEST.0);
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
    fn offers_acks_and_naks() {
        let kind = |f: &[u8]| f[ETH + IP4 + UDP + 242];
        let offer = reply(&query(1, None), US, &lease()).unwrap();
        assert_eq!(kind(&offer), 2);
        let body = &offer[ETH + IP4 + UDP..];
        assert_eq!(&body[4..8], b"xid!");
        assert_eq!(&body[16..20], &[192, 168, 5, 15]);
        assert!(body.windows(6).any(|w| w == [1, 4, 255, 255, 255, 0]));
        assert!(body.windows(10).any(|w| w == b"\x0f\x08internal"));
        assert_eq!(kind(&reply(&query(3, Some([192, 168, 5, 15])), US, &lease()).unwrap()), 5);
        assert_eq!(kind(&reply(&query(3, Some([10, 0, 0, 1])), US, &lease()).unwrap()), 6);
        assert!(reply(&query(7, None), US, &lease()).is_none());
        // Truncated options must not panic.
        let q = query(1, Some([1, 2, 3, 4]));
        for n in 0..q.len() {
            let _ = reply(&q[..n], US, &lease());
        }
    }
}
