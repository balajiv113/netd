//! DNS, for the names that netd itself knows.

use std::net::IpAddr;

use super::be16;

/// The port of servers.
pub const PORT: u16 = 53;

/// Answers a DNS query for a name that `find` knows, given in lower case.
pub fn reply(q: &[u8], find: impl Fn(&str) -> Option<IpAddr>) -> Option<Vec<u8>> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn answers_for_known_names() {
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
        let r = reply(&q, find).unwrap();
        assert_eq!((&r[..8], &r[12..q.len()]), (&[7, 8, 0x85, 0x80, 0, 1, 0, 1][..], &q[12..]));
        assert_eq!(r[q.len()..], [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 1, 2, 3, 4]);
        // No IPv6 address, but the name exists.
        let r = reply(&query("host.lima.internal", 28), find).unwrap();
        assert_eq!((r[3] & 15, r[7], r.len()), (0, 0, q.len()));
        assert!(reply(&query("other.internal", 1), find).is_none());
        let q = query("six", 28);
        let r = reply(&q, |_| Some(Ipv6Addr::LOCALHOST.into())).unwrap();
        assert_eq!((r[7], &r[q.len()..q.len() + 12], &r[q.len() + 12..]), (1, &[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16][..], &Ipv6Addr::LOCALHOST.octets()[..]));
        for n in 0..q.len() {
            assert!(reply(&q[..n], |_| Some(Ipv4Addr::LOCALHOST.into())).is_none(), "{n}");
        }
    }
}
