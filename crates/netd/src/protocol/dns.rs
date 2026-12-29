//! DNS messages: a question, and the answer to it.

use std::net::IpAddr;

use super::be16;

/// The port of servers.
pub const PORT: u16 = 53;
/// The domain that guests have their names in, which is reserved for private use.
pub const DOMAIN: &str = "internal";
/// What fits a message over UDP if the client does not say.
const SMALL: usize = 512;
/// The most over UDP, so that it is not split up.
const LARGE: usize = 1232;

const INTERNET: u16 = 1;
const OPT: u16 = 41;

/// The types of records that netd itself looks at.
pub const A: u16 = 1;
pub const AAAA: u16 = 28;
#[cfg(target_os = "macos")]
pub const ANY: u16 = 255;

/// How a query ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// Also if there is no such record.
    Fine = 0,
    Failed = 2,
    #[cfg(target_os = "macos")]
    Unsupported = 4,
    Refused = 5,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Record {
    /// As in a message, not compressed.
    pub name: Vec<u8>,
    pub kind: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

/// A standard query with one question about the internet.
pub struct Query<'a> {
    message: &'a [u8],
    /// Where the question ends.
    end: usize,
    pub kind: u16,
    /// What the client takes over UDP, if it uses EDNS.
    edns: Option<usize>,
}

/// The end of a name that is not compressed.
fn name_end(m: &[u8], mut at: usize) -> Option<usize> {
    let from = at;
    loop {
        let len = usize::from(*m.get(at)?);
        at += 1 + len;
        if len > 63 || at - from > 255 {
            return None;
        }
        if len == 0 {
            return Some(at);
        }
    }
}

/// The parts of a name that `name_end` has seen.
fn labels(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = name;
    std::iter::from_fn(move || {
        let (&len, more) = rest.split_first().filter(|(len, _)| **len > 0)?;
        let (label, more) = more.split_at_checked(len.into())?;
        rest = more;
        Some(label)
    })
}

impl<'a> Query<'a> {
    pub fn parse(message: &'a [u8]) -> Option<Self> {
        if message.len() < 12 || message[2] & 0xf8 != 0 || be16(message, 4) != 1 {
            return None;
        }
        let at = name_end(message, 12)?;
        if message.len() < at + 4 || be16(message, at + 2) != INTERNET {
            return None;
        }
        let end = at + 4;
        // Queries have no other records before it.
        let more = &message[end..];
        let edns = (be16(message, 6) == 0
            && be16(message, 8) == 0
            && more.len() >= 11
            && more[0] == 0
            && be16(more, 1) == OPT)
            .then(|| be16(more, 3).into());
        Some(Query { message, end, kind: be16(message, at), edns })
    }

    /// As in a message.
    pub fn name(&self) -> &'a [u8] {
        &self.message[12..self.end - 4]
    }

    /// In lower case, with dots; None if it is not text.
    pub fn host(&self) -> Option<String> {
        let labels: Option<Vec<_>> = labels(self.name()).map(|l| std::str::from_utf8(l).ok()).collect();
        Some(labels?.join(".").to_ascii_lowercase())
    }

    /// The most that fits an answer over UDP.
    pub fn room(&self) -> usize {
        self.edns.map_or(SMALL, |n| n.clamp(SMALL, LARGE))
    }

    /// The answer, in at most `room` bytes. If that is too little it says so,
    /// and the client asks again over TCP.
    pub fn answer(&self, authoritative: bool, outcome: Outcome, records: &[Record], room: usize) -> Vec<u8> {
        let q = self.message;
        // With the client's wish for recursion, which there is.
        let mut r = vec![
            q[0],
            q[1],
            0x80 | u8::from(authoritative) << 2 | q[2] & 1,
            0x80 | outcome as u8,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            self.edns.is_some().into(),
        ];
        r.extend_from_slice(&q[12..self.end]);
        let start = r.len();
        for (n, record) in records.iter().enumerate() {
            if record.name.eq_ignore_ascii_case(self.name()) {
                // The question's.
                r.extend([0xc0, 12]);
            } else {
                r.extend_from_slice(&record.name);
            }
            r.extend(record.kind.to_be_bytes());
            r.extend(INTERNET.to_be_bytes());
            r.extend(record.ttl.to_be_bytes());
            r.extend((record.data.len() as u16).to_be_bytes());
            r.extend_from_slice(&record.data);
            if r.len() + 11 * usize::from(self.edns.is_some()) > room {
                const TRUNCATED: u8 = 2;
                r.truncate(start);
                r[2] |= TRUNCATED;
                r[6..8].fill(0);
                break;
            }
            r[6..8].copy_from_slice(&(n as u16 + 1).to_be_bytes());
        }
        if self.edns.is_some() {
            let [a, b] = (LARGE as u16).to_be_bytes();
            r.extend([0, 0, OPT as u8, a, b, 0, 0, 0, 0, 0, 0]);
        }
        r
    }

    /// Those of `ips` that were asked for.
    pub fn addresses(&self, ips: &[IpAddr], ttl: u32) -> Vec<Record> {
        let record = |ip: &IpAddr| {
            let (kind, data) = match ip {
                IpAddr::V4(ip) => (A, ip.octets().to_vec()),
                IpAddr::V6(ip) => (AAAA, ip.octets().to_vec()),
            };
            Record { name: self.name().to_vec(), kind, ttl, data }
        };
        ips.iter().map(record).filter(|r| r.kind == self.kind).collect()
    }
}

/// Answers a DNS query for a name that `find` knows, given in lower case.
pub fn reply(q: &[u8], find: impl Fn(&str) -> Option<Vec<IpAddr>>) -> Option<Vec<u8>> {
    let q = Query::parse(q)?;
    let ips = find(&q.host()?)?;
    Some(q.answer(true, Outcome::Fine, &q.addresses(&ips, 5), q.room()))
}

/// What a guest hears that may not ask.
pub fn refuse(q: &[u8]) -> Option<Vec<u8>> {
    let q = Query::parse(q)?;
    Some(q.answer(false, Outcome::Refused, &[], q.room()))
}

#[cfg(any(test, target_os = "macos"))]
/// A name of a message as text, with what is special in it escaped.
pub fn to_text(name: &[u8]) -> String {
    let mut s = String::new();
    for label in labels(name) {
        for &b in label {
            match b {
                b'.' | b'\\' => s.extend(['\\', b.into()]),
                b'!'..=b'~' => s.push(b.into()),
                _ => s.push_str(&format!("\\{b:03}")),
            }
        }
        s.push('.');
    }
    if s.is_empty() { ".".into() } else { s }
}

#[cfg(any(test, target_os = "macos"))]
/// The other way.
pub fn from_text(text: &[u8]) -> Option<Vec<u8>> {
    let (mut name, mut label) = (vec![], vec![]);
    let mut rest = text;
    while let [b, more @ ..] = rest {
        rest = more;
        match (b, more) {
            (b'.', _) if label.is_empty() => {}
            (b'.', _) => {
                name.push(u8::try_from(label.len()).ok()?);
                name.append(&mut label);
            }
            (b'\\', [x, y, z, more @ ..]) if [x, y, z].iter().all(|d| d.is_ascii_digit()) => {
                let n = [x, y, z].iter().fold(0u16, |n, d| n * 10 + u16::from(*d - b'0'));
                label.push(u8::try_from(n).ok()?);
                rest = more;
            }
            (b'\\', [b, more @ ..]) => {
                label.push(*b);
                rest = more;
            }
            _ => label.push(*b),
        }
    }
    if !label.is_empty() {
        name.push(u8::try_from(label.len()).ok()?);
        name.append(&mut label);
    }
    name.push(0);
    (name_end(&name, 0) == Some(name.len())).then_some(name)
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
        let find = |n: &str| (n == "host.lima.internal").then(|| vec![Ipv4Addr::new(1, 2, 3, 4).into()]);
        let q = query("Host.lima.internal", 1);
        let r = reply(&q, find).unwrap();
        assert_eq!((&r[..8], &r[12..q.len()]), (&[7, 8, 0x85, 0x80, 0, 1, 0, 1][..], &q[12..]));
        assert_eq!(r[q.len()..], [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 1, 2, 3, 4]);
        // No IPv6 address, but the name exists.
        let r = reply(&query("host.lima.internal", 28), find).unwrap();
        assert_eq!((r[3] & 15, r[7], r.len()), (0, 0, q.len()));
        assert!(reply(&query("other.internal", 1), find).is_none());
        let q = query("six", 28);
        let r = reply(&q, |_| Some(vec![Ipv6Addr::LOCALHOST.into()])).unwrap();
        assert_eq!(
            (r[7], &r[q.len()..q.len() + 12], &r[q.len() + 12..]),
            (1, &[0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16][..], &Ipv6Addr::LOCALHOST.octets()[..])
        );
        for n in 0..q.len() {
            assert!(reply(&q[..n], |_| Some(vec![Ipv4Addr::LOCALHOST.into()])).is_none(), "{n}");
        }
    }

    #[test]
    fn answers_with_records() {
        let mut q = b"\x07\x08\x01\0\0\x01\0\0\0\0\0\0\x03wWw\x01x\0\0\x01\0\x01".to_vec();
        let name = b"\x03www\x01x\0".to_vec();
        let to = b"\x01y\0".to_vec();
        let alias = Record { name, kind: 5, ttl: 300, data: to.clone() };
        let at = |n: u8| Record { name: to.clone(), kind: A, ttl: 1, data: vec![10, 0, 0, n] };
        let small = Query::parse(&q).unwrap();
        assert_eq!((small.host().unwrap().as_str(), small.kind, small.room()), ("www.x", A, 512));
        let r = small.answer(false, Outcome::Fine, &[alias, at(1)], 512);
        assert_eq!((&r[2..12], &r[12..q.len()]), (&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0][..], &q[12..]));
        assert_eq!(
            r[q.len()..],
            *b"\xc0\x0c\0\x05\0\x01\0\0\x01\x2c\0\x03\x01y\0\x01y\0\0\x01\0\x01\0\0\0\x01\0\x04\x0a\0\0\x01"
        );
        // Too much: nothing but the wish for TCP.
        let many: Vec<_> = (0..100).map(at).collect();
        let r = small.answer(false, Outcome::Fine, &many, small.room());
        assert_eq!((r[2], &r[6..8], r.len()), (0x83, &[0, 0][..], q.len()));
        assert_eq!(small.answer(false, Outcome::Fine, &many, 65535)[6..8], [0, 100]);
        assert_eq!(small.answer(false, Outcome::Failed, &[], 512)[3], 0x82);
        // A client that takes more, and an answer that says the same.
        q[11] = 1;
        q.extend(b"\0\0\x29\x10\0\0\0\0\0\0\0");
        let large = Query::parse(&q).unwrap();
        assert_eq!(large.room(), 1232);
        let r = large.answer(false, Outcome::Fine, &many[..60], large.room());
        assert_eq!((&r[6..12], &r[r.len() - 11..]), (&[0, 60, 0, 0, 0, 1][..], &b"\0\0\x29\x04\xd0\0\0\0\0\0\0"[..]));
        assert!(r.len() > 512 && r.len() <= 1232);
    }

    #[test]
    fn names_as_text() {
        for (name, text) in [
            (&b"\0"[..], "."),
            (b"\x03www\x01x\0", "www.x."),
            (b"\x04a.\\ \x02\xc3\xa4\0", "a\\.\\\\\\032.\\195\\164."),
        ] {
            assert_eq!(to_text(name), text);
            assert_eq!(from_text(text.as_bytes()).as_deref(), Some(name));
        }
        assert_eq!(from_text(b"www.x").unwrap(), b"\x03www\x01x\0");
        for bad in ["a".repeat(64), "a.".repeat(128), "\\999".into()] {
            assert_eq!(from_text(bad.as_bytes()), None);
        }
    }
}
