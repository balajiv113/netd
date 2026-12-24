//! Ethernet, its addresses, and ARP.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::{ETH, be16};

/// A MAC address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const BROADCAST: Self = Mac([0xff; 6]);

    /// Of a group of computers, everybody included.
    pub fn is_group(self) -> bool {
        self.0[0] & 1 != 0
    }

    /// The first one in `b`.
    fn read(b: &[u8]) -> Self {
        Mac([b[0], b[1], b[2], b[3], b[4], b[5]])
    }
}

impl FromStr for Mac {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("bad MAC address {s}");
        let mut m = [0; 6];
        let mut parts = s.split([':', '-']);
        for b in &mut m {
            let p = parts.next().filter(|p| (1..=2).contains(&p.len()) && !p.starts_with('+')).ok_or_else(bad)?;
            *b = u8::from_str_radix(p, 16).map_err(|_| bad())?;
        }
        // One of a single computer.
        if parts.next().is_some() || Mac(m).is_group() { Err(bad()) } else { Ok(Mac(m)) }
    }
}

impl TryFrom<String> for Mac {
    type Error = String;

    fn try_from(s: String) -> Result<Self, String> {
        s.parse()
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        write!(f, "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
    }
}

impl From<Mac> for String {
    fn from(m: Mac) -> String {
        m.to_string()
    }
}

/// What is in a frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EtherType(pub u16);

impl EtherType {
    pub const IP4: Self = EtherType(0x0800);
    pub const ARP: Self = EtherType(0x0806);
    pub const IP6: Self = EtherType(0x86dd);
}

/// The two ends of a frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Macs {
    pub to: Mac,
    pub from: Mac,
}

/// Reads a header, for which there has to be room.
pub fn read(b: &[u8]) -> (Macs, EtherType) {
    (Macs { to: Mac::read(b), from: Mac::read(&b[6..]) }, EtherType(be16(b, 12)))
}

pub fn write(b: &mut [u8], macs: Macs, kind: EtherType) {
    b[..6].copy_from_slice(&macs.to.0);
    b[6..12].copy_from_slice(&macs.from.0);
    b[12..14].copy_from_slice(&kind.0.to_be_bytes());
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
    let mut b = vec![0u8; ETH + 28];
    write(&mut b, Macs { to: Mac::read(&p[8..]), from: us }, EtherType::ARP);
    let a = &mut b[ETH..];
    a[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    a[8..14].copy_from_slice(&us.0);
    a[14..18].copy_from_slice(&p[24..28]);
    a[18..28].copy_from_slice(&p[8..18]);
    Some(b)
}

/// Asks who has `ip`.
pub fn arp_request(us: Mac, our_ip: Ipv4Addr, ip: Ipv4Addr) -> Vec<u8> {
    let mut b = vec![0u8; ETH + 28];
    write(&mut b, Macs { to: Mac::BROADCAST, from: us }, EtherType::ARP);
    let a = &mut b[ETH..];
    a[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
    a[8..14].copy_from_slice(&us.0);
    a[14..18].copy_from_slice(&our_ip.octets());
    a[24..28].copy_from_slice(&ip.octets());
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_answers_for_our_addresses_only() {
        let mut p = vec![0, 1, 8, 0, 6, 4, 0, 1];
        p.extend([2, 0, 0, 0, 0, 2]);
        p.extend([192, 168, 5, 15]);
        p.extend([0; 6]);
        p.extend([192, 168, 5, 2]);
        let r = arp_reply(&p, Mac([2, 0, 0, 0, 0, 1]), |ip| ip == Ipv4Addr::new(192, 168, 5, 2)).unwrap();
        assert_eq!(&r[ETH + 8..ETH + 18], &[2, 0, 0, 0, 0, 1, 192, 168, 5, 2]);
        p[27] = 15;
        assert!(arp_reply(&p, Mac([2, 0, 0, 0, 0, 1]), |ip| ip == Ipv4Addr::new(192, 168, 5, 2)).is_none());
    }
}
