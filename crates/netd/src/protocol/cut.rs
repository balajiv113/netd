//! Cuts large TCP packets into those that would be on a real network, for
//! guests that do not take large ones.

use std::ops::Range;

use super::checksum::Sum;
use super::ethernet::{self, EtherType};
use super::ip::{self, Protocol};
use super::tcp::{self, Seq};
use super::{ETH, IP6, be16};

const FIN: u8 = 1;
const PSH: u8 = 8;
const CWR: u8 = 128;

/// A large packet, by its headers.
pub struct Cut<'a> {
    /// All of them, options included.
    head: &'a [u8],
    ip: ip::Header,
    tcp: tcp::Header,
    data: usize,
    size: usize,
}

impl<'a> Cut<'a> {
    /// `frame` has at least the headers of a frame of `len` bytes that is to
    /// become ones with `size` bytes of data. None if it is not TCP.
    pub fn new(frame: &'a [u8], len: usize, size: usize) -> Option<Self> {
        let p = frame.get(ETH..)?;
        let ip = match ethernet::read(frame).1 {
            EtherType::IP4 => ip::parse4(p)?.any(),
            EtherType::IP6 => ip::parse6(p)?.any(),
            _ => return None,
        };
        if ip.proto != Protocol::TCP || ETH + ip.total > len || size == 0 {
            return None;
        }
        let tcp = tcp::Header::parse(p.get(ip.hlen..)?)?;
        let data = ip.total.checked_sub(ip.hlen + tcp.hlen)?;
        Some(Cut { head: &frame[..ETH + ip.hlen + tcp.hlen], ip, tcp, data, size })
    }

    /// How many packets it becomes.
    pub fn count(&self) -> usize {
        self.data.div_ceil(self.size).max(1)
    }

    /// Where the data of one is in the large packet.
    pub fn data(&self, i: usize) -> Range<usize> {
        let at = self.head.len();
        at + (i * self.size).min(self.data)..at + ((i + 1) * self.size).min(self.data)
    }

    /// The headers of one, with `sum` that of its data.
    pub fn head(&self, i: usize, sum: Sum) -> Vec<u8> {
        let mut b = self.head.to_vec();
        let l4_len = self.tcp.hlen + self.data(i).len();
        let (p, t) = b[ETH..].split_at_mut(self.ip.hlen);
        if self.ip.src.is_ipv4() {
            p[2..4].copy_from_slice(&((self.ip.hlen + l4_len) as u16).to_be_bytes());
            let id = be16(p, 4).wrapping_add(i as u16);
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[10..12].fill(0);
            let c = Sum::of(p).checksum();
            p[10..12].copy_from_slice(&c.to_be_bytes());
        } else {
            p[4..6].copy_from_slice(&((self.ip.hlen - IP6 + l4_len) as u16).to_be_bytes());
        }
        let Seq(seq) = self.tcp.seq + (i * self.size) as u32;
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        // Said once, by the first and by the last one.
        if i > 0 {
            t[13] &= !CWR;
        }
        if i + 1 < self.count() {
            t[13] &= !(FIN | PSH);
        }
        tcp::set_checksum(t, 0);
        // The headers have an even length.
        let c = Sum::pseudo(self.ip.src, self.ip.dst, Protocol::TCP, l4_len).with(t).with_part(sum, false).checksum();
        tcp::set_checksum(t, c);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::super::ethernet::{Mac, Macs};
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn packet(src: IpAddr, dst: IpAddr, data: &[u8]) -> Vec<u8> {
        let l4 = 32 + data.len();
        let mut b = vec![0; ETH + ip::len(&src) + l4];
        let at = ip::write(&mut b, Macs { to: Mac([2; 6]), from: Mac([4; 6]) }, src, dst, Protocol::TCP, l4);
        let h = tcp::Header {
            sport: 1,
            dport: 2,
            seq: Seq(u32::MAX - 1000),
            ack: Seq(7),
            hlen: 32,
            wnd: 9,
            ..Default::default()
        };
        h.write(&mut b[at..]);
        b[at + 13] = CWR | FIN | PSH | 16;
        b[at + 20..at + 32].copy_from_slice(&[1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8]);
        b[at + 32..].copy_from_slice(data);
        b
    }

    #[test]
    fn pieces_make_up_the_whole() {
        let v4 = (Ipv4Addr::new(10, 0, 0, 1).into(), Ipv4Addr::new(10, 0, 0, 2).into());
        let v6 = (Ipv6Addr::LOCALHOST.into(), Ipv6Addr::UNSPECIFIED.into());
        for (src, dst) in [v4, v6] {
            for (len, size, count) in [(0, 100, 1), (100, 100, 1), (101, 100, 2), (5001, 1447, 4), (60_000, 32_768, 2)]
            {
                let data: Vec<u8> = (0..len).map(|i| (i * 7 + i / 251) as u8).collect();
                let whole = packet(src, dst, &data);
                let c = Cut::new(&whole[..whole.len() - len], whole.len(), size).unwrap();
                assert_eq!(c.count(), count);
                let mut all = Vec::new();
                for i in 0..count {
                    let d = &whole[c.data(i)];
                    let head = c.head(i, Sum::of(d));
                    let ip = match src {
                        IpAddr::V4(_) => ip::parse4(&[&head[ETH..], d].concat()).unwrap().any(),
                        IpAddr::V6(_) => ip::parse6(&[&head[ETH..], d].concat()).unwrap().any(),
                    };
                    assert_eq!((ip.src, ip.dst, ip.total), (src, dst, head.len() + d.len() - ETH));
                    if src.is_ipv4() {
                        assert!(Sum::of(&head[ETH..ETH + ip.hlen]).is_good());
                        assert_eq!(be16(&head, ETH + 4), i as u16);
                    }
                    let t = &head[ETH + ip.hlen..];
                    assert!(Sum::pseudo(src, dst, Protocol::TCP, t.len() + d.len()).with(t).with(d).is_good());
                    let h = tcp::Header::parse(t).unwrap();
                    assert_eq!((h.seq, h.ack), (Seq(u32::MAX - 1000) + all.len() as u32, Seq(7)));
                    let (first, last) = (i == 0, i + 1 == count);
                    assert_eq!(t[13], 16 | if first { CWR } else { 0 } | if last { FIN | PSH } else { 0 });
                    assert_eq!(t[20..], whole[ETH + ip.hlen + 20..whole.len() - len]);
                    all.extend_from_slice(d);
                }
                assert!(all == data);
            }
        }
    }

    #[test]
    fn nonsense_is_refused() {
        let good = packet(Ipv4Addr::new(10, 0, 0, 1).into(), Ipv4Addr::new(10, 0, 0, 2).into(), &[1; 100]);
        let len = good.len();
        assert!(Cut::new(&good, len, 10).is_some());
        assert!(Cut::new(&good, len, 0).is_none());
        assert!(Cut::new(&good, len - 1, 10).is_none(), "shorter than it says");
        for n in 0..ETH + 20 + 32 {
            assert!(Cut::new(&good[..n], len, 10).is_none());
        }
        let mut udp = good.clone();
        udp[ETH + 9] = 17;
        assert!(Cut::new(&udp, len, 10).is_none());
        for i in 0..good.len() {
            let mut b = good.clone();
            b[i] ^= 0xff;
            if let Some(c) = Cut::new(&b, len, 10) {
                assert!(c.data(c.count() - 1).end <= len);
                c.head(c.count() - 1, Sum::default());
            }
        }
    }
}
