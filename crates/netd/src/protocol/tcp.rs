//! TCP headers, and the numbers in them.

use std::ops::{Add, AddAssign, BitAnd, BitOr, Sub};

use super::{TCP, be16, be32};

/// A sequence number. They start over at zero, so there is no order among them,
/// only distances.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Seq(pub u32);

impl Seq {
    /// Whether this one comes after another, of less than 2 GiB away.
    pub fn is_after(self, other: Seq) -> bool {
        (self - other) as i32 > 0
    }
}

impl Add<u32> for Seq {
    type Output = Seq;

    fn add(self, n: u32) -> Seq {
        Seq(self.0.wrapping_add(n))
    }
}

impl AddAssign<u32> for Seq {
    fn add_assign(&mut self, n: u32) {
        *self = *self + n;
    }
}

impl Sub<u32> for Seq {
    type Output = Seq;

    fn sub(self, n: u32) -> Seq {
        Seq(self.0.wrapping_sub(n))
    }
}

/// How far it is from `from` to this one, going up.
impl Sub for Seq {
    type Output = u32;

    fn sub(self, from: Seq) -> u32 {
        self.0.wrapping_sub(from.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Flags(u8);

pub const FIN: Flags = Flags(1);
pub const SYN: Flags = Flags(2);
pub const RST: Flags = Flags(4);
pub const PSH: Flags = Flags(8);
pub const ACK: Flags = Flags(16);

impl Flags {
    pub const NONE: Self = Flags(0);

    /// Whether any of these is set.
    pub fn has(self, any: Flags) -> bool {
        self & any != Self::NONE
    }
}

impl BitOr for Flags {
    type Output = Self;

    fn bitor(self, o: Self) -> Self {
        Flags(self.0 | o.0)
    }
}

impl BitAnd for Flags {
    type Output = Self;

    fn bitand(self, o: Self) -> Self {
        Flags(self.0 & o.0)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub sport: u16,
    pub dport: u16,
    pub seq: Seq,
    pub ack: Seq,
    /// With options.
    pub hlen: usize,
    pub flags: Flags,
    pub wnd: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    /// Whether the sender understands selective acknowledgments.
    pub sack: bool,
}

impl Header {
    /// Parses a TCP header; options are only looked at on SYN segments.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < TCP {
            return None;
        }
        let hlen = usize::from(b[12] >> 4) * 4;
        if hlen < TCP || hlen > b.len() {
            return None;
        }
        let mut s = Header {
            sport: be16(b, 0),
            dport: be16(b, 2),
            seq: Seq(be32(b, 4)),
            ack: Seq(be32(b, 8)),
            hlen,
            flags: Flags(b[13]),
            wnd: be16(b, 14),
            ..Default::default()
        };
        if s.flags.has(SYN) {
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
                            (4, 2) => s.sack = true,
                            _ => {}
                        }
                        o = &o[len..];
                    }
                }
            }
        }
        Some(s)
    }

    /// Writes it with a zero checksum, and without the options, for which `hlen`
    /// may have room.
    pub fn write(&self, b: &mut [u8]) {
        b[..TCP].fill(0);
        b[..2].copy_from_slice(&self.sport.to_be_bytes());
        b[2..4].copy_from_slice(&self.dport.to_be_bytes());
        b[4..8].copy_from_slice(&self.seq.0.to_be_bytes());
        b[8..12].copy_from_slice(&self.ack.0.to_be_bytes());
        b[12] = ((self.hlen.max(TCP) / 4) as u8) << 4;
        b[13] = self.flags.0;
        b[14..16].copy_from_slice(&self.wnd.to_be_bytes());
    }
}

/// SYN options: MSS, a window scale if `wscale`, and with `sack` that selective
/// acknowledgments are understood.
pub fn syn_options(mss: u16, wscale: Option<u8>, sack: bool) -> Vec<u8> {
    let mut o = vec![2, 4];
    o.extend_from_slice(&mss.to_be_bytes());
    if let Some(w) = wscale {
        o.extend_from_slice(&[1, 3, 3, w]);
    }
    if sack {
        o.extend_from_slice(&[1, 1, 4, 2]);
    }
    o
}

/// At most this many ranges fit into an acknowledgment.
pub const MAX_SACKS: usize = 4;

/// Options that say what has arrived beyond a gap.
pub fn sack_options(ranges: &[(Seq, Seq)]) -> Vec<u8> {
    let ranges = &ranges[..ranges.len().min(MAX_SACKS)];
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut o = vec![1, 1, 5, 2 + 8 * ranges.len() as u8];
    for (from, to) in ranges {
        o.extend(from.0.to_be_bytes());
        o.extend(to.0.to_be_bytes());
    }
    o
}

/// Fills in the checksum of a header, `c` as it goes there.
pub fn set_checksum(b: &mut [u8], c: u16) {
    b[CHECKSUM..CHECKSUM + 2].copy_from_slice(&c.to_be_bytes());
}

/// Where the checksum is.
pub const CHECKSUM: usize = 16;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_start_over() {
        let a = Seq(u32::MAX - 1);
        assert_eq!((a + 3, a + 3 - a, a - (a + 3)), (Seq(1), 3, 3u32.wrapping_neg()));
        assert!((a + 3).is_after(a) && !a.is_after(a + 3) && !a.is_after(a));
    }

    #[test]
    fn header_roundtrip_with_options() {
        let mut b = vec![0u8; TCP];
        let h = Header {
            sport: 1,
            dport: 2,
            seq: Seq(3),
            ack: Seq(4),
            hlen: TCP + 12,
            flags: SYN | ACK,
            wnd: 5,
            mss: Some(1460),
            wscale: Some(7),
            sack: true,
        };
        h.write(&mut b);
        b.extend(syn_options(1460, Some(7), true));
        assert_eq!(Header::parse(&b), Some(h));
        // A truncated or zero-length option ends parsing instead of looping.
        b[TCP + 1] = 0;
        assert_eq!(Header::parse(&b).unwrap().mss, None);
    }
}
