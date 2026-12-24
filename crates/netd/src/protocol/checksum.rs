//! The checksum of IP, TCP, UDP and ICMP.

use std::net::IpAddr;

use super::ip::Protocol;

/// A ones'-complement sum that is not folded yet.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Sum(u64);

impl Sum {
    pub fn of(b: &[u8]) -> Self {
        Sum(0).with(b)
    }

    /// Of the pseudo header. Folded, it is what a checksum field holds when the
    /// checksum is left to the receiver (virtio NEEDS_CSUM).
    pub fn pseudo(src: impl Into<IpAddr>, dst: impl Into<IpAddr>, proto: Protocol, l4_len: usize) -> Self {
        let add = |acc: Self, ip| match ip {
            IpAddr::V4(ip) => acc.with(&ip.octets()),
            IpAddr::V6(ip) => acc.with(&ip.octets()),
        };
        Sum(add(add(Sum(0), src.into()), dst.into()).0 + u64::from(proto.0) + l4_len as u64)
    }

    /// Adds `b`. Only the last piece of a sum may have an odd length.
    #[must_use]
    pub fn with(self, b: &[u8]) -> Self {
        let mut acc = self.0;
        // The sum of larger words folds to the same, in either byte order; plain
        // additions of native words are what compilers turn into vector code.
        let (words, rest) = b.as_chunks::<4>();
        let mut native = 0u64;
        for w in words {
            native += u64::from(u32::from_ne_bytes(*w));
        }
        acc += u64::from(u16::from_be(Sum(native).fold()));
        let (words, rest) = rest.as_chunks::<2>();
        for w in words {
            acc += u64::from(u16::from_be_bytes(*w));
        }
        if let [x] = rest {
            acc += u64::from(*x) << 8;
        }
        Sum(acc)
    }

    /// Adds a sum of its own whose bytes begin at an `odd` place.
    #[must_use]
    pub fn with_part(self, part: Sum, odd: bool) -> Self {
        let part = part.fold();
        // Its bytes are the other way round then.
        Sum(self.0 + u64::from(if odd { part.swap_bytes() } else { part }))
    }

    pub fn fold(self) -> u16 {
        let mut acc = self.0;
        while acc >> 16 != 0 {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        acc as u16
    }

    /// What goes into the header.
    pub fn checksum(self) -> u16 {
        !self.fold()
    }

    /// Whether data is undamaged whose sum, checksum included, this is.
    pub fn is_good(self) -> bool {
        self.fold() == 0xffff
    }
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
            assert_eq!(Sum(7).with(b).fold(), Sum(7 + want).fold());
        }
    }

    #[test]
    fn parts_at_odd_places_add_up() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        for at in [0, 1, 2, 501, 999] {
            let (a, b) = data.split_at(at);
            assert_eq!(Sum::of(a).with_part(Sum::of(b), at % 2 == 1).fold(), Sum::of(&data).fold(), "{at}");
        }
    }
}
