//! IP packets in pieces: those that a guest sends when a datagram exceeds its
//! MTU, and those it gets when one does not fit into its buffers.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::ethernet::{self, EtherType, Macs};
use super::ip::{self, Protocol};
use super::{ETH, IP4, IP6, be16, be32, udp};

/// How long to wait for the rest of a packet.
const WAIT: Duration = Duration::from_secs(10);
/// Packets in the making for one guest, each of 64 KiB at most.
const MAX_WHOLE: usize = 64;
/// Pieces of a packet: the largest one takes 120 at the smallest usual MTU, 576.
const MAX_PIECES: usize = 256;

/// One piece, as its headers have it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: Protocol,
    pub id: u32,
    /// Where its data belongs, and where that is in the packet, after Ethernet.
    pub off: usize,
    pub at: usize,
    pub len: usize,
    pub more: bool,
}

/// Parses an IPv4 or IPv6 header; None unless it is of a piece.
pub fn parse(kind: EtherType, b: &[u8]) -> Option<Piece> {
    let (src, dst, proto, id, field, at, end): (IpAddr, IpAddr, _, _, _, _, _) = match kind {
        EtherType::IP4 if b.len() >= IP4 && b[0] >> 4 == 4 => {
            let ip = |o: usize| <[u8; 4]>::try_from(&b[o..o + 4]).unwrap().into();
            // The same layout as with IPv6: offset, reserved bits, more.
            let f = be16(b, 6);
            let field = (f & 0x1fff) << 3 | f >> 13 & 1;
            (
                ip(12),
                ip(16),
                Protocol(b[9]),
                u32::from(be16(b, 4)),
                field,
                usize::from(b[0] & 15) * 4,
                usize::from(be16(b, 2)),
            )
        }
        EtherType::IP6 if b.len() >= IP6 + 8 && b[0] >> 4 == 6 && b[6] == Protocol::FRAGMENT.0 => {
            // A whole packet is looked at like any other, so one that is a piece
            // again could go on like that until the stack is full.
            if b[IP6] == Protocol::FRAGMENT.0 {
                return None;
            }
            let ip = |o: usize| <[u8; 16]>::try_from(&b[o..o + 16]).unwrap().into();
            let id = u32::from_be_bytes(b[IP6 + 4..IP6 + 8].try_into().unwrap());
            (ip(8), ip(24), Protocol(b[IP6]), id, be16(b, IP6 + 2), IP6 + 8, IP6 + usize::from(be16(b, 4)))
        }
        _ => return None,
    };
    let (off, more) = (usize::from(field & !7), field & 1 != 0);
    if kind == EtherType::IP4 && (at < IP4 || off == 0 && !more) {
        return None;
    }
    let len = end.checked_sub(at)?;
    let max = if src.is_ipv4() { 0xffff - IP4 } else { 0xffff };
    // Only the last one may have any length.
    (len > 0 && off + len <= max && (!more || len % 8 == 0)).then_some(Piece {
        src,
        dst,
        proto,
        id,
        off,
        at,
        len,
        more,
    })
}

struct Whole {
    of: (IpAddr, IpAddr, Protocol, u32),
    since: Instant,
    /// By their place.
    pieces: Vec<(usize, Vec<u8>)>,
    len: Option<usize>,
}

/// Packets of a guest whose pieces are still coming.
#[derive(Default)]
pub struct Pieces(Vec<Whole>);

impl Pieces {
    /// Adds a piece. Returns the data of the packet if that was the last one.
    pub fn add(&mut self, p: &Piece, data: Vec<u8>, now: Instant) -> Option<Vec<u8>> {
        self.0.retain(|w| now.saturating_duration_since(w.since) < WAIT);
        let of = (p.src, p.dst, p.proto, p.id);
        let i = self.0.iter().position(|w| w.of == of).unwrap_or_else(|| {
            if self.0.len() >= MAX_WHOLE {
                self.0.remove(0); // the oldest
            }
            self.0.push(Whole { of, since: now, pieces: Vec::new(), len: None });
            self.0.len() - 1
        });
        let w = &mut self.0[i];
        let end = p.off + p.len;
        let next = w.pieces.partition_point(|x| x.0 < p.off);
        if w.pieces.get(next).is_some_and(|x| x.0 == p.off && x.1 == data) {
            return None; // once more
        }
        let overlaps = next > 0 && w.pieces[next - 1].0 + w.pieces[next - 1].1.len() > p.off
            || w.pieces.get(next).is_some_and(|x| x.0 < end);
        let last = w.pieces.last().map_or(0, |x| x.0 + x.1.len());
        let beyond = w.len.is_some_and(|l| end > l || !p.more && end != l) || !p.more && last > end;
        if overlaps || beyond || w.pieces.len() >= MAX_PIECES {
            // Of two packets, or made to deceive.
            self.0.remove(i);
            return None;
        }
        w.pieces.insert(next, (p.off, data));
        if !p.more {
            w.len = Some(end);
        }
        // They do not overlap, so with all bytes there are no gaps.
        if w.len != Some(w.pieces.iter().map(|x| x.1.len()).sum()) {
            return None;
        }
        Some(self.0.remove(i).pieces.into_iter().flat_map(|x| x.1).collect())
    }
}

/// Splits a frame with an IP packet into those of packets of up to `mtu` bytes. It may be
/// a piece already, but have no options.
pub fn split(frame: Vec<u8>, mtu: usize, id: u32) -> Vec<Vec<u8>> {
    if frame.len() - ETH <= mtu {
        return vec![frame];
    }
    let v4 = ethernet::read(&frame).1 == EtherType::IP4;
    let (hlen, extra) = if v4 { (IP4, 0) } else { (IP6, 8) };
    let (head, mut data) = frame.split_at(ETH + hlen);
    // Where it is in the whole, whether others follow, and what they have in common.
    let (mut base, mut rest, mut id, mut proto) = (0, false, id, head[ETH + 6]);
    if v4 {
        let at = be16(head, ETH + 6);
        (base, rest) = (at << 3, at & 0x2000 != 0);
        if base > 0 || rest {
            id = u32::from(be16(head, ETH + 4));
        }
    } else if proto == Protocol::FRAGMENT.0 && data.len() > 8 {
        let at = be16(data, 2);
        (base, rest, id, proto) = (at & !7, at & 1 != 0, be32(data, 4), data[0]);
        data = &data[8..];
    }
    let step = (mtu - hlen - extra) & !7;
    let mut frames = Vec::with_capacity(data.len().div_ceil(step));
    for (i, part) in data.chunks(step).enumerate() {
        let (off, more) = (base.wrapping_add((i * step) as u16), rest || (i + 1) * step < data.len());
        let mut f = Vec::with_capacity(head.len() + extra + part.len());
        f.extend(head);
        let at = &mut f[ETH..];
        if v4 {
            at[2..4].copy_from_slice(&((IP4 + part.len()) as u16).to_be_bytes());
            at[4..6].copy_from_slice(&(id as u16).to_be_bytes());
            at[6..8].copy_from_slice(&(off >> 3 | u16::from(more) << 13).to_be_bytes());
            ip::fill_checksum4(at);
        } else {
            at[4..6].copy_from_slice(&((8 + part.len()) as u16).to_be_bytes());
            at[6] = Protocol::FRAGMENT.0;
            f.extend([proto, 0]);
            f.extend((off | u16::from(more)).to_be_bytes());
            f.extend(id.to_be_bytes());
        }
        f.extend(part);
        frames.push(f);
    }
    frames
}

/// A frame with the whole packet again. None if it is of UDP and damaged, as
/// identifiers are soon used again.
pub fn whole(p: &Piece, data: &[u8], macs: Macs) -> Option<Vec<u8>> {
    if p.proto == Protocol::UDP && !udp::is_good(data, p.src, p.dst) {
        return None;
    }
    let mut b = vec![0; ETH + ip::len(&p.src) + data.len()];
    let at = ip::write(&mut b, macs, p.src, p.dst, p.proto, data.len());
    b[at..].copy_from_slice(data);
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::super::ethernet::Mac;
    use super::super::ip::Endpoint;
    use super::*;

    const MACS: Macs = Macs { to: Mac([2; 6]), from: Mac([4; 6]) };

    fn datagram(six: bool, n: usize) -> Vec<u8> {
        let ip = |i| if six { IpAddr::V6([i; 16].into()) } else { IpAddr::V4([i; 4].into()) };
        let data: Vec<u8> = (0..n).map(|i| (i * 7 / 3) as u8).collect();
        udp::frame(MACS, Endpoint::new(ip(1), 5), Endpoint::new(ip(2), 6), &data)
    }

    fn piece(f: &[u8]) -> (Piece, Vec<u8>) {
        let p = parse(ethernet::read(f).1, &f[ETH..]).unwrap();
        (p, f[ETH + p.at..][..p.len].to_vec())
    }

    #[test]
    fn pieces_make_the_packet_again_in_any_order() {
        let now = Instant::now();
        for six in [false, true] {
            for (n, mtu) in [(1473, 1500), (2000, 1500), (9000, 1280), (65507, 1500), (65507, 65520), (65507, 576)] {
                let f = datagram(six, n);
                assert_eq!(parse(ethernet::read(&f).1, &f[ETH..]), None);
                let parts = split(f.clone(), mtu, 0x12345);
                assert!(parts.len() > 1 && parts.iter().all(|p| p.len() <= ETH + mtu));
                for turn in 0..3 {
                    let mut order: Vec<_> = parts.iter().map(|p| piece(p)).collect();
                    match turn {
                        1 => order.reverse(),
                        2 => order.rotate_left(1),
                        _ => {}
                    }
                    let mut all = Pieces::default();
                    let (last, rest) = order.split_last().unwrap();
                    for (p, d) in rest {
                        assert_eq!(all.add(p, d.clone(), now), None);
                        assert_eq!(all.add(p, d.clone(), now), None, "the same again");
                    }
                    let data = all.add(&last.0, last.1.clone(), now).unwrap();
                    assert!(all.0.is_empty());
                    let mut again = whole(&last.0, &data, MACS).unwrap();
                    assert!(again == f);
                    // Damaged on the way.
                    let l = again.len() - 1;
                    again[l] ^= 1;
                    assert_eq!(whole(&last.0, &again[ETH + ip::len(&last.0.src)..], MACS), None);
                }
            }
        }
    }

    #[test]
    fn pieces_are_split_further() {
        for six in [false, true] {
            let f = datagram(six, 9000);
            let parts: Vec<_> = split(f.clone(), 4000, 7).into_iter().flat_map(|p| split(p, 1500, 8)).collect();
            let mut all = Pieces::default();
            let mut got =
                parts.iter().map(|f| piece(f)).filter_map(|(p, d)| Some((p, all.add(&p, d, Instant::now())?)));
            let (p, data) = got.next().unwrap();
            assert!(whole(&p, &data, MACS).unwrap() == f);
        }
    }

    #[test]
    fn what_does_not_fit_is_dropped() {
        let now = Instant::now();
        let parts: Vec<_> = split(datagram(false, 4000), 1500, 7).iter().map(|p| piece(p)).collect();
        assert_eq!(parts.len(), 3);
        let mut all = Pieces::default();
        // Overlaps, whether in front or behind.
        for (a, off) in [(0, 8), (1, 1480 - 8)] {
            all.add(&parts[a].0, parts[a].1.clone(), now);
            assert_eq!(all.0.len(), 1);
            all.add(&Piece { off, ..parts[1].0 }, parts[1].1.clone(), now);
            assert!(all.0.is_empty());
        }
        // Beyond the end.
        all.add(&parts[2].0, parts[2].1.clone(), now);
        all.add(&Piece { off: 8000, ..parts[1].0 }, parts[1].1.clone(), now);
        assert!(all.0.is_empty());
        // Those that never get complete give way, or time out.
        for id in 0..200 {
            all.add(&Piece { id, ..parts[0].0 }, parts[0].1.clone(), now);
        }
        assert_eq!((all.0.len(), all.0[0].of.3), (MAX_WHOLE, 200 - MAX_WHOLE as u32));
        all.add(&parts[0].0, parts[0].1.clone(), now + WAIT);
        assert_eq!(all.0.len(), 1);
    }

    #[test]
    fn nothing_breaks_the_parser() {
        for six in [false, true] {
            let f = split(datagram(six, 3000), 1500, 1)[1].clone();
            let kind = ethernet::read(&f).1;
            for n in 0..f.len() - ETH {
                let _ = parse(kind, &f[ETH..ETH + n]);
            }
            for i in 0..48 {
                for v in 0..=255 {
                    let mut g = f.clone();
                    g[ETH + i] = v;
                    if let Some(p) = parse(kind, &g[ETH..]) {
                        assert!(p.off + p.len <= 0xffff && p.len > 0);
                    }
                }
            }
        }
    }
}
