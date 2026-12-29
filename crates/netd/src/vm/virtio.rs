//! Names and layouts from the virtio specification.

/// The guest's queues of a queue pair, by their numbers.
#[repr(i32)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Queue {
    /// Packets to the guest.
    Rx = 0,
    /// Those from it.
    Tx = 1,
}

impl Queue {
    pub const BOTH: [Self; 2] = [Queue::Rx, Queue::Tx];
}

/// What the device offers, or what the guest's driver has taken of it.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Features(pub u64);

impl Features {
    /// The device completes checksums, and the driver takes incomplete ones.
    pub const CSUM: Self = Self::bit(0);
    pub const GUEST_CSUM: Self = Self::bit(1);
    #[cfg(target_os = "macos")]
    pub const MTU: Self = Self::bit(3);
    #[cfg(target_os = "macos")]
    pub const MAC: Self = Self::bit(5);
    /// Large TCP packets, to the guest and from it.
    pub const GUEST_TSO4: Self = Self::bit(7);
    pub const GUEST_TSO6: Self = Self::bit(8);
    pub const HOST_TSO4: Self = Self::bit(11);
    pub const HOST_TSO6: Self = Self::bit(12);
    /// A packet to the guest may take several buffers.
    pub const MERGE: Self = Self::bit(15);
    #[cfg(target_os = "macos")]
    pub const STATUS: Self = Self::bit(16);
    pub const CONTROL: Self = Self::bit(17);
    pub const MULTIQUEUE: Self = Self::bit(22);
    pub const INDIRECT: Self = Self::bit(28);
    pub const EVENT_IDX: Self = Self::bit(29);
    pub const VERSION_1: Self = Self::bit(32);
    #[cfg(target_os = "macos")]
    pub const PACKED: Self = Self::bit(34);

    pub const OFFLOADS: Self = Self::CSUM
        .and(Self::GUEST_CSUM)
        .and(Self::GUEST_TSO4)
        .and(Self::GUEST_TSO6)
        .and(Self::HOST_TSO4)
        .and(Self::HOST_TSO6)
        .and(Self::MERGE);

    pub const fn bit(n: u32) -> Self {
        Features(1 << n)
    }

    pub const fn and(self, more: Self) -> Self {
        Features(self.0 | more.0)
    }

    /// Whether all of these are there.
    pub fn has(self, all: Self) -> bool {
        self.0 & all.0 == all.0
    }

    #[cfg(target_os = "macos")]
    pub fn only(self, some: Self) -> Self {
        Features(self.0 & some.0)
    }
}

/// Size of `Header`.
pub const VNET: usize = 12;

/// What virtio-net has in front of each packet, little-endian.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Header {
    pub flags: u8,
    /// Of what kind a packet is that is to be cut into smaller ones.
    pub gso: u8,
    /// Of the headers, and of the payload of the smaller packets.
    pub hdr_len: u16,
    pub gso_size: u16,
    /// What an incomplete checksum covers, and where it goes from there.
    pub csum_start: u16,
    pub csum_offset: u16,
    /// That the packet takes, on its way to the guest.
    pub buffers: u16,
}

impl Header {
    /// The checksum is only that of the pseudo header.
    pub const NEEDS_CSUM: u8 = 1;
    pub const GSO_NONE: u8 = 0;
    pub const GSO_TCP4: u8 = 1;
    pub const GSO_TCP6: u8 = 4;

    pub fn parse(b: &[u8; VNET]) -> Self {
        let word = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Header {
            flags: b[0],
            gso: b[1],
            hdr_len: word(2),
            gso_size: word(4),
            csum_start: word(6),
            csum_offset: word(8),
            buffers: word(10),
        }
    }

    pub fn bytes(&self) -> [u8; VNET] {
        let mut b = [0; VNET];
        (b[0], b[1]) = (self.flags, self.gso);
        for (i, w) in
            [self.hdr_len, self.gso_size, self.csum_start, self.csum_offset, self.buffers].into_iter().enumerate()
        {
            b[2 * i + 2..2 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        b
    }
}

/// Flags of descriptors.
pub const NEXT: u16 = 1;
pub const WRITE: u16 = 2;
pub const INDIRECT: u16 = 4;

/// A descriptor of a split queue.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h =
            Header { flags: 1, gso: 4, hdr_len: 74, gso_size: 1440, csum_start: 54, csum_offset: 16, buffers: 0x0102 };
        assert_eq!(Header::parse(&h.bytes()), h);
        assert_eq!(h.bytes()[10..], [2, 1]);
    }
}
