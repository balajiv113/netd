//! What packets look like: reading and writing Ethernet, IP, TCP, UDP, pings,
//! DHCP and DNS. Nothing here knows of sockets, VMs or the engine, so all of it
//! can be tested with bytes alone.

pub mod checksum;
pub mod cut;
pub mod dhcp;
pub mod dns;
pub mod ethernet;
pub mod fragments;
pub mod icmp;
pub mod ip;
pub mod tcp;
pub mod udp;

/// Sizes of headers, without options.
pub const ETH: usize = 14;
pub const IP4: usize = 20;
pub const IP6: usize = 40;
pub const TCP: usize = 20;
pub const UDP: usize = 8;

pub fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

pub fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
