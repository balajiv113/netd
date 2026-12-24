//! Numbers from the virtio specification.

pub const F_CSUM: u32 = 0;
pub const F_GUEST_CSUM: u32 = 1;
pub const F_GUEST_TSO4: u32 = 7;
pub const F_GUEST_TSO6: u32 = 8;
pub const F_HOST_TSO4: u32 = 11;
pub const F_HOST_TSO6: u32 = 12;
pub const F_MRG_RXBUF: u32 = 15;
pub const F_CTRL_VQ: u32 = 17;
pub const F_MQ: u32 = 22;
pub const F_INDIRECT_DESC: u32 = 28;
pub const F_EVENT_IDX: u32 = 29;
pub const F_VERSION_1: u32 = 32;

/// Packet header: flag and segmentation type.
pub const HDR_F_NEEDS_CSUM: u8 = 1;
pub const HDR_GSO_TCPV4: u8 = 1;
pub const HDR_GSO_TCPV6: u8 = 4;
