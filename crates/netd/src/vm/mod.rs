//! How VMs connect: what hypervisors speak, and the guests' memory and queues.
//! Each way ends in virtqueues, which is all that the engine knows of.
//!
//! * `vhost`: QEMU on Linux, over vhost-user with shared memory
//! * `socket`: frames over stream and datagram sockets, for everything else
//! * `vz`: netd's device for Apple's Virtualization framework, with shared memory
//! * `virtio`, `ring`, `memory`, `seg`: queues, and packets in guest memory

pub mod memory;
pub mod ring;
pub mod seg;
pub mod socket;
pub mod vhost;
pub mod virtio;
#[cfg(target_os = "macos")]
pub mod vz;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// How a hypervisor hands over packets.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Link {
    /// Shared memory: QEMU on Linux.
    VhostUser,
    /// Frames over a stream socket, with their length in front: QEMU's
    /// `-netdev stream`.
    Stream,
    /// A frame per datagram: QEMU's `-netdev dgram`, vfkit, krunkit, and Apple's
    /// Virtualization framework. macOS only.
    Dgram,
    /// Shared memory, for guests of Apple's framework with netd's device. macOS 27.
    Vz,
}

/// The fastest that QEMU has on this system.
impl Default for Link {
    fn default() -> Self {
        if cfg!(target_os = "linux") {
            Link::VhostUser
        } else if cfg!(target_os = "macos") {
            Link::Dgram
        } else {
            Link::Stream
        }
    }
}

impl FromStr for Link {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        serde_json::from_value(s.into())
            .map_err(|_| format!("unknown link {s}: there are vhost-user, stream, dgram and vz"))
    }
}

impl fmt::Display for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.serialize(f)
    }
}
