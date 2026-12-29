//! What the events of a worker's poller are about. The system carries a number
//! with each, whose highest bits tell the kind.

use crate::vm::virtio::Queue;

/// A TCP connection of a worker. Numbers are not used again.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TcpId(pub u64);

/// The same for a flow of datagrams.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct UdpId(pub u64);

/// A port forward of a guest, or a connection that begins here.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Hash, Default, Debug)]
pub struct ForwardId(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Token {
    Tcp(TcpId),
    Udp(UdpId),
    Listener(ForwardId),
    /// The guest has added buffers to a queue.
    Kick(Queue),
    /// Another thread wants something.
    Wake,
}

const LISTENER: u64 = 1 << 63;
const UDP: u64 = 1 << 62;
const KICK: u64 = 1 << 61;
const WAKE: u64 = 1 << 60;

impl From<Token> for u64 {
    fn from(t: Token) -> u64 {
        match t {
            Token::Tcp(id) => id.0,
            Token::Udp(id) => UDP | id.0,
            Token::Listener(id) => LISTENER | id.0,
            Token::Kick(q) => KICK | q as u64,
            Token::Wake => WAKE,
        }
    }
}

impl From<u64> for Token {
    fn from(n: u64) -> Self {
        if n < WAKE {
            Token::Tcp(TcpId(n))
        } else if n & LISTENER != 0 {
            Token::Listener(ForwardId(n & !LISTENER))
        } else if n & UDP != 0 {
            Token::Udp(UdpId(n & !UDP))
        } else if n & KICK != 0 {
            Token::Kick(Queue::BOTH[(n & 1) as usize])
        } else {
            Token::Wake
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_come_back() {
        for n in [0, 1, WAKE - 1] {
            for t in [
                Token::Tcp(TcpId(n)),
                Token::Udp(UdpId(n)),
                Token::Listener(ForwardId(n)),
                Token::Kick(Queue::Rx),
                Token::Kick(Queue::Tx),
                Token::Wake,
            ] {
                assert_eq!(Token::from(u64::from(t)), t);
            }
        }
    }
}
