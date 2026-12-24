//! Datagrams, and pings beyond the gateway: a socket of the host for each flow.

use super::*;

pub(super) const UDP_IDLE: Duration = Duration::from_secs(90);
pub(super) const MAX_UDP: usize = 4096;
pub(super) const UDP_BIT: u64 = 1 << 62;

/// A datagram for the guest as it goes to it.
pub(super) fn to_guest(u: &Udp, data: &[u8]) -> Vec<u8> {
    wire::udp_frame((u.mac, OUR_MAC), (u.key.2, u.key.3), (u.key.0, u.key.1), data)
}

/// Where a guest's datagrams go.
pub(in crate::engine) enum Sock {
    /// Connected to the remote end.
    Udp(UdpSocket),
    /// The same for pings, and the number that they have on the host.
    Ping(UdpSocket, u16),
    /// The guest's port is forwarded, and this is one of those who use that.
    /// The forward's socket serves them all, and is not kept from closing.
    Peer { forward: Weak<Forward>, id: u64, addr: SocketAddr },
}

impl Sock {
    /// What to watch for datagrams of this flow alone.
    pub(in crate::engine) fn own(&self) -> Option<&UdpSocket> {
        match self {
            Sock::Udp(s) | Sock::Ping(s, _) => Some(s),
            Sock::Peer { .. } => None,
        }
    }
}

pub(in crate::engine) struct Udp {
    pub key: Key,
    pub mac: Mac,
    pub sock: Sock,
    pub used: Instant,
    /// As in Tcp.
    pub foreign: u32,
}

impl Dev {
    pub(in crate::engine) fn udp_in(&mut self, key: Key, whole: &[Seg], off: usize, len: usize) {
        if key.3 == 67 {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            if let Some(r) = wire::dhcp_reply(&q, OUR_MAC, &self.lease) {
                self.port.guest.lock().unwrap().1 = self.lease.guest;
                self.push_frame(r);
            }
            return;
        }
        if let (wire::DHCP6, IpAddr::V6(from)) = (key.3, key.0) {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            if let (Some(ip), Some(n)) = (self.lease6(), self.net6)
                && let Some((r, bound)) = wire::dhcp6_reply(&q, (self.guest_mac, from), OUR_MAC, ip, n.dns)
            {
                if bound {
                    self.uses6(ip);
                }
                self.push_frame(r);
            }
            return;
        }
        if key.3 == 53 && self.is_dns(key.2) && len <= 512 && !self.names.read().unwrap().is_empty() {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            if let Some(r) = wire::dns_reply(&q, |name| self.names.read().unwrap().get(name).copied()) {
                self.push_frame(wire::udp_frame((self.guest_mac, OUR_MAC), (key.2, key.3), (key.0, key.1), &r));
                return;
            }
        }
        let Some(tok) = self.udp_flow(key, whole) else { return };
        // Errors (full socket, earlier ICMP error) lose the datagram, as a
        // network would.
        match &self.udp[&tok].sock {
            Sock::Udp(s) => {
                self.iov.clear();
                segs_iov(whole, off, len, &mut self.iov);
                unsafe { libc::writev(s.as_raw_fd(), self.iov.as_ptr(), self.iov.len().min(1024) as i32) };
            }
            Sock::Peer { forward, addr, .. } => {
                if let Some(f) = forward.upgrade()
                    && let Listener::Udp(s) = &f.listener
                {
                    let mut d = vec![0u8; len];
                    segs_read(whole, off, &mut d);
                    let _ = s.send_to(&d, addr);
                }
            }
            Sock::Ping(..) => {}
        }
    }

    /// The flow of a datagram from the guest, opened if it is new. None if it
    /// leads nowhere, or was passed on to another worker.
    pub(in crate::engine) fn udp_flow(&mut self, key: Key, whole: &[Seg]) -> Option<u64> {
        let found = self.lookup(true, key, whole, true, None).ok()?;
        let Some(tok) = found.or_else(|| self.open_udp(key)) else {
            self.port.release(&(true, key), self.pair);
            return None;
        };
        let u = self.udp.get_mut(&tok).unwrap();
        u.foreign = if self.from.is_some() { u.foreign + 1 } else { u.foreign.saturating_sub(1) };
        // One worker reads for all who use a forward.
        if u.foreign >= MOVE_AFTER && u.sock.own().is_some() {
            self.moving = Some(tok);
        }
        u.used = self.now;
        Some(tok)
    }

    fn open_udp(&mut self, key: Key) -> Option<u64> {
        let dst = self.target(key.2, key.3)?;
        let sock = if key.3 == 0 {
            Sock::Ping(os::ping_socket(dst).ok()?, self.next_tok as u16)
        } else {
            let any: SocketAddr = if dst.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
            Sock::Udp(UdpSocket::bind(any).and_then(|s| s.connect(dst).and_then(|()| s.set_nonblocking(true)).map(|()| s)).inspect(os::large_datagrams).ok()?)
        };
        self.add_udp(Udp { key, mac: self.guest_mac, sock, used: self.now, foreign: 0 })
    }

    /// Passes on what has come for a forwarded port.
    pub(in crate::engine) fn udp_forward(&mut self, f: &Arc<Forward>, s: &UdpSocket) {
        let mut junk = std::mem::take(&mut self.junk);
        junk.resize(junk.len().max(65536), 0);
        for _ in 0..32 {
            let (n, addr) = match s.recv_from(&mut junk) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                // Of an earlier datagram to someone who has left.
                Err(_) => continue,
            };
            let (mac, ip) = *self.port.guest.lock().unwrap();
            if mac == UNKNOWN {
                // Lost, as with a real network, but the next one gets there.
                let ask = match self.net6 {
                    Some(n) if f.to.ip6 => wire::ping_all(OUR_MAC, n.gateway),
                    _ => wire::arp_request((OUR_MAC, self.lease.gateway), ip),
                };
                self.push_frame(ask);
                continue;
            }
            let tok = self.peers.get(&(f.id, addr)).copied().or_else(|| {
                let key = self.key_from_outside(true, f.to, self.pair)?;
                self.add_udp(Udp { key, mac, sock: Sock::Peer { forward: Arc::downgrade(f), id: f.id, addr }, used: self.now, foreign: 0 })
            });
            if let Some(u) = tok.and_then(|t| self.udp.get_mut(&t)) {
                (u.used, u.mac) = (self.now, mac);
                let f = to_guest(u, &junk[..n]);
                self.push_ip(f);
            }
        }
        self.junk = junk;
    }

    pub(in crate::engine) fn add_udp(&mut self, u: Udp) -> Option<u64> {
        if self.udp.len() >= MAX_UDP {
            let oldest = self.udp.iter().min_by_key(|(_, u)| u.used).map(|(&t, _)| t)?;
            self.close_udp(oldest);
        }
        let tok = UDP_BIT | self.next_tok;
        self.next_tok += 1;
        match &u.sock {
            Sock::Peer { id, addr, .. } => drop(self.peers.insert((*id, *addr), tok)),
            Sock::Udp(s) | Sock::Ping(s, _) => {
                if self.poller.add(s.as_raw_fd(), Watch::Read, tok).is_err() {
                    self.port.release(&(true, u.key), self.pair);
                    return None;
                }
            }
        }
        self.udp_keys.insert(u.key, tok);
        self.udp.insert(tok, u);
        Some(tok)
    }

    pub(in crate::engine) fn close_udp(&mut self, tok: u64) {
        if let Some(u) = self.udp.remove(&tok) {
            self.udp_keys.remove(&u.key);
            if let Sock::Peer { id, addr, .. } = u.sock {
                self.peers.remove(&(id, addr));
            }
            self.port.release(&(true, u.key), self.pair);
        }
    }

    pub(in crate::engine) fn udp_readable(&mut self, tok: u64) {
        self.junk.resize(self.junk.len().max(65536), 0);
        for _ in 0..32 {
            let Some(u) = self.udp.get_mut(&tok) else { return };
            u.used = self.now;
            // An error is consumed by reading it; the flow stays usable.
            let f = match &u.sock {
                Sock::Udp(s) => {
                    let Ok(n) = s.recv(&mut self.junk) else { break };
                    to_guest(u, &self.junk[..n])
                }
                Sock::Ping(s, id) => {
                    let Ok(n) = s.recv(&mut self.junk) else { break };
                    let Some(p) = os::ping_reply(&mut self.junk[..n], u.key.0.is_ipv4(), *id) else { continue };
                    if p[0] != wire::echo(&u.key.0).1 {
                        continue;
                    }
                    p[4..6].copy_from_slice(&u.key.1.to_be_bytes());
                    wire::icmp_frame((u.mac, OUR_MAC), u.key.2, u.key.0, p)
                }
                Sock::Peer { .. } => return,
            };
            self.push_ip(f);
        }
    }
}
