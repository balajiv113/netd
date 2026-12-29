//! Datagrams, and pings beyond the gateway: a socket of the host for each flow.

use super::*;

pub const UDP_IDLE: Duration = Duration::from_secs(90);
pub const MAX_UDP: usize = 4096;

/// A datagram for the guest as it goes to it.
pub fn to_guest(u: &Udp, data: &[u8]) -> Vec<u8> {
    udp::frame(Macs { to: u.mac, from: OUR_MAC }, u.flow.remote, u.flow.guest, data)
}

/// Where a guest's datagrams go.
pub enum Sock {
    /// Connected to the remote end.
    Udp(UdpSocket),
    /// The same for pings, and the number that they have on the host.
    Ping(UdpSocket, u16),
    /// The guest's port is forwarded, and this is one of those who use that.
    /// The forward's socket serves them all, and is not kept from closing.
    Peer { forward: Weak<Forward>, id: ForwardId, addr: SocketAddr },
}

impl Sock {
    /// What to watch for datagrams of this flow alone.
    pub fn own(&self) -> Option<&UdpSocket> {
        match self {
            Sock::Udp(s) | Sock::Ping(s, _) => Some(s),
            Sock::Peer { .. } => None,
        }
    }
}

pub struct Udp {
    pub flow: Flow,
    pub mac: Mac,
    pub sock: Sock,
    pub used: Instant,
    /// As in Tcp.
    pub foreign: u32,
}

impl Dev {
    pub fn udp_in(&mut self, flow: Flow, whole: &[Seg], off: usize, len: usize) {
        if flow.remote.port == dhcp::SERVER {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            if let Some(r) = dhcp::reply(&q, OUR_MAC, &self.lease) {
                self.port.guest.lock().unwrap().1 = self.lease.guest;
                self.push_frame(r);
            }
            return;
        }
        if let (dhcp::SERVER6, IpAddr::V6(from)) = (flow.remote.port, flow.guest.ip) {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            if let (Some(ip), Some(n)) = (self.lease6(), self.net6)
                && let Some((r, bound)) = dhcp::reply6(&q, (self.guest_mac, from), OUR_MAC, ip, n.dns)
            {
                if bound {
                    self.uses6(ip);
                }
                self.push_frame(r);
            }
            return;
        }
        if flow.remote.port == dns::PORT && self.is_dns(flow.remote.ip) && len <= 512 {
            let mut q = vec![0u8; len];
            segs_read(whole, off, &mut q);
            let own = dns::reply(&q, |name| self.names.find(name));
            // Without an answer the guest would ask again and again.
            let denied = || self.target(flow.remote, Some(Proto::Udp)).is_none().then(|| dns::refuse(&q)).flatten();
            if let Some(r) = own.or_else(denied) {
                self.push_frame(udp::frame(Macs { to: self.guest_mac, from: OUR_MAC }, flow.remote, flow.guest, &r));
                return;
            }
        }
        let Some(tok) = self.udp_flow(flow, whole) else { return };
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
    pub fn udp_flow(&mut self, flow: Flow, whole: &[Seg]) -> Option<UdpId> {
        let found = self.lookup(Proto::Udp, flow, whole, true, None, |s| s.udp_flows.get(&flow).copied()).ok()?;
        let Some(tok) = found.or_else(|| self.open_udp(flow)) else {
            self.port.release(&(Proto::Udp, flow), self.pair);
            return None;
        };
        let u = self.udp.get_mut(&tok).unwrap();
        u.foreign = if self.from.is_some() { u.foreign + 1 } else { u.foreign.saturating_sub(1) };
        // One worker reads for all who use a forward.
        if u.foreign >= MOVE_AFTER && u.sock.own().is_some() {
            self.moving = Some(Moving::Udp(tok));
        }
        u.used = self.now;
        Some(tok)
    }

    fn open_udp(&mut self, flow: Flow) -> Option<UdpId> {
        let dst = self.target(flow.remote, (flow.remote.port != 0).then_some(Proto::Udp))?;
        let sock = if flow.remote.port == 0 {
            Sock::Ping(os::ping_socket(dst).ok()?, self.next_tok as u16)
        } else {
            let any: SocketAddr = if dst.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
            Sock::Udp(
                UdpSocket::bind(any)
                    .and_then(|s| s.connect(dst).and_then(|()| s.set_nonblocking(true)).map(|()| s))
                    .inspect(os::large_datagrams)
                    .ok()?,
            )
        };
        self.add_udp(Udp { flow, mac: self.guest_mac, sock, used: self.now, foreign: 0 })
    }

    /// Passes on what has come for a forwarded port.
    pub fn udp_forward(&mut self, f: &Arc<Forward>, s: &UdpSocket) {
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
                    Some(n) if f.to.ip6 => icmp::ping_all(OUR_MAC, n.gateway),
                    _ => ethernet::arp_request(OUR_MAC, self.lease.gateway, ip),
                };
                self.push_frame(ask);
                continue;
            }
            let tok = self.peers.get(&(f.id, addr)).copied().or_else(|| {
                let flow = self.flow_from_outside(Proto::Udp, f.to, self.pair)?;
                self.add_udp(Udp {
                    flow,
                    mac,
                    sock: Sock::Peer { forward: Arc::downgrade(f), id: f.id, addr },
                    used: self.now,
                    foreign: 0,
                })
            });
            if let Some(u) = tok.and_then(|t| self.udp.get_mut(&t)) {
                (u.used, u.mac) = (self.now, mac);
                let f = to_guest(u, &junk[..n]);
                self.push_ip(f);
            }
        }
        self.junk = junk;
    }

    pub fn add_udp(&mut self, u: Udp) -> Option<UdpId> {
        if self.udp.len() >= MAX_UDP {
            let oldest = self.udp.iter().min_by_key(|(_, u)| u.used).map(|(&t, _)| t)?;
            self.close_udp(oldest);
        }
        let tok = UdpId(self.next_tok);
        self.next_tok += 1;
        match &u.sock {
            Sock::Peer { id, addr, .. } => drop(self.peers.insert((*id, *addr), tok)),
            Sock::Udp(s) | Sock::Ping(s, _) => {
                if self.poller.add(s.as_raw_fd(), Watch::Read, Token::Udp(tok).into()).is_err() {
                    self.port.release(&(Proto::Udp, u.flow), self.pair);
                    return None;
                }
            }
        }
        self.udp_flows.insert(u.flow, tok);
        self.udp.insert(tok, u);
        Some(tok)
    }

    pub fn close_udp(&mut self, tok: UdpId) {
        if let Some(u) = self.udp.remove(&tok) {
            self.udp_flows.remove(&u.flow);
            if let Sock::Peer { id, addr, .. } = u.sock {
                self.peers.remove(&(id, addr));
            }
            self.port.release(&(Proto::Udp, u.flow), self.pair);
        }
    }

    pub fn udp_readable(&mut self, tok: UdpId) {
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
                    let Some(p) = os::ping_reply(&mut self.junk[..n], u.flow.guest.ip.is_ipv4(), *id) else { continue };
                    if p[0] != icmp::echo(&u.flow.guest.ip).1 {
                        continue;
                    }
                    p[4..6].copy_from_slice(&u.flow.guest.port.to_be_bytes());
                    icmp::frame(Macs { to: u.mac, from: OUR_MAC }, u.flow.remote.ip, u.flow.guest.ip, p)
                }
                Sock::Peer { .. } => return,
            };
            self.push_ip(f);
        }
    }
}
