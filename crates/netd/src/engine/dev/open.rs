//! Begins and ends TCP connections in either direction.

use super::*;

pub(super) const MAX_TCP: usize = 16384;

fn loopback(like: &IpAddr) -> IpAddr {
    if like.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() }
}

impl Dev {
    /// Watches the forwards that were added, and opens the connections.
    pub(in crate::engine) fn take_forwards(&mut self) {
        let forwards = self.forwards.clone();
        let list = forwards.list.lock().unwrap();
        for f in list.iter().filter(|f| f.id > self.listening) {
            if let Err(e) = self.poller.add(f.listener.fd(), Watch::Read, LISTENER_BIT | f.id) {
                eprintln!("netd: forward: {e}");
            }
        }
        self.listening = forwards.last.load(Ordering::SeqCst);
        drop(list);
        let dials = std::mem::take(&mut *forwards.dials.lock().unwrap());
        for d in dials {
            self.open_to_guest(d.stream.into(), d.to, Some(d.opened));
        }
    }

    /// While the guest has no buffers: reads what is to go into the next ones.
    pub(in crate::engine) fn read_ahead(&mut self) -> bool {
        if self.peek_off || self.bounce {
            return false;
        }
        let mut any = false;
        for tok in &self.starved {
            let Some(c) = self.tcp.get_mut(tok) else { continue };
            if !c.readable || c.eof || c.fin_acked || c.unsent() >= READ_AHEAD {
                continue;
            }
            c.kept.room(READ_AHEAD_ONCE, &mut self.room, &mut self.spare);
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = self.room.as_mut_ptr();
            msg.msg_iovlen = self.room.len() as _;
            let n = unsafe { libc::recvmsg(c.fd.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT) };
            if n > 0 {
                c.kept.add(n as usize);
                c.readable = n as usize == READ_AHEAD_ONCE || c.hup;
                any = true;
            } else if n < 0 && errno() == libc::EAGAIN {
                c.readable = false;
            }
            // Others, and the end, are for when it is sent.
        }
        any
    }

    fn next_isn(&mut self) -> u32 {
        self.isn = self.isn.wrapping_mul(1664525).wrapping_add(1013904223);
        self.isn
    }

    pub(in crate::engine) fn add_tcp(&mut self, c: Tcp) -> io::Result<u64> {
        let tok = self.next_tok;
        self.next_tok += 1;
        if let Err(e) = self.poller.add(c.fd.as_raw_fd(), Watch::BothEdge, tok) {
            self.port.release(&(false, c.key), self.pair);
            return Err(e);
        }
        self.port.owner(&(false, c.key), self.pair, true);
        self.keys.insert(c.key, tok);
        self.tcp.insert(tok, c);
        Ok(tok)
    }

    pub(in crate::engine) fn accept_forward(&mut self, id: u64) {
        // It may have been removed since the event.
        let Some(f) = self.forwards.list.lock().unwrap().iter().find(|f| f.id == id).cloned() else { return };
        let listener = match &f.listener {
            Listener::Tcp(l) => l,
            Listener::Udp(s) => return self.udp_forward(&f, s),
        };
        loop {
            let (s, peer) = match listener.accept() {
                Ok(s) => s,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    eprintln!("netd: forward accept: {e}");
                    return;
                }
            };
            if s.set_nonblocking(true).is_err() || self.tcp.len() >= MAX_TCP {
                continue;
            }
            os::no_sigpipe(&s);
            set_nodelay(s.as_raw_fd());
            set_buffers(s.as_raw_fd(), peer.ip());
            self.open_to_guest(s.into(), f.to, None);
        }
    }

    /// Connects a socket of the host to a port of the guest.
    fn open_to_guest(&mut self, fd: OwnedFd, gport: To, opened: Option<SyncSender<()>>) {
        // Spread over the queue pairs that the guest uses.
        let to = (1..=MAX_PAIRS).map(|i| (self.last_pair + i) % MAX_PAIRS).find(|&p| self.port.pairs[p].active()).unwrap_or(self.pair);
        self.last_pair = to;
        let mac = self.port.guest.lock().unwrap().0;
        // Closed if it has no such address yet.
        let Some(key) = self.key_from_outside(false, gport, to) else { return };
        let iss = self.next_isn();
        let mut c = Tcp::new(key, mac, fd, State::SynSent, iss, self.now);
        c.widest = self.window;
        c.need = NEED_SYN;
        c.opened = opened;
        if to != self.pair {
            self.port.hand_over((false, key), to, Msg::Tcp(Box::new(c)));
            return;
        }
        match self.add_tcp(c) {
            Ok(tok) => self.mark(tok),
            Err(e) => eprintln!("netd: watching a socket: {e}"),
        }
    }

    /// A new flow to the guest's port `gport` for the worker `to`. For the guest
    /// it comes from the gateway. None as long as its IPv6 address is not known.
    pub(in crate::engine) fn key_from_outside(&mut self, udp: bool, gport: To, to: usize) -> Option<Key> {
        let (ip, us): (IpAddr, IpAddr) = if gport.ip6 {
            let us = self.net6?.gateway;
            let known = *self.port.guest6.lock().unwrap();
            let Some(ip) = known else {
                // It may have been there before netd.
                self.push_frame(wire::ping_all(OUR_MAC, us));
                return None;
            };
            (ip.into(), us.into())
        } else {
            (self.port.guest.lock().unwrap().1.into(), self.lease.gateway.into())
        };
        loop {
            self.next_port = self.next_port.wrapping_add(1);
            let key = (ip, gport.port, us, 0x8000 | self.next_port);
            if self.port.owner(&(udp, key), to, true).is_none() {
                return Some(key);
            }
        }
    }

    /// Where a guest destination leads; None for addresses that would reach
    /// the host's loopback, its links or a group without going through an
    /// alias.
    pub(in crate::engine) fn target(&self, ip: IpAddr, port: u16) -> Option<SocketAddr> {
        if self.is_dns(ip) && port == 53 {
            return Some(self.resolver);
        }
        let host = ip == self.lease.gateway || self.aliases.contains(&ip);
        if host {
            return self.loopback.then(|| SocketAddr::new(loopback(&ip), port));
        }
        let bad = match ip {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() || ip.octets()[0] == 0 || self.net.owns_ip(ip),
            // The unspecified one, loopback, and IPv4 in disguise begin with
            // 80 zeros.
            IpAddr::V6(ip) => ip.is_multicast() || ip.is_unicast_link_local() || ip.octets()[..10] == [0; 10] || self.net6.is_none_or(|n| n.contains(&ip)),
        };
        (!bad).then(|| SocketAddr::new(ip, port))
    }

    pub(in crate::engine) fn open(&mut self, key: Key, s: &wire::Seg) {
        let conn = match self.target(key.2, key.3) {
            Some(dst) if self.tcp.len() < MAX_TCP => connect_nb(dst).inspect(|(fd, _)| set_buffers(fd.as_raw_fd(), dst.ip())),
            _ => Err(io::ErrorKind::ConnectionRefused.into()),
        };
        let Ok((fd, in_progress)) = conn else {
            self.port.release(&(false, key), self.pair);
            self.refuse(key, s, 1);
            return;
        };
        let iss = self.next_isn();
        let mut c = Tcp::new(key, self.guest_mac, fd, State::Connecting, iss, self.now);
        c.widest = self.window;
        c.syn(s);
        match self.add_tcp(c) {
            Ok(tok) if !in_progress => self.connected(tok),
            Ok(_) => {}
            Err(_) => self.refuse(key, s, 1),
        }
    }

    pub(in crate::engine) fn connected(&mut self, tok: u64) {
        let c = self.tcp.get_mut(&tok).unwrap();
        c.state = State::SynAckSent;
        c.need = NEED_SYN;
        c.writable = true;
        c.readable = true;
        c.sent_at = self.now;
        mark(&mut self.work, tok, c);
    }

    /// Queues a reset in answer to a segment outside any connection.
    pub(in crate::engine) fn refuse(&mut self, key: Key, s: &wire::Seg, len: u32) {
        if s.flags & RST != 0 {
            return;
        }
        let (seq, ack, flags) = if s.flags & ACK != 0 { (s.ack, 0, RST) } else { (0, s.seq.wrapping_add(len), RST | ACK) };
        self.queue_reset(key, seq, ack, flags);
    }

    fn queue_reset(&mut self, key: Key, seq: u32, ack: u32, flags: u8) {
        let mut b = vec![0u8; ETH + wire::ip_len(&key.0) + TCP];
        let at = wire::eth_ip(&mut b, (self.guest_mac, OUR_MAC), key.2, key.0, wire::PROTO_TCP, TCP);
        let t = &mut b[at..];
        wire::tcp(t, key.3, key.1, seq, ack, flags, 0);
        let c = !wire::fold(wire::sum(wire::pseudo(key.2, key.0, wire::PROTO_TCP, TCP), t));
        t[16..18].copy_from_slice(&c.to_be_bytes());
        self.push_frame(b);
    }

    /// Drops a connection and its descriptors, telling the guest if `reset`.
    pub(in crate::engine) fn abort(&mut self, tok: u64, reset: bool) {
        if let Some(c) = self.tcp.get(&tok) {
            c.linger_reset();
            if reset {
                let (key, seq, ack) = (c.key, c.snd_nxt, c.rcv_nxt);
                self.queue_reset(key, seq, ack, RST | ACK);
            }
        }
        self.remove(tok);
    }

    pub(in crate::engine) fn remove(&mut self, tok: u64) {
        self.settle(tok);
        let Some(mut c) = self.tcp.remove(&tok) else { return };
        if self.keys.get(&c.key) == Some(&tok) {
            self.keys.remove(&c.key);
            self.port.release(&(false, c.key), self.pair);
        }
        // Descriptors of unsent data go back with the next TX pass.
        for p in c.txq.drain(..) {
            if let Some(h) = p.head {
                self.orphans.push((h, 0));
            }
        }
    }
}
