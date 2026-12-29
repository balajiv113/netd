//! Begins and ends TCP connections in either direction.

use super::*;

pub const MAX_TCP: usize = 16384;

fn loopback(like: &IpAddr) -> IpAddr {
    if like.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() }
}

impl Dev {
    /// Watches the forwards that were added, and opens the connections.
    pub fn take_forwards(&mut self) {
        let forwards = self.forwards.clone();
        let list = forwards.list.lock().unwrap();
        for f in list.iter().filter(|f| f.id > self.listening) {
            if let Err(e) = self.poller.add(f.listener.fd(), Watch::Read, Token::Listener(f.id).into()) {
                eprintln!("netd: forward: {e}");
            }
        }
        self.listening = ForwardId(forwards.last.load(Ordering::SeqCst));
        drop(list);
        let dials = std::mem::take(&mut *forwards.dials.lock().unwrap());
        for d in dials {
            self.open_to_guest(d.stream.into(), d.to, Some(d.opened));
        }
    }

    /// While the guest has no buffers: reads what is to go into the next ones.
    pub fn read_ahead(&mut self) -> bool {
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

    fn next_isn(&mut self) -> Seq {
        self.isn = Seq(self.isn.0.wrapping_mul(1664525).wrapping_add(1013904223));
        self.isn
    }

    pub fn add_tcp(&mut self, c: Tcp) -> io::Result<TcpId> {
        let tok = TcpId(self.next_tok);
        self.next_tok += 1;
        if let Err(e) = self.poller.add(c.fd.as_raw_fd(), Watch::BothEdge, Token::Tcp(tok).into()) {
            self.port.release(&(Proto::Tcp, c.flow), self.pair);
            return Err(e);
        }
        self.port.owner(&(Proto::Tcp, c.flow), self.pair, true);
        self.tcp_flows.insert(c.flow, tok);
        self.tcp.insert(tok, c);
        Ok(tok)
    }

    pub fn accept_forward(&mut self, id: ForwardId) {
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
        let to = (1..=MAX_PAIRS)
            .map(|i| (self.last_pair + i) % MAX_PAIRS)
            .find(|&p| self.port.pairs[p].active())
            .unwrap_or(self.pair);
        self.last_pair = to;
        let mac = self.port.guest.lock().unwrap().0;
        // Closed if it has no such address yet.
        let Some(flow) = self.flow_from_outside(Proto::Tcp, gport, to) else { return };
        let iss = self.next_isn();
        let mut c = Tcp::new(flow, mac, fd, State::SynSent, iss, self.now);
        c.widest = self.window;
        c.need.syn = true;
        c.opened = opened;
        c.or6 = gport.or6;
        if to != self.pair {
            self.port.hand_over((Proto::Tcp, flow), to, Msg::Tcp(Box::new(c)));
            return;
        }
        match self.add_tcp(c) {
            Ok(tok) => self.mark(tok),
            Err(e) => eprintln!("netd: watching a socket: {e}"),
        }
    }

    /// The guest refuses a connection of the host. If its IPv6 address is as good,
    /// that is next. Returns whether it is.
    pub fn try_ip6(&mut self, tok: TcpId) -> bool {
        let Some(c) = self.tcp.get(&tok).filter(|c| c.or6 && c.state == State::SynSent) else { return false };
        if self.net6.is_none() || self.port.guest6.lock().unwrap().is_none() {
            return false;
        }
        let Ok(fd) = c.fd.try_clone() else { return false };
        self.poller.remove(c.fd.as_raw_fd());
        let (port, opened) = (c.flow.guest.port, c.opened.clone());
        self.remove(tok);
        self.open_to_guest(fd, To { port, ip6: true, or6: false }, opened);
        true
    }

    /// A new flow to the guest's port `gport` for the worker `to`. For the guest
    /// it comes from the gateway. None as long as its IPv6 address is not known.
    pub fn flow_from_outside(&mut self, proto: Proto, gport: To, to: usize) -> Option<Flow> {
        let (ip, us): (IpAddr, IpAddr) = if gport.ip6 {
            let us = self.net6?.gateway;
            let known = *self.port.guest6.lock().unwrap();
            let Some(ip) = known else {
                // It may have been there before netd.
                self.push_frame(icmp::ping_all(OUR_MAC, us));
                return None;
            };
            (ip.into(), us.into())
        } else {
            (self.port.guest.lock().unwrap().1.into(), self.lease.gateway.into())
        };
        loop {
            self.next_port = self.next_port.wrapping_add(1);
            let flow = Flow {
                guest: Endpoint { ip, port: gport.port },
                remote: Endpoint { ip: us, port: 0x8000 | self.next_port },
            };
            if self.port.owner(&(proto, flow), to, true).is_none() {
                return Some(flow);
            }
        }
    }

    /// Where a guest destination leads; None for addresses that would reach
    /// the host's loopback, its links or a group without going through an
    /// alias, and for what the rules deny. Without a protocol it is for a ping.
    pub fn target(&self, Endpoint { ip, port }: Endpoint, proto: Option<Proto>) -> Option<SocketAddr> {
        let is_dns = self.is_dns(ip) && port == dns::PORT;
        let host = ip == self.lease.gateway || self.aliases.contains(&ip);
        let kind = if is_dns {
            Kind::Dns
        } else if host {
            Kind::Host
        } else {
            Kind::Other
        };
        if !self.allowed(&Dest { ip, port: proto.map(|p| (p, port)), kind }) {
            return None;
        }
        if is_dns {
            return Some(self.resolver);
        }
        if host {
            return self.loopback.then(|| SocketAddr::new(loopback(&ip), port));
        }
        let bad = match ip {
            IpAddr::V4(ip) => {
                ip.is_loopback()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.octets()[0] == 0
                    || self.net.owns_ip(ip)
            }
            // The unspecified one, loopback, and IPv4 in disguise begin with
            // 80 zeros.
            IpAddr::V6(ip) => {
                ip.is_multicast()
                    || ip.is_unicast_link_local()
                    || ip.octets()[..10] == [0; 10]
                    || self.net6.is_none_or(|n| n.contains(&ip))
            }
        };
        (!bad).then(|| SocketAddr::new(ip, port))
    }

    fn allowed(&self, d: &Dest) -> bool {
        rules::decide(&self.port.rules.read().unwrap(), d)
            .or_else(|| rules::decide(&self.net.rules.read().unwrap(), d))
            .unwrap_or(true)
    }

    pub fn open(&mut self, flow: Flow, s: &tcp::Header) {
        let conn = match self.target(flow.remote, Some(Proto::Tcp)) {
            Some(dst) if self.tcp.len() < MAX_TCP => {
                connect_nb(dst).inspect(|(fd, _)| set_buffers(fd.as_raw_fd(), dst.ip()))
            }
            _ => Err(io::ErrorKind::ConnectionRefused.into()),
        };
        let Ok((fd, in_progress)) = conn else {
            self.port.release(&(Proto::Tcp, flow), self.pair);
            self.refuse(flow, s, 1);
            return;
        };
        let iss = self.next_isn();
        let mut c = Tcp::new(flow, self.guest_mac, fd, State::Connecting, iss, self.now);
        c.widest = self.window;
        c.syn(s);
        match self.add_tcp(c) {
            Ok(tok) if !in_progress => self.connected(tok),
            Ok(_) => {}
            Err(_) => self.refuse(flow, s, 1),
        }
    }

    pub fn connected(&mut self, tok: TcpId) {
        let c = self.tcp.get_mut(&tok).unwrap();
        c.state = State::SynAckSent;
        c.need.syn = true;
        c.writable = true;
        c.readable = true;
        c.sent_at = self.now;
        mark(&mut self.work, tok, c);
    }

    /// Queues a reset in answer to a segment outside any connection.
    pub fn refuse(&mut self, flow: Flow, s: &tcp::Header, len: u32) {
        if s.flags.has(RST) {
            return;
        }
        let (seq, ack, flags) =
            if s.flags.has(ACK) { (s.ack, Seq(0), RST) } else { (Seq(0), (s.seq + len), RST | ACK) };
        self.queue_reset(flow, seq, ack, flags);
    }

    fn queue_reset(&mut self, flow: Flow, seq: Seq, ack: Seq, flags: Flags) {
        let mut b = vec![0u8; ETH + ip::len(&flow.guest.ip) + TCP];
        let at = ip::write(
            &mut b,
            Macs { to: self.guest_mac, from: OUR_MAC },
            flow.remote.ip,
            flow.guest.ip,
            Protocol::TCP,
            TCP,
        );
        let t = &mut b[at..];
        tcp::Header { sport: flow.remote.port, dport: flow.guest.port, seq, ack, flags, ..Default::default() }.write(t);
        let c = Sum::pseudo(flow.remote.ip, flow.guest.ip, Protocol::TCP, TCP).with(t).checksum();
        tcp::set_checksum(t, c);
        self.push_frame(b);
    }

    /// Drops a connection and its descriptors, telling the guest if `reset`.
    pub fn abort(&mut self, tok: TcpId, reset: bool) {
        if let Some(c) = self.tcp.get(&tok) {
            c.linger_reset();
            if reset {
                let (flow, seq, ack) = (c.flow, c.snd_nxt, c.rcv_nxt);
                self.queue_reset(flow, seq, ack, RST | ACK);
            }
        }
        self.remove(tok);
    }

    pub fn remove(&mut self, tok: TcpId) {
        self.settle(tok);
        let Some(mut c) = self.tcp.remove(&tok) else { return };
        if self.tcp_flows.get(&c.flow) == Some(&tok) {
            self.tcp_flows.remove(&c.flow);
            self.port.release(&(Proto::Tcp, c.flow), self.pair);
        }
        // Descriptors of unsent data go back with the next TX pass.
        for p in c.txq.drain(..) {
            if let Some(h) = p.head {
                self.orphans.push(h.into());
            }
        }
    }
}
