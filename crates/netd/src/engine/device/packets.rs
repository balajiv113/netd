//! Takes apart what the guest sends, and answers what is for the gateway itself.

use super::*;

/// Of guests that cannot take more.
pub const SMALL_MTU: usize = 1500;
/// Guest TX packets handled before the host sockets are written.
pub const TX_BUDGET: usize = 64;
/// Whole frames (ARP, DHCP, UDP, resets) waiting for RX buffers.
pub const MAX_FRAMES: usize = 512;

impl Dev {
    pub fn is_dns(&self, ip: IpAddr) -> bool {
        ip == self.lease.dns || self.net6.is_some_and(|n| ip == n.dns)
    }

    /// Whether an address is one of ours, for ARP and pings.
    fn is_us(&self, ip: IpAddr) -> bool {
        ip == self.lease.gateway
            || self.is_dns(ip)
            || self.net6.is_some_and(|n| ip == n.gateway || ip == Net6::ROUTER)
            || self.aliases.contains(&ip)
    }

    /// The guest's address from DHCPv6.
    pub fn lease6(&self) -> Option<Ipv6Addr> {
        let n = u32::from(self.port.ip).wrapping_sub(u32::from(self.lease.gateway) & !(u32::MAX >> self.lease.prefix));
        self.net6.map(|net| net.guest(n))
    }

    /// The guest uses an address, or is about to. Of several, others get to know
    /// the one that lasts longest.
    pub fn uses6(&mut self, ip: Ipv6Addr) {
        let Some(net) = self.net6.filter(|n| n.contains(&ip)) else { return };
        if self.is_us(ip.into()) {
            return;
        }
        let rank =
            |ip: Ipv6Addr| if Some(ip) == self.lease6() { 2 } else { u8::from(ip == net.made_up(self.guest_mac)) };
        let mut known = self.port.guest6.lock().unwrap();
        if known.is_none_or(|k| rank(ip) >= rank(k)) {
            *known = Some(ip);
        }
    }

    /// Tells the guest how to use IPv6.
    pub fn announce(&mut self) {
        if let Some(n) = &self.net6 {
            let f = icmp::router_advert(OUR_MAC, n);
            self.push_frame(f);
        }
    }

    /// Asks the guest for its IPv6 address, unless that is known. The answer
    /// comes from there.
    pub fn ask_address(&mut self) {
        if let Some(n) = &self.net6
            && self.port.guest6.lock().unwrap().is_none()
        {
            let f = icmp::ping_all(OUR_MAC, n.gateway);
            self.push_frame(f);
        }
    }

    pub fn push_frame(&mut self, f: Vec<u8>) {
        if self.frames.len() < MAX_FRAMES {
            self.frames.push_back(f);
        }
    }

    pub fn process_tx(&mut self, txq: &mut Virtqueue) {
        self.hold = usize::from(txq.st.size) / 2;
        let mut segs = std::mem::take(&mut self.segs);
        let mut done = Vec::new();
        for _ in 0..TX_BUDGET {
            segs.clear();
            let Some(head) = txq.pop(false, &mut segs) else { break };
            self.stats.tx_pkts += 1;
            if self.on_packet(&segs, Some(head)) {
                self.held += 1;
            } else {
                self.quiet += u16::from(segs_len(&segs) <= HDRS + 40);
                done.push(head.into());
            }
        }
        self.segs = segs;
        txq.publish(&done);
    }

    /// Handles one packet from the guest. Returns true if its buffers stay in
    /// use, which `head` allows; that is then given back later.
    pub fn on_packet(&mut self, segs: &[Seg], head: Option<Head>) -> bool {
        let total = segs_len(segs);
        // Enough for all headers, IP and TCP options included.
        let mut b = [0u8; VNET + ETH + 60 + 60];
        let n = total.min(b.len());
        if n < VNET + ETH + IP4 {
            return false;
        }
        segs_read(segs, 0, &mut b[..n]);
        let f = &b[VNET..n];
        let (Macs { to: dst, from: src }, kind) = ethernet::read(f);
        if src != self.guest_mac {
            if src.is_group() || !self.net.learn(src, self.port.id) {
                if !std::mem::replace(&mut self.mac_warned, true) {
                    eprintln!(
                        "netd: guest {}: dropping packets from MAC address {src}, which is in use elsewhere",
                        self.port.ip
                    );
                }
                return false;
            }
            self.guest_mac = src;
            self.port.guest.lock().unwrap().0 = src;
            for (&tok, c) in &mut self.tcp {
                if c.state == State::SynSent && c.snd_nxt == c.snd_una {
                    c.need.syn = true;
                    mark(&mut self.work, tok, c);
                }
            }
        }
        if dst != OUR_MAC && !dst.is_group() {
            let Some(port) = self.net.find(&dst).filter(|&p| p != self.port.id) else { return false };
            // Only whole packets from the ring get here. These may fill it up:
            // then the guest waits, and nothing is lost.
            let Some(head) = head else { return false };
            self.fwd.push_back(Passing { port, head, segs: segs.to_vec() });
            return true;
        }
        if dst != OUR_MAC && !dhcp::is_dhcp(&f[..n - VNET]) {
            self.flood(segs);
        }
        if let Some(p) = fragments::parse(kind, &f[ETH..]) {
            self.piece_in(&p, segs);
            return false;
        }
        let ip = match kind {
            EtherType::ARP => {
                if let Some(r) = ethernet::arp_reply(&f[ETH..], OUR_MAC, |ip| self.is_us(ip.into())) {
                    self.push_frame(r);
                }
                return false;
            }
            EtherType::IP4 => ip::parse4(&f[ETH..]).map(ip::Header::any),
            EtherType::IP6 if self.net6.is_some() => ip::parse6(&f[ETH..]).map(ip::Header::any),
            _ => return false,
        };
        let Some(ip) = ip else { return false };
        let l4 = VNET + ETH + ip.hlen;
        let l4_len = ip.total - ip.hlen;
        if l4 + l4_len > total || l4 > n {
            return false;
        }
        let h = &b[l4..n.min(l4 + l4_len)];
        match ip.proto {
            Protocol::TCP => {
                let Some(s) = tcp::Header::parse(h) else { return false };
                let flow = Flow { guest: Endpoint::new(ip.src, s.sport), remote: Endpoint::new(ip.dst, s.dport) };
                let head = head.filter(|_| self.held < self.hold);
                self.tcp_in(flow, &s, segs, l4 + s.hlen, l4_len - s.hlen, head)
            }
            Protocol::UDP => {
                if let Some(u) = udp::Header::parse(h, l4_len).filter(|u| u.dport != 0) {
                    let flow = Flow { guest: Endpoint::new(ip.src, u.sport), remote: Endpoint::new(ip.dst, u.dport) };
                    self.udp_in(flow, segs, l4 + UDP, u.len);
                }
                false
            }
            Protocol::ICMP if ip.src.is_ipv4() && h.len() >= 8 => self.icmp_in(&ip, segs, l4, l4_len),
            Protocol::ICMP6 if ip.src.is_ipv6() && h.len() >= 8 => self.icmp_in(&ip, segs, l4, l4_len),
            _ => false,
        }
    }

    /// Handles a packet once all its pieces are there.
    fn piece_in(&mut self, p: &fragments::Piece, segs: &[Seg]) {
        let at = VNET + ETH + p.at;
        if at + p.len > segs_len(segs) || p.src.is_ipv6() && self.net6.is_none() {
            return;
        }
        let mut data = vec![0u8; p.len];
        segs_read(segs, at, &mut data);
        // Another worker may have got the others.
        let all = self.port.pieces.lock().unwrap().add(p, data, self.now);
        if let Some(f) = all.and_then(|d| fragments::whole(p, &d, Macs { to: OUR_MAC, from: self.guest_mac })) {
            let mut b = [&[0u8; VNET][..], &f].concat();
            self.on_packet(&[Seg { ptr: b.as_mut_ptr(), len: b.len() }], None);
        }
    }

    /// Sends the guest an IP packet, in pieces if it is too large for it.
    pub fn push_ip(&mut self, frame: Vec<u8>) {
        // Without either, its buffers are for packets of the usual size.
        let large = self.has(Features::MERGE) || self.has(Features::GUEST_TSO4);
        let mtu = if large { usize::from(MTU) } else { SMALL_MTU };
        if frame.len() - ETH <= mtu {
            return self.push_frame(frame);
        }
        self.ip_id = self.ip_id.wrapping_add(1);
        fragments::split(frame, mtu, self.ip_id).into_iter().for_each(|f| self.push_frame(f));
    }

    /// Answers what is for us, and passes other pings on. The packet is done
    /// with then, so this returns false.
    fn icmp_in(&mut self, ip: &ip::Header, segs: &[Seg], l4: usize, len: usize) -> bool {
        let mut p = vec![0u8; len];
        segs_read(segs, l4, &mut p);
        let macs = Macs { to: self.guest_mac, from: OUR_MAC };
        if let IpAddr::V6(src) = ip.src {
            self.uses6(src);
        }
        match (p[0], ip.src) {
            (icmp::ROUTER_SOLICITATION, IpAddr::V6(_)) => self.announce(),
            (icmp::NEIGHBOR_SOLICITATION, IpAddr::V6(src)) => {
                // Without a source it asks whether an address is free for itself.
                if src.is_unspecified()
                    && let Some(ip) = p.get(8..24).and_then(|t| <[u8; 16]>::try_from(t).ok())
                {
                    self.uses6(ip.into());
                    // One that was given its address by hand may never ask
                    // about that, only about the one of the link.
                    if Ipv6Addr::from(ip).is_unicast_link_local() {
                        self.ask_address();
                    }
                }
                if let Some(r) = icmp::neighbor_advert(&p, (macs.to, src), OUR_MAC, |ip| self.is_us(ip.into())) {
                    self.push_frame(r);
                }
            }
            (kind, _) if kind != icmp::echo(&ip.src).0 => {}
            _ if self.is_us(ip.dst) => {
                if let Some(r) = icmp::echo_reply(macs, ip, &p) {
                    self.push_ip(r);
                }
            }
            _ => {
                let flow = Flow { guest: Endpoint::new(ip.src, be16(&p, 4)), remote: Endpoint::new(ip.dst, 0) };
                if let Some(tok) = self.udp_flow(flow, segs)
                    && let Sock::Ping(s, id) = &self.udp[&tok].sock
                {
                    p[4..6].copy_from_slice(&id.to_be_bytes());
                    icmp::fill_checksum(&mut p, Sum::default());
                    let _ = s.send(&p);
                }
            }
        }
        false
    }
}
