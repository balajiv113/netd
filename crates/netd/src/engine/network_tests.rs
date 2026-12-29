//! `Network` and its commands with guests that are a few lines of code at the
//! other end of a socket.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::OUR_MAC;
use crate::control::{Client, Request};
use crate::protocol::ethernet::{self, EtherType, Macs};
use crate::protocol::ip::{self, Endpoint, Protocol};
use crate::protocol::tcp::{self, ACK, PSH, RST, SYN, Seq};
use crate::protocol::{ETH, IP4, TCP, UDP, udp};
use crate::{Link, Mac, Network, NewVm, Options, Proto};

const SOON: Duration = Duration::from_secs(10);

/// A guest behind a stream socket.
struct Tiny {
    s: UnixStream,
    mac: Mac,
}

impl Tiny {
    fn new(s: UnixStream, last: u8) -> Self {
        s.set_read_timeout(Some(SOON)).unwrap();
        Tiny { s, mac: Mac([2, 0, 0, 0, 0, last]) }
    }

    fn send(&self, f: &[u8]) {
        (&self.s).write_all(&[&(f.len() as u32).to_be_bytes(), f].concat()).unwrap();
    }

    /// None at the end.
    fn recv(&self) -> Option<Vec<u8>> {
        loop {
            let f = self.recv_any()?;
            if ethernet::read(&f).1 != EtherType::IP6 {
                return Some(f);
            }
        }
    }

    /// With what netd says about IPv6 by itself.
    fn recv_any(&self) -> Option<Vec<u8>> {
        let mut len = [0; 4];
        match (&self.s).read_exact(&mut len) {
            Err(e) if matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset) => return None,
            r => r.unwrap(),
        }
        let mut f = vec![0; u32::from_be_bytes(len) as usize];
        (&self.s).read_exact(&mut f).unwrap();
        Some(f)
    }

    /// The address that it is offered.
    fn dhcp(&self) -> Ipv4Addr {
        let mut q = vec![0u8; 240];
        q[0] = 1;
        q[28..34].copy_from_slice(&self.mac.0);
        q[236..240].copy_from_slice(&[99, 130, 83, 99]);
        q.extend([53, 1, 1, 255]);
        self.send(&udp::frame(
            Macs { to: Mac::BROADCAST, from: self.mac },
            Endpoint::new(Ipv4Addr::UNSPECIFIED, 68),
            Endpoint::new(Ipv4Addr::BROADCAST, 67),
            &q,
        ));
        loop {
            let f = self.recv().unwrap();
            if Protocol(f[ETH + 9]) == Protocol::UDP {
                return <[u8; 4]>::try_from(&f[ETH + IP4 + UDP + 16..][..4]).unwrap().into();
            }
        }
    }

    /// Echoes what comes to port 22, and refuses other ports.
    fn serve(self, ip: Ipv4Addr) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            while let Some(f) = self.recv() {
                if ethernet::read(&f).1 == EtherType::ARP {
                    if let Some(r) = ethernet::arp_reply(&f[ETH..], self.mac, |a| a == ip) {
                        self.send(&r);
                    }
                    continue;
                }
                let Some(h) = ip::parse4(&f[ETH..]).filter(|h| h.proto == Protocol::TCP && h.dst == ip) else {
                    continue;
                };
                let t = &f[ETH + h.hlen..ETH + h.total];
                let s = tcp::Header::parse(t).unwrap();
                let data = &t[s.hlen..];
                let answer = |seq, ack, flags, data: &[u8]| {
                    let l4 = TCP + data.len();
                    let mut b = vec![0u8; ETH + IP4 + l4];
                    let at = ip::write(
                        &mut b,
                        Macs { to: OUR_MAC, from: self.mac },
                        ip.into(),
                        h.src.into(),
                        Protocol::TCP,
                        l4,
                    );
                    tcp::Header { sport: s.dport, dport: s.sport, seq, ack, flags, wnd: 60_000, ..Default::default() }
                        .write(&mut b[at..]);
                    b[ETH + IP4 + TCP..].copy_from_slice(data);
                    self.send(&b);
                };
                if s.flags.has(SYN) {
                    let flags = if s.dport == 22 { SYN | ACK } else { RST | ACK };
                    answer(Seq(1000), s.seq + 1, flags, &[]);
                } else if !data.is_empty() {
                    answer(s.ack, s.seq + data.len() as u32, ACK | PSH, data);
                }
            }
        })
    }
}

fn plugged(net: &Network, name: &str, last: u8) -> (crate::Vm, Tiny) {
    let (a, b) = UnixStream::pair().unwrap();
    let vm = NewVm {
        link: Link::Stream,
        socket: Some(a.into()),
        mac: Some(Mac([2, 0, 0, 0, 0, last])),
        ..NewVm::named(name)
    };
    (net.add_vm(vm).unwrap(), Tiny::new(b, last))
}

fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < SOON, "{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn temp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("netd-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn vms_come_and_go_and_keep_their_addresses() {
    let leases = temp("leases");
    let start = || {
        Network::start(Options {
            subnet: "192.168.104.0/24".parse().unwrap(),
            leases: Some(leases.clone()),
            ..Options::default()
        })
        .unwrap()
    };
    let net = start();
    let ip = |n: u8| Ipv4Addr::new(192, 168, 104, n);
    let (a, tiny_a) = plugged(&net, "a", 1);
    let (b, tiny_b) = plugged(&net, "b", 2);
    assert_eq!((a.ip, b.ip), (ip(15), ip(16)));
    assert_eq!((tiny_a.dhcp(), tiny_b.dhcp()), (ip(15), ip(16)));
    assert!(net.vms().iter().all(|v| v.connected));
    assert!(net.add_vm(NewVm { path: Some("/x".into()), ..NewVm::named("a") }).unwrap_err().contains("already"));

    // The first leaves; the other still has its connection, and a third gets
    // an address of its own.
    drop(tiny_a);
    until("a is gone", || net.vms().len() == 1);
    assert_eq!(tiny_b.dhcp(), ip(16));
    let (c, _tiny_c) = plugged(&net, "c", 3);
    assert_eq!(c.ip, ip(17));
    let (a, tiny_a) = plugged(&net, "again", 1);
    assert_eq!((a.ip, tiny_a.dhcp()), (ip(15), ip(15)));

    // Removed from this side, it notices.
    net.remove_vm("192.168.104.16").unwrap();
    until("b is told", || tiny_b.recv().is_none());
    assert!(net.remove_vm("b").is_err() && net.remove_vm("").is_err());

    // Another netd knows them, too.
    drop(net);
    assert!(tiny_a.recv().is_none());
    let net = start();
    assert_eq!((plugged(&net, "x", 9).0.ip, plugged(&net, "y", 2).0.ip), (ip(18), ip(16)));
    std::fs::remove_file(&leases).unwrap();
}

#[test]
fn sockets_with_a_name_take_one_hypervisor_after_another() {
    let net = Network::start(Options::default()).unwrap();
    let path = temp("vm.sock");
    let name = path.to_str().unwrap().to_string();
    // Not something that somebody else has there.
    std::fs::write(&path, "precious").unwrap();
    let vm = || NewVm { link: Link::Stream, path: Some(name.clone()), ..NewVm::default() };
    assert!(net.add_vm(vm()).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"precious");
    std::fs::remove_file(&path).unwrap();

    let v = net.add_vm(vm()).unwrap();
    assert_eq!((v.name.as_str(), v.connected), ("vm1", false));
    // The next one comes at once, and is not refused.
    for last in 1..=50 {
        let t = Tiny::new(UnixStream::connect(&path).unwrap(), last);
        assert_eq!(t.dhcp(), v.ip);
        assert_eq!(net.vm("vm1").unwrap().mac, Some(t.mac));
    }
    // While it waits.
    until("it has left", || !net.vm("vm1").unwrap().connected);
    let t = Instant::now();
    net.remove_vm("vm1").unwrap();
    assert!(t.elapsed() < Duration::from_secs(2) && !path.exists() && net.vms().is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn datagram_sockets_end_with_either_side() {
    let net = Network::start(Options::default()).unwrap();
    for ours_first in [true, false] {
        let (a, b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        b.set_read_timeout(Some(SOON)).unwrap();
        net.add_vm(NewVm { link: Link::Dgram, socket: Some(a.into()), ..NewVm::named("d") }).unwrap();
        b.send(&ethernet::arp_request(
            Mac([2, 0, 0, 0, 0, 5]),
            Ipv4Addr::new(192, 168, 5, 15),
            Ipv4Addr::new(192, 168, 5, 2),
        ))
        .unwrap();
        b.recv(&mut [0; 100]).unwrap();
        if ours_first {
            let t = Instant::now();
            net.remove_vm("d").unwrap();
            assert!(t.elapsed() < Duration::from_secs(3));
        } else {
            drop(b);
            until("the VM is gone", || net.vms().is_empty());
        }
    }
}

fn echo(mut s: TcpStream) {
    s.set_read_timeout(Some(SOON)).unwrap();
    for text in ["hello", "again"] {
        s.write_all(text.as_bytes()).unwrap();
        let mut b = [0; 5];
        s.read_exact(&mut b).unwrap();
        assert_eq!(b, text.as_bytes());
    }
}

#[test]
fn connects_to_ports_of_guests() {
    let net = Network::start(Options::default()).unwrap();
    let (vm, tiny) = plugged(&net, "a", 1);
    let guest = tiny.serve(vm.ip);
    echo(net.dial("a", 22, SOON).unwrap());
    net.wait_port("a", 22, SOON).unwrap();
    assert!(net.dial("192.168.5.15", 23, SOON).unwrap_err().contains("refuses"));
    let t = Instant::now();
    assert!(net.wait_port("", 23, Duration::from_millis(300)).unwrap_err().contains("refuses"));
    assert!((300..5000).contains(&t.elapsed().as_millis()));

    // One that is added only while somebody waits for it.
    assert!(net.wait_port("late", 22, Duration::ZERO).unwrap_err().contains("no VM late"));
    let late = std::thread::spawn({
        let net = net.clone();
        move || net.wait_port("late", 22, SOON)
    });
    std::thread::sleep(Duration::from_millis(50));
    let (vm, tiny) = plugged(&net, "late", 2);
    let served = tiny.serve(vm.ip);
    late.join().unwrap().unwrap();
    net.remove_vm("late").unwrap();
    served.join().unwrap();

    // The host picks the port; it is free once the VM is removed.
    let host = net.forward(Proto::Tcp, "127.0.0.1:0".parse().unwrap(), "a", 22).unwrap();
    assert_eq!(net.forwards(), [crate::Forward { proto: Proto::Tcp, host, vm: "a".into(), port: 22, ip6: false }]);
    echo(TcpStream::connect(host).unwrap());
    net.remove_vm("a").unwrap();
    assert!(TcpStream::connect(host).is_err() && net.forwards().is_empty());
    guest.join().unwrap();

    // Nobody there who could answer.
    let path = temp("empty.sock");
    net.add_vm(NewVm { link: Link::Stream, path: path.to_str().map(Into::into), ..NewVm::named("empty") }).unwrap();
    assert!(net.dial("empty", 22, Duration::from_millis(50)).unwrap_err().contains("does not answer"));
}

#[test]
fn ipv6_can_be_chosen() {
    let first = |subnet6| {
        let net = Network::start(Options { subnet6, ..Options::default() }).unwrap();
        let (_vm, t) = plugged(&net, "a", 1);
        t.send(&ethernet::arp_request(t.mac, Ipv4Addr::new(192, 168, 5, 15), Ipv4Addr::new(192, 168, 5, 2)));
        (net.info(), t.recv_any().unwrap())
    };
    let (info, f) = first(Some("fd00:1::/64".parse().unwrap()));
    assert_eq!((info.subnet6.as_deref(), info.gateway6), (Some("fd00:1::/64"), "fd00:1::2".parse().ok()));
    assert_eq!((ethernet::read(&f).1, f[ETH + 40]), (EtherType::IP6, 134));
    let (info, f) = first(None);
    assert_eq!((info.subnet6, ethernet::read(&f).1), (None, EtherType::ARP));
    for bad in ["fd00::1/64", "fd00::/48", "fe80::/64", "::/64", "192.168.5.0/24"] {
        assert!(bad.parse::<crate::Subnet6>().is_err(), "{bad}");
    }
}

#[test]
fn rules_keep_guests_from_what_is_outside() {
    let rules = |l: &[&str]| l.iter().map(|r| r.parse().unwrap()).collect::<Vec<crate::Rule>>();
    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = web.local_addr().unwrap().port();
    let net = Network::start(Options { rules: rules(&["deny all"]), ..Options::default() }).unwrap();
    let (vm, t) = plugged(&net, "a", 1);
    let mut sport = 1000;
    let mut opens = |to: [u8; 4]| {
        sport += 1;
        let mut b = vec![0u8; ETH + IP4 + TCP];
        let at = ip::write(
            &mut b,
            Macs { to: OUR_MAC, from: t.mac },
            vm.ip.into(),
            Ipv4Addr::from(to).into(),
            Protocol::TCP,
            TCP,
        );
        tcp::Header { sport, dport: port, seq: Seq(1), flags: SYN, wnd: 1000, ..Default::default() }
            .write(&mut b[at..]);
        t.send(&b);
        tcp::Header::parse(&t.recv().unwrap()[ETH + IP4..]).unwrap().flags == SYN | ACK
    };
    let host = [192, 168, 5, 2];
    assert!(!opens(host));
    // Those of the guest go first.
    net.set_rules(Some("a"), rules(&[&format!("allow host:{port}/tcp")])).unwrap();
    assert!(opens(host));
    net.set_rules(Some("a"), rules(&["deny host"])).unwrap();
    net.set_rules(None, vec![]).unwrap();
    assert!(!opens(host));
    assert_eq!((net.rules(Some("a")).unwrap(), net.rules(None).unwrap()), (rules(&["deny host"]), vec![]));
    assert!(net.set_rules(Some("b"), vec![]).is_err());

    // Without DNS there are still netd's own names, and a clear answer.
    net.set_rules(Some("a"), rules(&["deny dns"])).unwrap();
    assert!(opens(host));
    for (name, code) in [(&b"\x01a\x08internal\0"[..], 0), (b"\x01a\x03com\0", 5)] {
        let q = [b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0", name, b"\0\x01\0\x01"].concat();
        t.send(&udp::frame(
            Macs { to: OUR_MAC, from: t.mac },
            Endpoint::new(vm.ip, 999),
            Endpoint::new(Ipv4Addr::new(192, 168, 5, 3), 53),
            &q,
        ));
        assert_eq!(t.recv().unwrap()[ETH + IP4 + UDP + 3] & 15, code);
    }
}

#[test]
fn answers_names_and_guards_the_host() {
    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = web.local_addr().unwrap().port();
    // The next one, which knows nothing.
    let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
    let next = dead.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut b = [0; 600];
        while let Ok((n, from)) = next.recv_from(&mut b) {
            b[2] |= 0x80;
            _ = next.send_to(&b[..n], from);
        }
    });
    for access in [true, false] {
        let net =
            Network::start(Options { host_access: access, resolver: dead.local_addr().ok(), ..Options::default() })
                .unwrap();
        net.add_name("Host.Lima.Internal.", Ipv4Addr::new(192, 168, 5, 2).into()).unwrap();
        assert!(net.add_name("a..b", Ipv4Addr::LOCALHOST.into()).is_err() && net.remove_name("other").is_err());
        let (vm, t) = plugged(&net, "a", 1);
        let q = b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0\x04host\x04lima\x08internal\0\0\x01\0\x01";
        t.send(&udp::frame(
            Macs { to: OUR_MAC, from: t.mac },
            Endpoint::new(vm.ip, 999),
            Endpoint::new(Ipv4Addr::new(192, 168, 5, 3), 53),
            q,
        ));
        assert!(t.recv().unwrap().ends_with(&[192, 168, 5, 2]));

        // Guests have names as long as they are there, unless one was added.
        let ask = |name: &str| {
            let labels: Vec<u8> = name.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).collect();
            let q = [b"\x01\x02\x01\0\0\x01\0\0\0\0\0\0", &labels[..], b"\0\0\x01\0\x01"].concat();
            t.send(&udp::frame(
                Macs { to: OUR_MAC, from: t.mac },
                Endpoint::new(vm.ip, 999),
                Endpoint::new(Ipv4Addr::new(192, 168, 5, 3), 53),
                &q,
            ));
            let f = t.recv().unwrap();
            (f[ETH + IP4 + UDP + 7] > 0).then(|| f[f.len() - 1])
        };
        let (_db, _t) = plugged(&net, "Db", 2);
        assert_eq!((ask("db"), ask("dB.internal"), ask("a.internal")), (Some(16), Some(16), Some(15)));
        net.add_name("db", Ipv4Addr::new(9, 9, 9, 9).into()).unwrap();
        assert_eq!((ask("db"), ask("db.internal")), (Some(9), Some(16)));
        net.remove_name("db").unwrap();
        // All below a name, but for those that somebody has.
        net.add_name("*.internal", Ipv4Addr::new(9, 9, 9, 8).into()).unwrap();
        net.add_name("*.b.internal", Ipv4Addr::new(9, 9, 9, 7).into()).unwrap();
        assert_eq!(
            (ask("x.internal"), ask("a.b.internal"), ask("b.internal"), ask("internal")),
            (Some(8), Some(7), Some(8), None)
        );
        assert_eq!((ask("db.internal"), ask("host.internal"), ask("host")), (Some(16), Some(2), None));
        for name in ["*.internal", "*.b.internal"] {
            net.remove_name(name).unwrap();
        }
        assert!(["*", "a.*.b", "*a.b", "*."].iter().all(|n| net.add_name(n, Ipv4Addr::LOCALHOST.into()).is_err()));
        net.remove_vm("Db").unwrap();
        assert!(net.names().len() == 1 && ask("db.internal") != Some(16));

        let mut b = vec![0u8; ETH + IP4 + TCP];
        let at = ip::write(
            &mut b,
            Macs { to: OUR_MAC, from: t.mac },
            vm.ip.into(),
            Ipv4Addr::new(192, 168, 5, 2).into(),
            Protocol::TCP,
            TCP,
        );
        tcp::Header { sport: 1234, dport: port, seq: Seq(1), flags: SYN, wnd: 1000, ..Default::default() }
            .write(&mut b[at..]);
        t.send(&b);
        let f = t.recv().unwrap();
        let s = tcp::Header::parse(&f[ETH + IP4..]).unwrap();
        assert_eq!(s.flags, if access { SYN | ACK } else { RST | ACK });
    }
}

#[test]
fn takes_commands_on_a_socket() {
    let path = temp("control.sock");
    let net = Network::start(Options::default()).unwrap();
    crate::control::listen(&net, path.to_str().unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let mut c = Client::connect(path.to_str().unwrap()).unwrap();
    let mut ask =
        |r: Value, fd: Option<&OwnedFd>| c.call(&serde_json::from_value::<Request>(r).unwrap(), fd.map(|f| f.as_fd()));

    let (info, _) = ask(json!({"cmd": "info"}), None).unwrap();
    assert_eq!((&info["gateway"], &info["protocol"]), (&json!("192.168.5.2"), &json!(1)));
    use std::io::{BufRead, BufReader, Write};
    let more = UnixStream::from(ask(json!({"cmd": "control"}), None).unwrap().1.unwrap());
    (&more).write_all(b"{\"cmd\": \"vm_list\"}\n").unwrap();
    let mut line = String::new();
    BufReader::new(&more).read_line(&mut line).unwrap();
    assert_eq!(line, "{\"ok\":[]}\n");
    let (a, b) = UnixStream::pair().unwrap();
    let a = OwnedFd::from(a);
    let (vm, _) = ask(json!({"cmd": "vm_add", "name": "a", "link": "stream"}), Some(&a)).unwrap();
    drop(a);
    assert_eq!((&vm["ip"], &vm["link"]), (&json!("192.168.5.15"), &json!("stream")));
    let guest = Tiny::new(b, 1).serve(Ipv4Addr::new(192, 168, 5, 15));
    ask(json!({"cmd": "wait_port", "vm": "a", "port": 22}), None).unwrap();
    let (_, fd) = ask(json!({"cmd": "dial", "vm": "a", "port": 22}), None).unwrap();
    echo(fd.unwrap().into());
    assert!(ask(json!({"cmd": "dial", "port": 23}), None).unwrap_err().contains("refuses"));

    let (f, _) = ask(json!({"cmd": "forward_add", "host": "127.0.0.1:0", "port": 22}), None).unwrap();
    assert_eq!(ask(json!({"cmd": "forward_list"}), None).unwrap().0, json!([f]));
    ask(json!({"cmd": "forward_remove", "host": f["host"]}), None).unwrap();
    ask(json!({"cmd": "dns_add", "name": "x.internal", "ip": "1.2.3.4"}), None).unwrap();
    assert_eq!(ask(json!({"cmd": "dns_list"}), None).unwrap().0, json!({"x.internal": "1.2.3.4"}));
    ask(json!({"cmd": "dns_remove", "name": "X.internal"}), None).unwrap();
    // Without what it needs.
    assert!(
        ask(json!({"cmd": "vm_add", "name": "b", "link": "stream"}), None).unwrap_err().contains("path or a socket")
    );
    ask(json!({"cmd": "vm_remove", "vm": "a"}), None).unwrap();
    assert_eq!(ask(json!({"cmd": "vm_list"}), None).unwrap().0, json!([]));
    guest.join().unwrap();

    for (bad, why) in [
        ("{", "bad request"),
        (r#"{"cmd":"boil"}"#, "boil"),
        (r#"{"cmd":"vm_remove","vm":"a","now":1}"#, "now"),
        (r#"{"cmd":"vm_add","mac":"x"}"#, "bad MAC"),
    ] {
        let e = c.call_text(bad, None).unwrap();
        assert!(e.starts_with("{\"error\"") && e.contains(why), "{bad}: {e}");
    }
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn removes_a_vm_whose_hypervisor_comes_only_once() {
    let net = Network::start(Options::default()).unwrap();
    let paths = [temp("once.sock"), temp("again.sock")];
    for (p, once) in paths.iter().zip([true, false]) {
        net.add_vm(NewVm { link: Link::Stream, path: Some(p.to_str().unwrap().into()), once, ..NewVm::default() })
            .unwrap();
    }
    for p in &paths {
        drop(UnixStream::connect(p).unwrap());
    }
    let end = Instant::now() + Duration::from_secs(5);
    while net.vms().len() == 2 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(net.vms().iter().map(|v| v.name.as_str()).collect::<Vec<_>>(), ["vm2"]);
    assert!(!paths[0].exists() && paths[1].exists());
}

#[test]
fn changed_rules_outlive_a_crash() {
    let file = temp("rules");
    let r = |l: &[&str]| l.iter().map(|r| r.parse().unwrap()).collect::<Vec<crate::Rule>>();
    // A netd with one rule and a guest with another.
    let start = |all: &[&str], web: &[&str]| {
        let net = Network::start(Options { rules: r(all), ..Options::default() }).unwrap();
        net.keep_rules(file.clone()).unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        let socket = Some(OwnedFd::from(ours));
        net.add_vm(NewVm { link: Link::Stream, socket, rules: r(web), ..NewVm::named("web") }).unwrap();
        (net, theirs)
    };
    let (net, _hypervisor) = start(&["deny host"], &[]);
    net.set_rules(None, r(&["deny all"])).unwrap();
    net.set_rules(Some("web"), r(&["allow dns", "deny all"])).unwrap();
    // The end of a network is like its crash: nobody has removed the guest.
    drop(net);
    let (net, _hypervisor) = start(&["deny host"], &[]);
    assert_eq!(net.rules(None).unwrap(), r(&["deny all"]));
    assert_eq!(net.rules(Some("web")).unwrap(), r(&["allow dns", "deny all"]));
    drop(net);
    // Who starts it with other rules means those.
    let (net, _hypervisor) = start(&["allow host"], &["deny dns"]);
    assert_eq!(net.rules(None).unwrap(), r(&["allow host"]));
    assert_eq!(net.rules(Some("web")).unwrap(), r(&["deny dns"]));
    // A guest that was removed leaves nothing for the next one of that name.
    net.set_rules(Some("web"), r(&["deny all"])).unwrap();
    net.remove_vm("web").unwrap();
    drop(net);
    let (net, _hypervisor) = start(&["allow host"], &["deny dns"]);
    assert_eq!(net.rules(Some("web")).unwrap(), r(&["deny dns"]));
    drop(net);
    std::fs::write(&file, "{").unwrap();
    assert!(Network::start(Options::default()).unwrap().keep_rules(file.clone()).is_err());
    std::fs::remove_file(&file).unwrap();
}
