//! Where the guests' DNS queries go: to the server that was asked for, or to a
//! small one here that answers with what the host itself knows.
//!
//! On macOS that is the system's resolver. On Linux it is what the C library
//! does: `/etc/hosts`, then the nameservers of `/etc/resolv.conf` in turn. Both
//! are read for each query, as a Wi-Fi or a VPN changes them.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::protocol::dns::{self, Outcome, Query};
use crate::system as os;

/// Queries and TCP connections at a time. More are dropped, and clients ask again.
const MAX_JOBS: usize = 64;
/// How long a nameserver has if there is another one, and the last one.
const FIRST: Duration = Duration::from_secs(2);
const LAST: Duration = Duration::from_secs(5);
/// As many as the C library asks.
const MAX_SERVERS: usize = 3;
/// How long a client may keep a TCP connection without a query.
const IDLE: Duration = Duration::from_secs(10);

pub struct Resolver {
    addr: SocketAddr,
    /// The server ends when this is closed.
    _open: Option<UnixStream>,
}

impl Resolver {
    pub fn new(fixed: Option<SocketAddr>) -> io::Result<Self> {
        match fixed {
            Some(addr) => Ok(Resolver { addr, _open: None }),
            None => Self::serve(Host {
                hosts: "/etc/hosts".into(),
                conf: "/etc/resolv.conf".into(),
                port: dns::PORT,
                #[cfg(target_os = "macos")]
                system: true,
            }),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn serve(host: Host) -> io::Result<Self> {
        let (udp, tcp) = sockets()?;
        let addr = udp.local_addr()?;
        let (open, closed) = UnixStream::pair()?;
        std::thread::Builder::new()
            .name("netd-dns".into())
            .spawn(move || run(&Arc::new(host), &Arc::new(udp), &tcp, &closed))?;
        Ok(Resolver { addr, _open: Some(open) })
    }
}

/// With the same port.
fn sockets() -> io::Result<(UdpSocket, TcpListener)> {
    let mut tries = 0;
    loop {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        match TcpListener::bind(udp.local_addr()?) {
            Ok(tcp) => {
                udp.set_nonblocking(true)?;
                tcp.set_nonblocking(true)?;
                return Ok((udp, tcp));
            }
            Err(e) if tries == 20 => return Err(e),
            Err(_) => tries += 1,
        }
    }
}

fn run(host: &Arc<Host>, udp: &Arc<UdpSocket>, tcp: &TcpListener, closed: &UnixStream) {
    // Each job has a clone of it.
    let jobs = Arc::new(());
    let start = |job: Box<dyn FnOnce() + Send>| {
        let one = jobs.clone();
        if Arc::strong_count(&jobs) <= MAX_JOBS + 1 {
            // Without a thread the query is lost, as in a network.
            _ = std::thread::Builder::new().name("netd-dns-query".into()).stack_size(256 << 10).spawn(move || {
                job();
                drop(one);
            });
        }
    };
    loop {
        let ready = os::readable(&[udp.as_raw_fd(), tcp.as_raw_fd(), closed.as_raw_fd()], None);
        if ready[2] {
            return;
        }
        if ready[0] {
            let mut b = [0; 4096];
            if let Ok((n, from)) = udp.recv_from(&mut b) {
                let (host, udp, q) = (host.clone(), udp.clone(), b[..n].to_vec());
                start(Box::new(move || {
                    if let Some(r) = host.answer(&q, false) {
                        _ = udp.send_to(&r, from);
                    }
                }));
            }
        }
        if ready[1] {
            match tcp.accept() {
                Ok((s, _)) => {
                    let host = host.clone();
                    start(Box::new(move || _ = host.serve(s)));
                }
                // Such as too many open files: it stays ready.
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

struct Host {
    hosts: PathBuf,
    conf: PathBuf,
    /// Of the nameservers.
    port: u16,
    /// Whether to ask the resolver of macOS.
    #[cfg(target_os = "macos")]
    system: bool,
}

impl Host {
    /// The queries of a TCP connection, until the client ends it.
    fn serve(&self, mut s: TcpStream) -> io::Result<()> {
        s.set_nonblocking(false)?;
        s.set_read_timeout(Some(IDLE))?;
        s.set_write_timeout(Some(IDLE))?;
        loop {
            let q = read_message(&mut s)?;
            let Some(r) = self.answer(&q, true) else { return Ok(()) };
            write_message(&mut s, &r)?;
        }
    }

    /// None for what is not a query.
    fn answer(&self, message: &[u8], tcp: bool) -> Option<Vec<u8>> {
        // Not a response, so that two servers cannot keep each other busy.
        if message.len() < 12 || message[2] & 0x80 != 0 {
            return None;
        }
        let query = Query::parse(message);
        if let Some(q) = &query {
            #[cfg(target_os = "macos")]
            if self.system
                && let Some(r) = system(q, tcp)
            {
                return Some(r);
            }
            let ips = q.host().map(|h| self.hosts(&h)).unwrap_or_default();
            if !ips.is_empty() && matches!(q.kind, dns::A | dns::AAAA) {
                return Some(q.answer(false, Outcome::Fine, &q.addresses(&ips, 5), room(q, tcp)));
            }
        }
        self.forward(message, tcp).or_else(|| Some(query?.answer(false, Outcome::Failed, &[], dns_max(tcp))))
    }

    /// The addresses that `/etc/hosts` has for a name.
    fn hosts(&self, name: &str) -> Vec<IpAddr> {
        let file = std::fs::read(&self.hosts).unwrap_or_default();
        let line = |l: &str| {
            let mut words = l.split('#').next()?.split_whitespace();
            let ip = words.next()?.parse().ok()?;
            words.any(|w| w.trim_end_matches('.').eq_ignore_ascii_case(name)).then_some(ip)
        };
        String::from_utf8_lossy(&file).lines().filter_map(line).collect()
    }

    /// Those of `/etc/resolv.conf`; without any, one on this computer.
    fn servers(&self) -> Vec<SocketAddr> {
        let conf = std::fs::read(&self.conf).unwrap_or_default();
        let server = |l: &str| {
            let mut words = l.split_whitespace();
            (words.next()? == "nameserver").then(|| address(words.next()?, self.port)).flatten()
        };
        let mut all: Vec<_> = String::from_utf8_lossy(&conf).lines().filter_map(server).take(MAX_SERVERS).collect();
        if all.is_empty() {
            all.push((Ipv4Addr::LOCALHOST, self.port).into());
        }
        all
    }

    /// The answer of the first nameserver that has one.
    fn forward(&self, q: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let servers = self.servers();
        let mut refused = None;
        for (n, server) in servers.iter().enumerate() {
            let wait = if n + 1 < servers.len() { FIRST } else { LAST };
            let r = if tcp { ask_tcp(*server, q, wait) } else { ask_udp(*server, q, wait) };
            match r {
                // Not one that failed, does not know how, or does not want to.
                Ok(r) if !matches!(r[3] & 15, 2 | 4 | 5) => return Some(r),
                Ok(r) => refused = Some(r),
                Err(_) => {}
            }
        }
        refused
    }
}

fn dns_max(tcp: bool) -> usize {
    if tcp { usize::from(u16::MAX) } else { 512 }
}

fn room(q: &Query, tcp: bool) -> usize {
    if tcp { dns_max(true) } else { q.room() }
}

/// None if macOS has no answer for a reason of its own.
#[cfg(target_os = "macos")]
fn system(q: &Query, tcp: bool) -> Option<Vec<u8>> {
    use crate::system::dns_sd::{self, Failed};
    /// Transfers of zones and the like.
    const SPECIAL: std::ops::Range<u16> = 128..dns::ANY;
    if SPECIAL.contains(&q.kind) {
        return Some(q.answer(false, Outcome::Unsupported, &[], room(q, tcp)));
    }
    let name = dns::to_text(q.name());
    // Nobody says that such a name does not exist.
    let local = name.to_ascii_lowercase().ends_with(".local.");
    let wait = if local { Duration::from_secs(3) } else { Duration::from_secs(10) };
    let (outcome, records) = match dns_sd::query(&name, q.kind, Instant::now() + wait) {
        Ok(r) => (Outcome::Fine, r),
        Err(Failed::TimedOut) if local => (Outcome::Fine, vec![]),
        Err(Failed::TimedOut) => (Outcome::Failed, vec![]),
        Err(Failed::Error) => return None,
    };
    Some(q.answer(false, outcome, &records, room(q, tcp)))
}

/// An address of `/etc/resolv.conf`, which can name an interface: `fe80::1%eth0`.
fn address(s: &str, port: u16) -> Option<SocketAddr> {
    let Some((ip, interface)) = s.split_once('%') else { return Some((s.parse::<IpAddr>().ok()?, port).into()) };
    let scope = interface.parse().ok().or_else(|| os::interface(interface))?;
    Some(std::net::SocketAddrV6::new(ip.parse::<Ipv6Addr>().ok()?, port, 0, scope).into())
}

fn ask_udp(server: SocketAddr, q: &[u8], wait: Duration) -> io::Result<Vec<u8>> {
    let any: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let s = UdpSocket::bind((any, 0))?;
    s.connect(server)?;
    s.send(q)?;
    let until = Instant::now() + wait;
    let mut b = vec![0; 65535];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        s.set_read_timeout(Some(left))?;
        let n = s.recv(&mut b)?;
        if answers(&b[..n], q) {
            b.truncate(n);
            return Ok(b);
        }
    }
}

fn ask_tcp(server: SocketAddr, q: &[u8], wait: Duration) -> io::Result<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(&server, wait)?;
    s.set_read_timeout(Some(wait))?;
    s.set_write_timeout(Some(wait))?;
    write_message(&mut s, q)?;
    let r = read_message(&mut s)?;
    if answers(&r, q) { Ok(r) } else { Err(io::ErrorKind::InvalidData.into()) }
}

fn answers(r: &[u8], q: &[u8]) -> bool {
    r.len() >= 12 && r[..2] == q[..2] && r[2] & 0x80 != 0
}

/// Over TCP a message comes after its length.
fn read_message(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len = [0; 2];
    s.read_exact(&mut len)?;
    let mut b = vec![0; u16::from_be_bytes(len).into()];
    s.read_exact(&mut b)?;
    Ok(b)
}

fn write_message(s: &mut TcpStream, m: &[u8]) -> io::Result<()> {
    let len = u16::try_from(m.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    s.write_all(&[&len.to_be_bytes(), m].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, kind: u8) -> Vec<u8> {
        let name = dns::from_text(name.as_bytes()).unwrap();
        [b"\x07\x08\x01\0\0\x01\0\0\0\0\0\0", &name[..], &[0, kind, 0, 1]].concat()
    }

    fn client(to: SocketAddr) -> UdpSocket {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.connect(to).unwrap();
        s
    }

    fn ask(s: &UdpSocket, q: &[u8]) -> Vec<u8> {
        s.send(q).unwrap();
        let mut b = [0; 2000];
        let n = s.recv(&mut b).unwrap();
        b[..n].to_vec()
    }

    /// Answers each query with `ip`, or that it failed, on a loopback address.
    fn nameserver(at: SocketAddr, ip: Option<[u8; 4]>) -> SocketAddr {
        let udp = UdpSocket::bind(at).unwrap();
        let at = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(at).unwrap();
        let reply = move |q: &[u8]| {
            let q = Query::parse(q).unwrap();
            match ip {
                Some(ip) => q.answer(false, Outcome::Fine, &q.addresses(&[ip.into()], 9), 512),
                None => q.answer(false, Outcome::Failed, &[], 512),
            }
        };
        std::thread::spawn(move || {
            let mut b = [0; 2000];
            while let Ok((n, from)) = udp.recv_from(&mut b) {
                udp.send_to(&reply(&b[..n]), from).unwrap();
            }
        });
        std::thread::spawn(move || {
            for mut s in tcp.incoming().flatten() {
                let q = read_message(&mut s).unwrap();
                write_message(&mut s, &reply(&q)).unwrap();
            }
        });
        at
    }

    #[test]
    fn answers_as_the_host_does() {
        let file = |name: &str| std::env::temp_dir().join(format!("netd-{name}-{}", std::process::id()));
        let (hosts, conf) = (file("hosts"), file("resolv"));
        std::fs::write(
            &hosts,
            "127.0.0.1 localhost\n10.1.1.1  Db.internal db # old.internal\n10.1.1.2 db.internal\nfd00::1 six\n",
        )
        .unwrap();
        std::fs::write(&conf, "").unwrap();
        // Two nameservers with one port, which only differ in the address family.
        let good = nameserver("127.0.0.1:0".parse().unwrap(), Some([9, 9, 9, 9]));
        nameserver((Ipv6Addr::LOCALHOST, good.port()).into(), None);
        let host = Host {
            hosts: hosts.clone(),
            conf: conf.clone(),
            port: good.port(),
            #[cfg(target_os = "macos")]
            system: false,
        };
        let r = Resolver::serve(host).unwrap();
        let s = client(r.addr());
        let end = |r: Vec<u8>| (r[3] & 15, r[7], r[r.len() - 4..].to_vec());

        let got = ask(&s, &query("DB.internal", 1));
        assert_eq!((got[7], end(got)), (2, (0, 2, vec![10, 1, 1, 2])));
        // It has no IPv6 address, and nobody else is asked for one.
        assert_eq!(ask(&s, &query("db", 28))[6..8], [0, 0]);
        assert_eq!(end(ask(&s, &query("six", 28))), (0, 1, vec![0, 0, 0, 1]));
        // From the one that works, wherever it is in the list.
        for list in ["", "nameserver 127.0.0.1", "# x\nsearch lan\nnameserver ::1\nnameserver 127.0.0.1\n"] {
            std::fs::write(&conf, list).unwrap();
            assert_eq!(end(ask(&s, &query("old.internal", 1))), (0, 1, vec![9, 9, 9, 9]), "{list}");
        }
        std::fs::write(&conf, "nameserver ::1").unwrap();
        assert_eq!(ask(&s, &query("old.internal", 1))[3] & 15, 2);

        std::fs::write(&conf, "nameserver ::1\nnameserver 127.0.0.1").unwrap();
        let mut t = TcpStream::connect(r.addr()).unwrap();
        for (name, ip) in [("a", [9, 9, 9, 9]), ("db", [10, 1, 1, 1])] {
            write_message(&mut t, &query(name, 1)).unwrap();
            assert_eq!(end(read_message(&mut t).unwrap()), (0, 1, ip.to_vec()));
        }
        // Not a query: no answer, and it goes on.
        let mut bad = query("db", 1);
        bad[2] |= 0x80;
        s.send(&bad).unwrap();
        s.send(b"x").unwrap();
        assert_eq!(end(ask(&s, &query("db", 1))), (0, 1, vec![10, 1, 1, 1]));

        // The port is free again when it is gone.
        let at = r.addr();
        drop((r, t));
        let gone = Instant::now();
        while UdpSocket::bind(at).is_err() {
            assert!(gone.elapsed() < Duration::from_secs(15));
            std::thread::sleep(Duration::from_millis(20));
        }
        std::fs::remove_file(hosts).unwrap();
        std::fs::remove_file(conf).unwrap();
    }

    #[test]
    fn addresses_with_an_interface() {
        assert_eq!(address("fe80::1%7", 53).unwrap().to_string(), "[fe80::1%7]:53");
        assert!(address(if cfg!(target_os = "macos") { "fe80::1%lo0" } else { "fe80::1%lo" }, 53).is_some());
        assert_eq!((address("fe80::1%none-such", 53), address("x", 53)), (None, None));
    }

    /// Without the internet: what the Mac knows by itself.
    #[cfg(target_os = "macos")]
    #[test]
    fn asks_the_mac() {
        let r = Resolver::new(None).unwrap();
        let s = client(r.addr());
        let got = ask(&s, &query("localhost", 1));
        assert_eq!((got[3] & 15, got[7], &got[got.len() - 4..]), (0, 1, &[127, 0, 0, 1][..]));
        let got = ask(&s, &query("1.0.0.127.in-addr.arpa", 12));
        assert!(got.ends_with(b"\x09localhost\0"), "{got:?}");
        assert_eq!(ask(&s, &query("localhost", 252))[3] & 15, 4);
    }
}
