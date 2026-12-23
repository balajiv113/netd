//! netd (Linux prototype): socket-offload network daemon.
//!
//! Guest connections arrive over vsock (either through vhost-device-vsock's
//! hybrid Unix socket or the kernel vhost-vsock device), carry an offload
//! request header and are turned into real host TCP connections. Host port
//! forwards go the opposite way.
//!
//! With `--vhost-user` netd is itself the guest's vhost-user-vsock device and
//! moves payload directly between guest memory and host sockets (see `vu`).
//!
//! With `--vhost-user-net` netd is the guest's network card instead and ends
//! its TCP connections itself, which needs no agent in the guest (see `vunet`).

mod os;
mod seg;
#[cfg(target_os = "linux")]
mod vu;
mod vunet;

use std::convert::Infallible;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::exit;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use netd_common::proto::{self, Msg, PROTO_TCP, Request};
use netd_common::shm::NO_SLOT;
use netd_common::{relay, sock};

const USAGE: &str = "usage: netd [options]
  --vhost-user PATH        be the guest's vhost-user-vsock device on socket PATH (fastest;
                           QEMU: -chardev socket,path=PATH -device vhost-user-vsock-pci)
  --vhost-user-net PATH    be the guest's vhost-user-net device on socket PATH; needs no guest agent
                           (QEMU: -chardev socket,id=c0,path=PATH -netdev vhost-user,id=n0,chardev=c0,queues=N
                           -device virtio-net-pci,netdev=n0,mac=...,rx_queue_size=1024,tx_queue_size=1024,
                           mq=on,vectors=2N+2); up to 8 queue pairs, or one without these.
                           Repeat it for more guests: they get 192.168.5.15, .16, ... over DHCP and
                           reach each other directly; every guest needs its own MAC address
  --net-stream PATH        same for hypervisors that send frames over a Unix stream socket, on any system
                           (QEMU: -netdev stream,id=n0,addr.type=unix,addr.path=PATH; Lima: socket: PATH)
  --net-dgram PATH         same over a Unix datagram socket, for Apple's Virtualization framework
                           (vfkit: --device virtio-net,unixSocketPath=PATH); macOS only
  --net-vz PATH            same for programs with hooks/vz, which share the guest's memory; faster; macOS 27 only
  --run PATH -- COMMAND... start COMMAND, a hypervisor, connected to the --net-stream or --net-dgram socket PATH
                           of a running netd, through a file descriptor that replaces {fd} in its arguments.
                           Five times faster uploads from QEMU on macOS than if it connects itself
                           (QEMU: -netdev dgram,id=n0,local.type=fd,local.str={fd}
                           or -netdev stream,id=n0,addr.type=fd,addr.str={fd})
  --dns ADDR:PORT          with --vhost-user-net: where guest DNS queries go (default: first
                           nameserver in /etc/resolv.conf)
  --guest-cid CID          guest CID for --vhost-user (default 3)
  --listen-uds PATH        accept guest connections on a Unix socket (vhost-device-vsock: <uds-path>_<port>)
  --listen-vsock PORT      accept guest connections on AF_VSOCK (kernel vhost-vsock)
  --guest-uds PATH         reach the guest agent through vhost-device-vsock's <uds-path>
  --guest-vsock CID        reach the guest agent through AF_VSOCK
  --guest-port PORT        vsock port of the guest agent's inbound listener (default 1025)
  --forward ADDR=[IP:]PORT forward host TCP ADDR (e.g. 127.0.0.1:8080) to guest port PORT, with
                           --vhost-user-net of the guest at IP (default: the first)
  --control PATH           with --vhost-user-net and --net-*: take commands on Unix socket PATH, one per line:
                           `forward ADDR=[IP:]PORT` as above, and `unforward ADDR`, which leaves connections
                           alone. The answer to each is OK, or error: and what is wrong
  --host-alias IP          guest-visible address that maps to host loopback (repeatable;
                           default 192.168.5.2 and fd00:5::2)
  --vsock-buf BYTES        vsock credit window for AF_VSOCK sockets (default 4194304)
  --busy-poll-us US        with --vhost-user[-net]: keep polling active connections this long
                           before sleeping (default 50, 0 = event driven only)";

enum GuestPath {
    Uds(String),
    Vsock(u32),
}

struct Config {
    vhost_user: Option<String>,
    /// Guests of the agentless mode.
    vhost_user_net: Vec<(vunet::Attach, String)>,
    dns: Option<SocketAddr>,
    guest_cid: u64,
    listen_uds: Vec<String>,
    listen_vsock: Vec<u32>,
    guest: Option<GuestPath>,
    guest_port: u32,
    forwards: Vec<ForwardSpec>,
    control: Option<String>,
    aliases: Vec<IpAddr>,
    vsock_buf: u64,
    busy_poll_us: u64,
}

/// Address of the first --vhost-user-net guest; the others follow it.
const FIRST_GUEST: Ipv4Addr = Ipv4Addr::new(192, 168, 5, 15);

fn guest_index(ip: Ipv4Addr) -> usize {
    u32::from(ip).wrapping_sub(u32::from(FIRST_GUEST)) as usize
}

fn die(m: &str) -> ! {
    eprintln!("netd: {m}\n{USAGE}");
    exit(2)
}

fn parse<T: std::str::FromStr>(v: &str, what: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("bad {what}: {v}"))
}

/// Host address, guest, and its port.
type ForwardSpec = (SocketAddr, Option<Ipv4Addr>, u16);

fn parse_forward(v: &str) -> Result<ForwardSpec, String> {
    let (h, g) = v.split_once('=').ok_or("a forward is ADDR=[IP:]PORT")?;
    let (ip, port) = match g.split_once(':') {
        Some((ip, port)) => (Some(parse(ip, "guest address")?), port),
        None => (None, g),
    };
    Ok((parse(h, "forward address")?, ip, parse(port, "forward port")?))
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<Config, String> {
    let mut c = Config {
        vhost_user: None,
        vhost_user_net: vec![],
        dns: None,
        guest_cid: 3,
        listen_uds: vec![],
        listen_vsock: vec![],
        guest: None,
        guest_port: 1025,
        forwards: vec![],
        control: None,
        aliases: vec![],
        vsock_buf: 4 << 20,
        busy_poll_us: 50,
    };
    while let Some(a) = args.next() {
        let v = args.next().ok_or_else(|| format!("{a} needs a value"))?;
        match a.as_str() {
            "--vhost-user" => c.vhost_user = Some(v),
            "--vhost-user-net" => c.vhost_user_net.push((vunet::Attach::Vhost, v)),
            "--net-stream" => c.vhost_user_net.push((vunet::Attach::Stream, v)),
            // Elsewhere the end of such a peer goes unnoticed.
            "--net-dgram" if !cfg!(target_os = "macos") => return Err("--net-dgram is only supported on macOS".into()),
            "--net-vz" if !cfg!(target_os = "macos") => return Err("--net-vz is only supported on macOS".into()),
            "--net-vz" => c.vhost_user_net.push((vunet::Attach::Vz, v)),
            "--net-dgram" => c.vhost_user_net.push((vunet::Attach::Dgram, v)),
            "--dns" => c.dns = Some(parse(&v, "DNS server")?),
            "--guest-cid" => c.guest_cid = parse(&v, "cid")?,
            "--listen-uds" => c.listen_uds.push(v),
            "--listen-vsock" => c.listen_vsock.push(parse(&v, "port")?),
            "--guest-uds" => c.guest = Some(GuestPath::Uds(v)),
            "--guest-vsock" => c.guest = Some(GuestPath::Vsock(parse(&v, "cid")?)),
            "--guest-port" => c.guest_port = parse(&v, "port")?,
            "--forward" => c.forwards.push(parse_forward(&v)?),
            "--control" => c.control = Some(v),
            "--host-alias" => c.aliases.push(parse(&v, "alias")?),
            "--vsock-buf" => c.vsock_buf = parse(&v, "size")?,
            "--busy-poll-us" => c.busy_poll_us = parse(&v, "microseconds")?,
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if c.aliases.is_empty() {
        c.aliases = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 5, 2)), IpAddr::V6("fd00:5::2".parse().unwrap())];
    }
    if c.vhost_user.is_some() && !c.vhost_user_net.is_empty() {
        return Err("--vhost-user and --vhost-user-net are separate modes".into());
    }
    if c.vhost_user_net.len() > 200 {
        return Err("too many --vhost-user-net guests".into());
    }
    if let Some((_, Some(ip), _)) = c.forwards.iter().find(|f| f.1.is_some_and(|ip| guest_index(ip) >= c.vhost_user_net.len())) {
        return Err(format!("--forward: no guest at {ip}"));
    }
    if c.control.is_some() && c.vhost_user_net.is_empty() {
        return Err("--control needs --vhost-user-net or --net-*".into());
    }
    if c.vhost_user.is_some() || !c.vhost_user_net.is_empty() {
        if !c.listen_uds.is_empty() || !c.listen_vsock.is_empty() || c.guest.is_some() {
            return Err("--vhost-user[-net] cannot be combined with --listen-*/--guest-uds/--guest-vsock".into());
        }
        return Ok(c);
    }
    if c.listen_uds.is_empty() && c.listen_vsock.is_empty() && c.forwards.is_empty() {
        return Err("nothing to do".into());
    }
    if !c.forwards.is_empty() && c.guest.is_none() {
        return Err("--forward needs --guest-uds or --guest-vsock".into());
    }
    Ok(c)
}

pub(crate) fn map_dst(aliases: &[IpAddr], dst: SocketAddr) -> SocketAddr {
    if aliases.contains(&dst.ip()) {
        let lo = match dst.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        return SocketAddr::new(lo, dst.port());
    }
    dst
}

/// Serve one guest-initiated connection: read the request, connect, relay.
fn serve_outbound(conn: OwnedFd, aliases: &[IpAddr]) -> io::Result<()> {
    let mut f = File::from(conn);
    // Shared-memory rings need guest memory access, which only the
    // vhost-user mode has; payload always goes over the stream here.
    let req = match Msg::read_from(&mut f)? {
        Msg::Connect(r) if r.proto == PROTO_TCP => r,
        _ => return proto::write_error(&mut f, libc::EPROTONOSUPPORT),
    };
    let tcp = match TcpStream::connect(map_dst(aliases, req.dst)) {
        Ok(t) => t,
        Err(e) => return proto::write_error(&mut f, e.raw_os_error().unwrap_or(libc::ECONNREFUSED)),
    };
    tcp.set_nodelay(true)?;
    proto::write_status(&mut f, 0, NO_SLOT)?;
    relay::relay(f.into(), tcp.into());
    Ok(())
}

fn connect_guest(g: &GuestPath, port: u32, vsock_buf: u64) -> io::Result<OwnedFd> {
    match g {
        GuestPath::Vsock(cid) => sock::vsock_connect(*cid, port, Some(vsock_buf)),
        GuestPath::Uds(path) => {
            // vhost-device-vsock hybrid protocol: "CONNECT <port>\n" -> "OK <host_port>\n"
            let mut s = UnixStream::connect(path)?;
            s.write_all(format!("CONNECT {port}\n").as_bytes())?;
            let mut line = Vec::new();
            let mut b = [0u8; 1];
            while b[0] != b'\n' {
                if s.read(&mut b)? == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "guest closed during CONNECT"));
                }
                line.push(b[0]);
            }
            if !line.starts_with(b"OK") {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "guest refused CONNECT"));
            }
            Ok(s.into())
        }
    }
}

/// Serve one host-side forwarded connection into the guest.
fn serve_forward(tcp: TcpStream, cfg: &Config, guest_port: u16) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    let g = cfg.guest.as_ref().expect("checked in parse_args");
    let mut f = File::from(connect_guest(g, cfg.guest_port, cfg.vsock_buf)?);
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), guest_port);
    f.write_all(&Request::tcp(dst, NO_SLOT).encode())?;
    match proto::read_status(&mut f)? {
        (0, NO_SLOT) => {}
        (0, _) => return Err(io::Error::new(io::ErrorKind::InvalidData, "guest picked a shared-memory slot")),
        (e, _) => return Err(io::Error::from_raw_os_error(e)),
    }
    relay::relay(f.into(), tcp.into());
    Ok(())
}

fn spawn_acceptor(name: String, listener: OwnedFd, aliases: Arc<Vec<IpAddr>>, vsock_buf: Option<u64>) {
    thread::spawn(move || {
        loop {
            match sock::accept(listener.as_raw_fd()) {
                Ok(c) => {
                    if let Some(b) = vsock_buf {
                        let _ = sock::set_vsock_buffer(c.as_raw_fd(), b);
                    }
                    let aliases = aliases.clone();
                    thread::spawn(move || {
                        if let Err(e) = serve_outbound(c, &aliases) {
                            eprintln!("netd: outbound: {e}");
                        }
                    });
                }
                Err(e) => eprintln!("netd: accept on {name}: {e}"),
            }
        }
    });
}

fn bind_forwards(cfg: &Config, guest: usize) -> Result<Vec<(TcpListener, u16)>, String> {
    cfg.forwards
        .iter()
        .filter(|f| f.1.map_or(0, guest_index) == guest)
        .map(|&(addr, _, gport)| Ok((bind_forward(addr, gport)?, gport)))
        .collect()
}

fn bind_forward(addr: SocketAddr, gport: u16) -> Result<TcpListener, String> {
    let l = TcpListener::bind(addr).map_err(|e| format!("forward bind {addr}: {e}"))?;
    l.set_nonblocking(true).expect("nonblocking listener");
    eprintln!("netd: forwarding {addr} -> guest port {gport}");
    Ok(l)
}

/// Those of each guest, once they are served.
static FORWARDS: OnceLock<Vec<Arc<vunet::Forwards>>> = OnceLock::new();

fn forward(spec: &str) -> Result<(), String> {
    let (addr, ip, gport) = parse_forward(spec)?;
    let guests = FORWARDS.get().ok_or("netd is not running")?;
    let guest = guests.get(ip.map_or(0, guest_index)).ok_or_else(|| format!("no guest at {}", ip.unwrap()))?;
    guest.add(bind_forward(addr, gport)?, gport).map_err(|e| format!("forward {addr}: {e}"))
}

fn unforward(addr: &str) -> Result<(), String> {
    let addr = parse(addr, "forward address")?;
    let guests = FORWARDS.get().ok_or("netd is not running")?;
    if guests.iter().any(|g| g.remove(addr)) { Ok(()) } else { Err(format!("{addr} is not forwarded")) }
}

/// Serves `--control`.
fn control(l: UnixListener) {
    os::block_sigpipe();
    for s in l.incoming() {
        let Ok(s) = s else {
            thread::sleep(std::time::Duration::from_millis(100));
            continue;
        };
        os::no_sigpipe(&s);
        let _ = thread::Builder::new().name("netd-control".into()).spawn(move || -> io::Result<()> {
            for line in BufReader::new(&s).lines() {
                let line = line?;
                let res = match line.trim().split_once(' ') {
                    Some(("forward", v)) => forward(v.trim()),
                    Some(("unforward", v)) => unforward(v.trim()),
                    _ => Err(format!("unknown command {line:?}")),
                };
                let answer = res.map_or_else(|e| format!("error: {}\n", e.replace('\n', " ")), |()| "OK\n".into());
                (&s).write_all(answer.as_bytes())?;
            }
            Ok(())
        });
    }
}

fn fail(m: String) -> ! {
    eprintln!("netd: {m}");
    exit(1)
}

/// Binds the port forwards; the result serves the guests.
fn vhost_user_net(cfg: &Config) -> Result<impl FnOnce() -> Infallible + Send + 'static, String> {
    let guests = cfg
        .vhost_user_net
        .iter()
        .enumerate()
        .map(|(i, (attach, socket))| {
            Ok(vunet::Guest {
                attach: *attach,
                socket: socket.clone(),
                ip: Ipv4Addr::from(u32::from(FIRST_GUEST) + i as u32),
                forwards: {
                    let all = vunet::Forwards::default();
                    for (l, port) in bind_forwards(cfg, i)? {
                        all.add(l, port).map_err(|e| format!("forward: {e}"))?;
                    }
                    Arc::new(all)
                },
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let commands = match &cfg.control {
        Some(path) => {
            let _ = std::fs::remove_file(path);
            Some(UnixListener::bind(path).map_err(|e| format!("--control {path}: {e}"))?)
        }
        None => None,
    };
    let cfg = vunet::Config {
        gateway: Ipv4Addr::new(192, 168, 5, 2),
        dns: Ipv4Addr::new(192, 168, 5, 3),
        resolver: cfg.dns.unwrap_or_else(vunet::host_resolver),
        aliases: cfg.aliases.clone(),
        busy_poll: std::time::Duration::from_micros(cfg.busy_poll_us),
    };
    let _ = FORWARDS.set(guests.iter().map(|g| g.forwards.clone()).collect());
    if let Some(l) = commands {
        thread::Builder::new().name("netd-control".into()).spawn(move || control(l)).map_err(|e| format!("starting a thread: {e}"))?;
    }
    Ok(move || vunet::serve(guests, cfg))
}

/// The options of `netd_start`.
fn parse_lines(options: &str) -> Result<Config, String> {
    let mut args = vec![];
    for l in options.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = l.split_once(' ').ok_or_else(|| format!("{l} needs a value"))?;
        args.extend([k.to_string(), v.trim_start().to_string()]);
    }
    let c = parse_args(args.into_iter())?;
    if c.vhost_user_net.is_empty() { Err("no guest that netd can serve inside another program".into()) } else { Ok(c) }
}

fn start(options: &str) -> Result<(), String> {
    static STARTED: Mutex<bool> = Mutex::new(false);
    let mut started = STARTED.lock().unwrap();
    if *started {
        return Err("netd runs already".into());
    }
    let serve = vhost_user_net(&parse_lines(options)?)?;
    vunet::EMBEDDED.store(true, Ordering::SeqCst);
    let main = thread::Builder::new().name("netd".into()).spawn(move || {
        // All other threads inherit it.
        os::block_sigpipe();
        serve()
    });
    main.map_err(|e| format!("starting a thread: {e}"))?;
    *started = true;
    Ok(())
}

/// See include/netd.h.
///
/// # Safety
/// `options` must be a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_start(options: *const libc::c_char) -> *const libc::c_char {
    let options = unsafe { CStr::from_ptr(options) }.to_string_lossy();
    answer(start(&options))
}

fn answer(res: Result<(), String>) -> *const libc::c_char {
    match res {
        Ok(()) => std::ptr::null(),
        Err(e) => CString::new(e.replace('\0', " ")).unwrap().into_raw(),
    }
}

/// See include/netd.h.
///
/// # Safety
/// `spec` must be a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_forward(spec: *const libc::c_char) -> *const libc::c_char {
    answer(forward(&unsafe { CStr::from_ptr(spec) }.to_string_lossy()))
}

/// See include/netd.h.
///
/// # Safety
/// `addr` must be a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_unforward(addr: *const libc::c_char) -> *const libc::c_char {
    answer(unforward(&unsafe { CStr::from_ptr(addr) }.to_string_lossy()))
}

#[cfg(target_os = "linux")]
fn run_vhost_user(path: &str, cfg: &Config) -> ! {
    vu::serve(
        path,
        vu::Config {
            cid: cfg.guest_cid,
            aliases: cfg.aliases.clone(),
            listen_port: 1024,
            guest_port: cfg.guest_port,
            forwards: bind_forwards(cfg, 0).unwrap_or_else(|e| fail(e)),
            busy_poll: std::time::Duration::from_micros(cfg.busy_poll_us),
        },
    )
}

/// `netd --run PATH -- COMMAND...`
fn run(mut args: impl Iterator<Item = String>) -> ! {
    let (path, dashes, cmd) = (args.next(), args.next(), args.collect::<Vec<_>>());
    match path {
        Some(path) if dashes.as_deref() == Some("--") && !cmd.is_empty() => fail(vunet::run(&path, &cmd).to_string()),
        _ => die("--run wants PATH -- COMMAND"),
    }
}

/// The netd program.
pub fn main() {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().is_some_and(|a| a == "--run") {
        run(args.skip(1))
    }
    if std::env::args().skip(1).any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return;
    }
    let cfg = Arc::new(parse_args(args).unwrap_or_else(|e| die(&e)));
    if let Some(path) = &cfg.vhost_user {
        #[cfg(target_os = "linux")]
        run_vhost_user(path, &cfg);
        #[cfg(not(target_os = "linux"))]
        die(&format!("--vhost-user {path} is only supported on Linux"));
    }
    if !cfg.vhost_user_net.is_empty() {
        vhost_user_net(&cfg).unwrap_or_else(|e| fail(e))();
    }
    let aliases = Arc::new(cfg.aliases.clone());

    for path in &cfg.listen_uds {
        let _ = std::fs::remove_file(path);
        let l = UnixListener::bind(path).unwrap_or_else(|e| {
            eprintln!("netd: bind {path}: {e}");
            exit(1)
        });
        eprintln!("netd: listening for guest connections on {path}");
        spawn_acceptor(path.clone(), l.into(), aliases.clone(), None);
    }
    for &port in &cfg.listen_vsock {
        let l = sock::vsock_listen(port).unwrap_or_else(|e| {
            eprintln!("netd: vsock listen {port}: {e}");
            exit(1)
        });
        eprintln!("netd: listening for guest connections on vsock port {port}");
        spawn_acceptor(format!("vsock:{port}"), l, aliases.clone(), Some(cfg.vsock_buf));
    }
    for &(addr, _, gport) in &cfg.forwards {
        let l = TcpListener::bind(addr).unwrap_or_else(|e| {
            eprintln!("netd: forward bind {addr}: {e}");
            exit(1)
        });
        eprintln!("netd: forwarding {addr} -> guest port {gport}");
        let cfg = cfg.clone();
        thread::spawn(move || {
            for c in l.incoming() {
                match c {
                    Ok(t) => {
                        let cfg = cfg.clone();
                        thread::spawn(move || {
                            if let Err(e) = serve_forward(t, &cfg, gport) {
                                eprintln!("netd: forward: {e}");
                            }
                        });
                    }
                    Err(e) => eprintln!("netd: forward accept: {e}"),
                }
            }
        });
    }
    loop {
        thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alias_maps_to_loopback() {
        let aliases = vec!["192.168.5.2".parse().unwrap(), "fd00:5::2".parse().unwrap()];
        assert_eq!(map_dst(&aliases, "192.168.5.2:80".parse().unwrap()), "127.0.0.1:80".parse().unwrap());
        assert_eq!(map_dst(&aliases, "[fd00:5::2]:80".parse().unwrap()), "[::1]:80".parse().unwrap());
        assert_eq!(map_dst(&aliases, "1.1.1.1:53".parse().unwrap()), "1.1.1.1:53".parse().unwrap());
    }

    #[test]
    fn options_of_a_library_are_lines() {
        let c = parse_lines("--net-stream /tmp/with space/a.sock\n\n  --forward 127.0.0.1:0=80\n").ok().unwrap();
        assert_eq!((c.vhost_user_net[0].1.as_str(), c.forwards.len()), ("/tmp/with space/a.sock", 1));
        for (bad, why) in [
            ("", "nothing to do"),
            ("--net-stream", "--net-stream needs a value"),
            ("--net-stream /a\n--bad x", "unknown option --bad"),
            ("--net-stream /a\n--forward x=1", "bad forward address: x"),
            ("--listen-uds /a", "no guest"),
        ] {
            let e = parse_lines(bad).err().unwrap();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
