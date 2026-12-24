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

mod cli;
#[cfg(all(target_os = "linux", target_env = "musl", target_endian = "little", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod clock;
pub mod control;
mod cpu;
mod network;
mod os;
mod seg;
#[cfg(target_os = "linux")]
mod vu;
mod vunet;

pub use network::{Forward, Info, Link, Mac, Network, NewVm, Options, Proto, Subnet, Subnet6, Vm};

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::exit;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;

use netd_common::proto::{self, Msg, PROTO_TCP, Request};
use netd_common::shm::NO_SLOT;
use netd_common::{relay, sock};

const USAGE: &str = "usage: netd [run] [options]
       netd COMMAND ...      control a running netd, see below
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
  --forward ADDR[/udp]=[IP:]PORT
                           forward host TCP or UDP ADDR (e.g. 127.0.0.1:8080) to guest port PORT, with
                           --vhost-user-net of the guest at IP (default: the first)
  --control PATH           for guests without an agent: take commands on Unix socket PATH, also to add guests.
                           Then there need not be any at the start
  --control-fd FD          take commands on a connection that this program was started with, and end with it
  --subnet CIDR            the guests' network (default 192.168.5.0/24): address 2 is the host, 3 the DNS server,
                           and guests begin at 15
  --subnet6 CIDR|none      their IPv6 network, of 64 bits (default fd6e:6574:6400::/64); guests get addresses
                           from router advertisements
  --leases FILE            keep the IP addresses of guests that are added with a MAC address in FILE
  --dns-name NAME=IP       answer DNS queries for NAME (repeatable)
  --host-access on|off     whether guests reach servers on the host's loopback (default on)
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
    vhost_user_net: Vec<(Link, String)>,
    /// That mode, also if there is no guest yet.
    network: bool,
    subnet: Subnet,
    subnet6: Option<Subnet6>,
    leases: Option<String>,
    names: Vec<(String, IpAddr)>,
    host_access: bool,
    dns: Option<SocketAddr>,
    guest_cid: u64,
    listen_uds: Vec<String>,
    listen_vsock: Vec<u32>,
    guest: Option<GuestPath>,
    guest_port: u32,
    forwards: Vec<ForwardSpec>,
    control: Option<String>,
    control_fd: Option<i32>,
    aliases: Vec<IpAddr>,
    vsock_buf: u64,
    busy_poll_us: u64,
}

fn die(m: &str) -> ! {
    eprintln!("netd: {m}\n{USAGE}");
    exit(2)
}

fn parse<T: std::str::FromStr>(v: &str, what: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("bad {what}: {v}"))
}

/// Host address, guest, and its port.
type ForwardSpec = ((Proto, SocketAddr), Option<Ipv4Addr>, u16);

fn parse_forward(v: &str) -> Result<ForwardSpec, String> {
    let (h, g) = v.split_once('=').ok_or("a forward is ADDR[/udp]=[IP:]PORT")?;
    let (ip, port) = match g.split_once(':') {
        Some((ip, port)) => (Some(parse(ip, "guest address")?), port),
        None => (None, g),
    };
    Ok((network::host_port(h)?, ip, parse(port, "forward port")?))
}

/// With `library`, there is only the mode without an agent.
fn parse_args(mut args: impl Iterator<Item = String>, library: bool) -> Result<Config, String> {
    let mut c = Config {
        vhost_user: None,
        vhost_user_net: vec![],
        network: library,
        subnet: Subnet::default(),
        subnet6: Some(Subnet6::default()),
        leases: None,
        names: vec![],
        host_access: true,
        dns: None,
        guest_cid: 3,
        listen_uds: vec![],
        listen_vsock: vec![],
        guest: None,
        guest_port: 1025,
        forwards: vec![],
        control: None,
        control_fd: None,
        aliases: vec![],
        vsock_buf: 4 << 20,
        busy_poll_us: 50,
    };
    while let Some(a) = args.next() {
        let v = args.next().ok_or_else(|| format!("{a} needs a value"))?;
        match a.as_str() {
            "--vhost-user" => c.vhost_user = Some(v),
            "--vhost-user-net" => c.vhost_user_net.push((Link::VhostUser, v)),
            "--net-stream" => c.vhost_user_net.push((Link::Stream, v)),
            // Elsewhere the end of such a peer goes unnoticed.
            "--net-dgram" if !cfg!(target_os = "macos") => return Err("--net-dgram is only supported on macOS".into()),
            "--net-vz" if !cfg!(target_os = "macos") => return Err("--net-vz is only supported on macOS".into()),
            "--net-vz" => c.vhost_user_net.push((Link::Vz, v)),
            "--net-dgram" => c.vhost_user_net.push((Link::Dgram, v)),
            "--dns" => c.dns = Some(parse(&v, "DNS server")?),
            "--guest-cid" => c.guest_cid = parse(&v, "cid")?,
            "--listen-uds" => c.listen_uds.push(v),
            "--listen-vsock" => c.listen_vsock.push(parse(&v, "port")?),
            "--guest-uds" => c.guest = Some(GuestPath::Uds(v)),
            "--guest-vsock" => c.guest = Some(GuestPath::Vsock(parse(&v, "cid")?)),
            "--guest-port" => c.guest_port = parse(&v, "port")?,
            "--forward" => c.forwards.push(parse_forward(&v)?),
            "--control" => c.control = Some(v),
            "--control-fd" if library => return Err("--control-fd is for the netd program".into()),
            "--control-fd" => c.control_fd = Some(parse(&v, "descriptor")?),
            "--subnet" => {
                c.subnet = v.parse()?;
                c.network = true;
            }
            "--subnet6" => {
                c.subnet6 = if v == "none" { None } else { Some(v.parse()?) };
                c.network = true;
            }
            "--leases" => c.leases = Some(v),
            "--dns-name" => {
                let (name, ip) = v.split_once('=').ok_or("--dns-name is NAME=IP")?;
                c.names.push((name.into(), parse(ip, "address")?));
            }
            "--host-access" => c.host_access = match v.as_str() {
                "on" => true,
                "off" => false,
                _ => return Err(format!("--host-access is on or off, not {v}")),
            },
            "--host-alias" => c.aliases.push(parse(&v, "alias")?),
            "--vsock-buf" => c.vsock_buf = parse(&v, "size")?,
            "--busy-poll-us" => c.busy_poll_us = parse(&v, "microseconds")?,
            _ => return Err(format!("unknown option {a}")),
        }
    }
    c.network |= !c.vhost_user_net.is_empty() || c.control.is_some() || c.control_fd.is_some();
    if !c.network && (c.leases.is_some() || !c.names.is_empty() || !c.host_access) {
        return Err("--leases, --dns-name and --host-access need --control, --vhost-user-net or --net-*".into());
    }
    if !c.network && c.forwards.iter().any(|f| f.0.0 == Proto::Udp) {
        return Err("UDP forwards need --control, --vhost-user-net or --net-*".into());
    }
    if c.aliases.is_empty() && !c.network {
        c.aliases = vec![IpAddr::V4(Ipv4Addr::new(192, 168, 5, 2)), IpAddr::V6("fd00:5::2".parse().unwrap())];
    }
    if c.vhost_user.is_some() && c.network {
        return Err("--vhost-user and --vhost-user-net are separate modes".into());
    }
    if c.vhost_user.is_some() || c.network {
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

fn fail(m: String) -> ! {
    eprintln!("netd: {m}");
    exit(1)
}

/// Starts the network of the agentless mode.
fn network(cfg: &Config) -> Result<Network, String> {
    let net = Network::start(Options {
        subnet: cfg.subnet,
        subnet6: cfg.subnet6,
        resolver: cfg.dns,
        aliases: cfg.aliases.clone(),
        host_access: cfg.host_access,
        leases: cfg.leases.clone().map(Into::into),
        busy_poll: std::time::Duration::from_micros(cfg.busy_poll_us),
    })?;
    if let (false, Some(flags)) = (cfg.vhost_user_net.is_empty(), cpu::qemu_flags()) {
        eprintln!("netd: this processor needs QEMU with -cpu host{flags} for fast uploads");
    }
    for (link, path) in &cfg.vhost_user_net {
        net.add_vm(NewVm { link: *link, path: Some(path.clone()), ..NewVm::default() })?;
    }
    for (name, ip) in &cfg.names {
        net.add_name(name, *ip)?;
    }
    for &((proto, host), guest, port) in &cfg.forwards {
        net.forward(proto, host, &guest.map(|ip| ip.to_string()).unwrap_or_default(), port)?;
    }
    if let Some(path) = &cfg.control {
        control::listen(&net, path).map_err(|e| format!("--control {path}: {e}"))?;
    }
    Ok(net)
}

/// The options of `netd_start`.
fn parse_lines(options: &str) -> Result<Config, String> {
    let mut args = vec![];
    for l in options.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (k, v) = l.split_once(' ').ok_or_else(|| format!("{l} needs a value"))?;
        args.extend([k.to_string(), v.trim_start().to_string()]);
    }
    parse_args(args.into_iter(), true)
}

/// The network of `netd_start`.
static STARTED: Mutex<Option<Network>> = Mutex::new(None);

fn started() -> Result<Network, String> {
    STARTED.lock().unwrap().clone().ok_or_else(|| "netd is not running".into())
}

fn start(options: &str) -> Result<(), String> {
    let mut started = STARTED.lock().unwrap();
    if started.is_some() {
        return Err("netd runs already".into());
    }
    let cfg = parse_lines(options)?;
    vunet::EMBEDDED.store(true, Ordering::SeqCst);
    *started = Some(network(&cfg)?);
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
        Err(e) => c_string(&e),
    }
}

fn c_string(s: &str) -> *mut libc::c_char {
    CString::new(s.replace('\0', " ")).unwrap().into_raw()
}

/// See include/netd.h.
///
/// # Safety
/// `request` must be a C string, `fd` negative or a descriptor that is given
/// away, and `result_fd` null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_call(request: *const libc::c_char, fd: libc::c_int, result_fd: *mut libc::c_int) -> *mut libc::c_char {
    let mut fds = VecDeque::new();
    if fd >= 0 {
        // SAFETY: the caller gives it away.
        fds.push_back(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    let request = unsafe { CStr::from_ptr(request) }.to_string_lossy();
    let (text, fd) = match started() {
        Ok(net) => control::answer(&net, &request, &mut fds),
        Err(e) => (serde_json::json!({ "error": e }).to_string(), None),
    };
    if !result_fd.is_null() {
        unsafe { *result_fd = fd.map_or(-1, IntoRawFd::into_raw_fd) };
    }
    c_string(&text)
}

/// See include/netd.h.
///
/// # Safety
/// `answer` must be null or come from another function here, once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn netd_free(answer: *mut libc::c_char) {
    if !answer.is_null() {
        drop(unsafe { CString::from_raw(answer) });
    }
}

fn forward(spec: &str) -> Result<(), String> {
    let ((proto, host), ip, port) = parse_forward(spec)?;
    started()?.forward(proto, host, &ip.map(|ip| ip.to_string()).unwrap_or_default(), port).map(drop)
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
    let addr = unsafe { CStr::from_ptr(addr) }.to_string_lossy();
    answer(network::host_port(&addr).and_then(|(proto, a)| started()?.unforward(proto, a)))
}

#[cfg(target_os = "linux")]
fn bind_forward(addr: SocketAddr, gport: u16) -> Result<(TcpListener, u16), String> {
    let l = TcpListener::bind(addr).map_err(|e| format!("forward bind {addr}: {e}"))?;
    l.set_nonblocking(true).expect("nonblocking listener");
    eprintln!("netd: forwarding {addr} -> guest port {gport}");
    Ok((l, gport))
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
            forwards: cfg.forwards.iter().map(|f| bind_forward(f.0.1, f.2).unwrap_or_else(|e| fail(e))).collect(),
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
    let given: Vec<_> = std::env::args().skip(1).collect();
    cli::try_run(&given);
    if args.peek().is_some_and(|a| a == "run") {
        args.next();
    }
    if given.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}\n\n{}", cli::USAGE);
        return;
    }
    let cfg = Arc::new(parse_args(args, false).unwrap_or_else(|e| die(&e)));
    if let Some(path) = &cfg.vhost_user {
        #[cfg(target_os = "linux")]
        run_vhost_user(path, &cfg);
        #[cfg(not(target_os = "linux"))]
        die(&format!("--vhost-user {path} is only supported on Linux"));
    }
    if cfg.network {
        os::block_sigpipe();
        // Before anything else can get that number.
        let control = cfg.control_fd.map(|fd| os::inherited_socket(fd).unwrap_or_else(|e| fail(format!("--control-fd {fd}: {e}"))));
        let net = network(&cfg).unwrap_or_else(|e| fail(e));
        if let Some(s) = control {
            control::follow(&net, s).unwrap_or_else(|e| fail(e.to_string()));
        }
        loop {
            thread::park();
        }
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
    for &((_, addr), _, gport) in &cfg.forwards {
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
        // Guests can come later.
        assert!(parse_lines("").is_ok_and(|c| c.network));
        let c = parse_lines("--net-stream /tmp/with space/a.sock\n\n  --forward 127.0.0.1:0=80\n").ok().unwrap();
        assert_eq!((c.vhost_user_net[0].1.as_str(), c.forwards.len()), ("/tmp/with space/a.sock", 1));
        for (bad, why) in [
            ("--net-stream", "--net-stream needs a value"),
            ("--net-stream /a\n--bad x", "unknown option --bad"),
            ("--net-stream /a\n--forward x=1", "bad address of the host: x"),
            ("--listen-uds /a", "cannot be combined"),
            ("--subnet 10.0.0.1/8", "does not begin there"),
            ("--host-access no", "on or off"),
        ] {
            let e = parse_lines(bad).err().unwrap();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
