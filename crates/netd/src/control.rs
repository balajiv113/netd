//! The commands that `Network` takes from elsewhere: as lines on the control
//! socket, or through `netd_call` in the same program. A request is a JSON
//! object, and the answer to it is {"ok": RESULT} or {"error": "what is wrong"}.
//!
//! Descriptors travel next to the lines, as SCM_RIGHTS.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::network::{Link, Mac, Network, NewVm, Proto, Rule};
use crate::system as os;

/// The version of what is below. Additions do not change it.
pub const PROTOCOL: u32 = 1;
const MAX_LINE: usize = 64 << 10;
const MAX_FDS: usize = 8;
const KEEP: Duration = Duration::from_secs(1);

fn a_while() -> u64 {
    10_000
}

/// `vm` is the name or address of a guest, and empty for the first.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// `Info`.
    Info {},
    /// Another connection for commands. Its descriptor comes along with the
    /// answer.
    Control {},
    /// `NewVm`; without `path`, a descriptor comes along. The result is the `Vm`.
    VmAdd {
        #[serde(default)]
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mac: Option<Mac>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ip: Option<Ipv4Addr>,
        #[serde(default)]
        link: Link,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        once: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rules: Vec<Rule>,
    },
    VmRemove {
        vm: String,
    },
    /// All `Vm`s.
    VmList {},
    /// The result is the `Forward`, with the port that `host` got.
    ForwardAdd {
        #[serde(default, skip_serializing_if = "Proto::is_tcp")]
        proto: Proto,
        host: SocketAddr,
        #[serde(default)]
        vm: String,
        port: u16,
    },
    ForwardRemove {
        #[serde(default, skip_serializing_if = "Proto::is_tcp")]
        proto: Proto,
        host: SocketAddr,
    },
    ForwardList {},
    DnsAdd {
        name: String,
        ip: IpAddr,
    },
    DnsRemove {
        name: String,
    },
    /// An object of names and addresses.
    DnsList {},
    /// Without `vm` they are for all; those of a guest go first.
    RulesSet {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vm: Option<String>,
        rules: Vec<Rule>,
    },
    RulesList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vm: Option<String>,
    },
    /// The connection's descriptor comes along with the answer.
    Dial {
        #[serde(default)]
        vm: String,
        port: u16,
        #[serde(default = "a_while")]
        timeout_ms: u64,
    },
    WaitPort {
        #[serde(default)]
        vm: String,
        port: u16,
        #[serde(default = "a_while")]
        timeout_ms: u64,
    },
}

fn value(v: impl Serialize) -> Result<(Value, Option<OwnedFd>), String> {
    Ok((serde_json::to_value(v).expect("plain data"), None))
}

/// Does what `r` asks for. `fd` belongs to the request; the result may have one.
pub fn call(net: &Network, r: Request, fd: Option<OwnedFd>) -> Result<(Value, Option<OwnedFd>), String> {
    match r {
        Request::Info {} => value(net.info()),
        Request::Control {} => {
            let (ours, theirs) = UnixStream::pair().map_err(|e| e.to_string())?;
            let net = net.clone();
            spawn(move || serve(&net, &ours)).map_err(|e| e.to_string())?;
            Ok((Value::Null, Some(theirs.into())))
        }
        Request::VmAdd { name, mac, ip, link, path, once, rules } => {
            value(net.add_vm(NewVm { name, mac, ip, link, path, once, rules, socket: fd })?)
        }
        Request::VmRemove { vm } => value(net.remove_vm(&vm)?),
        Request::VmList {} => value(net.vms()),
        Request::ForwardAdd { proto, host, vm, port } => {
            let host = net.forward(proto, host, &vm, port)?;
            value(net.forwards().into_iter().find(|f| (f.proto, f.host) == (proto, host)))
        }
        Request::ForwardRemove { proto, host } => value(net.unforward(proto, host)?),
        Request::ForwardList {} => value(net.forwards()),
        Request::DnsAdd { name, ip } => value(net.add_name(&name, ip)?),
        Request::DnsRemove { name } => value(net.remove_name(&name)?),
        Request::DnsList {} => value(net.names()),
        Request::RulesSet { vm, rules } => value(net.set_rules(vm.as_deref(), rules)?),
        Request::RulesList { vm } => value(net.rules(vm.as_deref())?),
        Request::Dial { vm, port, timeout_ms } => {
            Ok((Value::Null, Some(net.dial(&vm, port, Duration::from_millis(timeout_ms))?.into())))
        }
        Request::WaitPort { vm, port, timeout_ms } => {
            value(net.wait_port(&vm, port, Duration::from_millis(timeout_ms))?)
        }
    }
}

/// The same for a request and an answer in text. A request that has a use for
/// a descriptor takes one from `fds`.
pub fn answer(net: &Network, request: &str, fds: &mut VecDeque<OwnedFd>) -> (String, Option<OwnedFd>) {
    let res = serde_json::from_str::<Request>(request).map_err(|e| format!("bad request: {e}")).and_then(|r| {
        let fd = if matches!(r, Request::VmAdd { path: None, .. }) { fds.pop_front() } else { None };
        call(net, r, fd)
    });
    match res {
        Ok((v, fd)) => (json!({ "ok": v }).to_string(), fd),
        Err(e) => (json!({ "error": e }).to_string(), None),
    }
}

/// Takes commands on a socket of that name, which only this user can use.
pub fn listen(net: &Network, path: &str) -> io::Result<()> {
    crate::engine::remove_socket(path);
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let net = net.clone();
    spawn(move || {
        os::block_sigpipe();
        for s in l.incoming() {
            let Ok(s) = s else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let net = net.clone();
            let _ = spawn(move || serve(&net, &s));
        }
    })
}

/// Takes commands on a connection, and ends this program with it.
pub fn follow(net: &Network, s: UnixStream) -> io::Result<()> {
    let net = net.clone();
    spawn(move || {
        os::block_sigpipe();
        let _ = serve(&net, &s);
        std::process::exit(0);
    })
}

fn spawn<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> io::Result<()> {
    std::thread::Builder::new().name("netd-control".into()).spawn(f).map(drop)
}

fn serve(net: &Network, s: &UnixStream) -> io::Result<()> {
    os::no_sigpipe(s);
    let mut lines = Lines::default();
    // What the last answer brought. macOS may shut down a socket that nobody has
    // open while it is on its way, so it stays open here until the next line,
    // which may be empty, or for a while.
    let mut sent = None;
    loop {
        s.set_read_timeout(sent.as_ref().map(|_| KEEP))?;
        let line = match lines.next(s) {
            Err(e) if sent.is_some() && e.kind() == io::ErrorKind::WouldBlock => {
                sent = None;
                continue;
            }
            r => r?,
        };
        sent = None;
        let Some(line) = line else { return Ok(()) };
        if line.trim().is_empty() {
            continue;
        }
        let (mut text, fd) = answer(net, &line, &mut lines.fds);
        text.push('\n');
        os::send_with_fds(s, text.as_bytes(), fd.as_ref().map(OwnedFd::as_fd).as_slice())?;
        sent = fd;
    }
}

/// Lines, and descriptors that came with them.
#[derive(Default)]
struct Lines {
    buf: Vec<u8>,
    fds: VecDeque<OwnedFd>,
}

impl Lines {
    /// None at the end.
    fn next(&mut self, s: &UnixStream) -> io::Result<Option<String>> {
        let too_much = || io::Error::new(io::ErrorKind::InvalidData, "too much at once");
        loop {
            if let Some(n) = self.buf.iter().position(|&b| b == b'\n') {
                let line = self.buf.drain(..=n).collect::<Vec<_>>();
                return Ok(Some(String::from_utf8_lossy(&line[..n]).into_owned()));
            }
            if self.buf.len() > MAX_LINE {
                return Err(too_much());
            }
            let (mut b, mut fds) = ([0; 4096], Vec::new());
            let n = os::recv_with_fds(s.as_raw_fd(), &mut b, &mut fds)?;
            self.buf.extend(&b[..n]);
            self.fds.extend(fds);
            if self.fds.len() > MAX_FDS {
                return Err(too_much());
            }
            if n == 0 {
                return Ok(None);
            }
        }
    }
}

/// The other side of a control socket.
pub struct Client {
    s: UnixStream,
    lines: Lines,
}

impl Client {
    pub fn connect(path: &str) -> Result<Self, String> {
        let s = UnixStream::connect(path).map_err(|e| format!("{path}: {e}"))?;
        os::no_sigpipe(&s);
        Ok(Client { s, lines: Lines::default() })
    }

    /// Sends a request, with a descriptor if it needs one, which stays open here
    /// as well.
    pub fn call(&mut self, r: &Request, fd: Option<BorrowedFd<'_>>) -> Result<(Value, Option<OwnedFd>), String> {
        let answer = self.call_text(&serde_json::to_string(r).expect("plain data"), fd)?;
        let mut v: Value = serde_json::from_str(&answer).map_err(|e| format!("bad answer: {e}"))?;
        match v.get("error") {
            Some(e) => Err(e.as_str().unwrap_or("unknown error").into()),
            None => {
                let fd = self.lines.fds.pop_front();
                if fd.is_some() {
                    let _ = io::Write::write_all(&mut &self.s, b"\n"); // it is here
                }
                Ok((v["ok"].take(), fd))
            }
        }
    }

    /// The same as text; a line each.
    pub fn call_text(&mut self, request: &str, fd: Option<BorrowedFd<'_>>) -> Result<String, String> {
        let io = |e: io::Error| format!("netd's control socket: {e}");
        os::send_with_fds(&self.s, format!("{}\n", request.replace('\n', " ")).as_bytes(), fd.as_slice())
            .map_err(io)?;
        self.lines.next(&self.s).map_err(io)?.ok_or_else(|| "netd has closed its control socket".into())
    }
}
