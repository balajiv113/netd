//! The commands that `Network` takes from elsewhere: as lines on the control
//! socket, or through `netd_call` in the same program. A request is a JSON
//! object, and the answer to it is {"ok": RESULT} or {"error": "what is wrong"}.
//!
//! Descriptors travel next to the lines, as SCM_RIGHTS.

use std::collections::VecDeque;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::network::{Link, Mac, Network, NewVm};
use crate::os;

/// The version of what is below. Additions do not change it.
pub const PROTOCOL: u32 = 1;
const MAX_LINE: usize = 64 << 10;
const MAX_FDS: usize = 8;

fn a_while() -> u64 {
    10_000
}

/// `vm` is the name or address of a guest, and empty for the first.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// `Info`.
    Info {},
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
    },
    VmRemove { vm: String },
    /// All `Vm`s.
    VmList {},
    /// The result is the `Forward`, with the port that `host` got.
    ForwardAdd {
        host: SocketAddr,
        #[serde(default)]
        vm: String,
        port: u16,
    },
    ForwardRemove { host: SocketAddr },
    ForwardList {},
    DnsAdd { name: String, ip: Ipv4Addr },
    DnsRemove { name: String },
    /// An object of names and addresses.
    DnsList {},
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
        Request::VmAdd { name, mac, ip, link, path } => value(net.add_vm(NewVm { name, mac, ip, link, path, socket: fd })?),
        Request::VmRemove { vm } => value(net.remove_vm(&vm)?),
        Request::VmList {} => value(net.vms()),
        Request::ForwardAdd { host, vm, port } => {
            let host = net.forward(host, &vm, port)?;
            value(net.forwards().into_iter().find(|f| f.host == host))
        }
        Request::ForwardRemove { host } => value(net.unforward(host)?),
        Request::ForwardList {} => value(net.forwards()),
        Request::DnsAdd { name, ip } => value(net.add_name(&name, ip)?),
        Request::DnsRemove { name } => value(net.remove_name(&name)?),
        Request::DnsList {} => value(net.names()),
        Request::Dial { vm, port, timeout_ms } => Ok((Value::Null, Some(net.dial(&vm, port, Duration::from_millis(timeout_ms))?.into()))),
        Request::WaitPort { vm, port, timeout_ms } => value(net.wait_port(&vm, port, Duration::from_millis(timeout_ms))?),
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
    crate::vunet::remove_socket(path);
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let net = net.clone();
    std::thread::Builder::new().name("netd-control".into()).spawn(move || {
        os::block_sigpipe();
        for s in l.incoming() {
            let Ok(s) = s else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let net = net.clone();
            let _ = std::thread::Builder::new().name("netd-control".into()).spawn(move || serve(&net, &s));
        }
    })?;
    Ok(())
}

fn serve(net: &Network, s: &UnixStream) -> io::Result<()> {
    os::no_sigpipe(s);
    let mut lines = Lines::default();
    while let Some(line) = lines.next(s)? {
        if line.trim().is_empty() {
            continue;
        }
        let (mut text, fd) = answer(net, &line, &mut lines.fds);
        text.push('\n');
        os::send_with_fds(s, text.as_bytes(), fd.as_ref().map(OwnedFd::as_fd).as_slice())?;
    }
    Ok(())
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
            None => Ok((v["ok"].take(), self.lines.fds.pop_front())),
        }
    }

    /// The same as text; a line each.
    pub fn call_text(&mut self, request: &str, fd: Option<BorrowedFd<'_>>) -> Result<String, String> {
        let io = |e: io::Error| format!("netd's control socket: {e}");
        os::send_with_fds(&self.s, format!("{}\n", request.replace('\n', " ")).as_bytes(), fd.as_slice()).map_err(io)?;
        self.lines.next(&self.s).map_err(io)?.ok_or_else(|| "netd has closed its control socket".into())
    }
}
