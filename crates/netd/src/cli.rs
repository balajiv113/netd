//! `netd COMMAND`: what a running netd does on its control socket.

use std::collections::VecDeque;
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, exit};

use serde_json::Value;

use crate::control::{Client, Request};
use crate::network::{Link, host_port};
use crate::vm::socket;
use crate::{fail, system as os};

pub const USAGE: &str = "usage: netd COMMAND [--control PATH] ...
with the control socket of a running netd, by default $NETD_CONTROL:
  info                                  show the network's addresses
  vm list                               name, address, MAC address, link, state, socket and IPv6 address of all VMs
  vm add NAME --path PATH [--link LINK] [--mac MAC] [--ip IP] [--rule RULE]...
                                        make a socket for the hypervisor of a new VM; LINK is
                                        vhost-user, stream, dgram or vz
  vm exec NAME [--link LINK] [--mac MAC] [--ip IP] [--rule RULE]... -- COMMAND...
                                        start COMMAND, a hypervisor, with a VM's connection in place of {fd},
                                        or {path} on Linux; the VM is removed when it ends. By default for QEMU,
                                        on Linux: -chardev socket,id=c0,path={path} -netdev vhost-user,id=n0,chardev=c0
                                        on macOS: -netdev dgram,id=n0,local.type=fd,local.str={fd}
                                        with --link stream: -netdev stream,id=n0,addr.type=fd,addr.str={fd}
  vm remove VM                          a VM is given by name or address
  forward list
  forward add ADDR:PORT[/udp] [VM:]PORT have connections to a port of the host go to one of a VM, or datagrams;
                                        with [IPV6]:PORT they come to the VM's IPv6 address
  forward remove ADDR:PORT[/udp]
  dns list | dns add NAME IP | dns remove NAME
                                        names that VMs can look up; '*.NAME' is for all below
  rule list [--vm VM]
  rule set [RULE]... [--vm VM]          replace what VMs may open beyond their network, such as 'allow host:8080'
                                        'deny 10.0.0.0/8'; see --rule. Those of one VM go before those for all
  wait [VM:]PORT [--timeout SECONDS]    wait until a VM accepts connections, by default for 60 seconds
  connect [VM:]PORT [--timeout SECONDS] connect standard input and output to a port of a VM
                                        (ssh -o ProxyCommand='netd connect vm1:22' user@vm1)
  call JSON                             send a request, and print the answer

All in detail: https://github.com/balajiv113/netd/blob/main/docs/options.md";

const COMMANDS: [&str; 8] = ["info", "vm", "forward", "dns", "rule", "wait", "connect", "call"];

/// Options and the rest of a command line.
#[derive(Default, Debug)]
struct Args {
    words: VecDeque<String>,
    options: Vec<(String, String)>,
    /// After `--`.
    command: Vec<String>,
}

impl Args {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut a = Args::default();
        let mut args = args.into_iter();
        while let Some(w) = args.next() {
            if w == "--" {
                a.command = args.collect();
                break;
            }
            match w.strip_prefix("--") {
                Some(name) => a.options.push((name.into(), args.next().ok_or_else(|| format!("{w} needs a value"))?)),
                None => a.words.push_back(w),
            }
        }
        Ok(a)
    }

    fn word(&mut self, what: &str) -> Result<String, String> {
        self.words.pop_front().ok_or_else(|| format!("{what} is missing"))
    }

    fn option(&mut self, name: &str) -> Option<String> {
        let i = self.options.iter().rposition(|o| o.0 == name)?;
        Some(self.options.remove(i).1)
    }

    /// Of an option that can be there more than once.
    fn first(&mut self, name: &str) -> Option<String> {
        let i = self.options.iter().position(|o| o.0 == name)?;
        Some(self.options.remove(i).1)
    }

    fn end(self) -> Result<(), String> {
        match (self.words.front(), self.options.first()) {
            (Some(w), _) => Err(format!("what is {w}?")),
            (_, Some(o)) => Err(format!("unknown option --{}", o.0)),
            _ if !self.command.is_empty() => Err("only `vm exec` starts a command".into()),
            _ => Ok(()),
        }
    }
}

fn parse<T: std::str::FromStr>(v: &str, what: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("bad {what}: {v}"))
}

/// [VM:]PORT, with an IPv6 address in brackets
fn target(v: &str) -> Result<(String, u16), String> {
    let (vm, port) = v.rsplit_once(':').unwrap_or(("", v));
    let vm = vm.strip_prefix('[').and_then(|v| v.strip_suffix(']')).unwrap_or(vm);
    Ok((vm.into(), parse(port, "port")?))
}

enum Action {
    Request(Request),
    Exec(Request, Link, Vec<String>),
    Connect(Request),
    Raw(String),
}

fn action(mut a: Args) -> Result<Action, String> {
    let c = a.word("a command")?;
    let r = match c.as_str() {
        "info" => Request::Info {},
        "vm" => match a.word("list, add, exec or remove")?.as_str() {
            "list" => Request::VmList {},
            "remove" => Request::VmRemove { vm: a.word("the VM")? },
            how @ ("add" | "exec") => {
                let link = a.option("link").map_or(Ok(Link::default()), |v| v.parse())?;
                let r = Request::VmAdd {
                    name: a.word("the VM's name")?,
                    mac: a.option("mac").map(|v| v.parse()).transpose()?,
                    ip: a.option("ip").map(|v| parse(&v, "address")).transpose()?,
                    link,
                    path: a.option("path"),
                    once: false,
                    rules: std::iter::from_fn(|| a.first("rule")).map(|r| r.parse()).collect::<Result<_, _>>()?,
                };
                let has_path = matches!(&r, Request::VmAdd { path: Some(_), .. });
                if how == "exec" {
                    let command = std::mem::take(&mut a.command);
                    if has_path || command.is_empty() {
                        return Err("vm exec wants -- COMMAND, and no --path".into());
                    }
                    a.end()?;
                    return Ok(Action::Exec(r, link, command));
                }
                if !has_path {
                    return Err("vm add wants --path".into());
                }
                r
            }
            w => return Err(format!("unknown command vm {w}")),
        },
        "forward" => match a.word("list, add or remove")?.as_str() {
            "list" => Request::ForwardList {},
            "add" => {
                let (proto, host) = host_port(&a.word("the host's address")?)?;
                let (vm, port) = target(&a.word("the VM's port")?)?;
                Request::ForwardAdd { proto, host, vm, port }
            }
            "remove" => {
                let (proto, host) = host_port(&a.word("the host's address")?)?;
                Request::ForwardRemove { proto, host }
            }
            w => return Err(format!("unknown command forward {w}")),
        },
        "dns" => match a.word("list, add or remove")?.as_str() {
            "list" => Request::DnsList {},
            "add" => Request::DnsAdd { name: a.word("the name")?, ip: parse(&a.word("the address")?, "address")? },
            "remove" => Request::DnsRemove { name: a.word("the name")? },
            w => return Err(format!("unknown command dns {w}")),
        },
        "rule" => match a.word("list or set")?.as_str() {
            "list" => Request::RulesList { vm: a.option("vm") },
            "set" => Request::RulesSet {
                vm: a.option("vm"),
                rules: a.words.drain(..).map(|r| r.parse()).collect::<Result<_, _>>()?,
            },
            w => return Err(format!("unknown command rule {w}")),
        },
        "wait" | "connect" => {
            let (vm, port) = target(&a.word("the VM's port")?)?;
            let seconds: f64 =
                a.option("timeout").map_or(Ok(if c == "wait" { 60.0 } else { 10.0 }), |v| parse(&v, "timeout"))?;
            let timeout_ms = (seconds * 1000.0) as u64;
            if c == "connect" {
                a.end()?;
                return Ok(Action::Connect(Request::Dial { vm, port, timeout_ms }));
            }
            Request::WaitPort { vm, port, timeout_ms }
        }
        "call" => {
            let r = a.word("the request")?;
            a.end()?;
            return Ok(Action::Raw(r));
        }
        c => return Err(format!("unknown command {c}")),
    };
    a.end()?;
    Ok(Action::Request(r))
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => "-".into(),
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

/// A line per result, in columns that are easy to read and to split.
fn show(r: &Request, v: &Value) -> String {
    let line = |v: &Value, names: &[&str]| names.iter().map(|n| text(&v[*n])).collect::<Vec<_>>().join("\t") + "\n";
    let vm = |v: &Value| {
        let state = if v["connected"] == true { "connected" } else { "waiting" };
        line(v, &["name", "ip", "mac", "link"]).trim_end().to_string()
            + &format!("\t{state}\t{}\t{}\n", text(&v["path"]), text(&v["ip6"]))
    };
    let forward = |v: &Value| {
        let udp = if v["proto"] == "udp" { "/udp" } else { "" };
        let ip6 = if v["ip6"] == true { "\tipv6" } else { "" };
        format!("{}{udp}\t{}:{}{ip6}\n", text(&v["host"]), text(&v["vm"]), v["port"])
    };
    let list = |f: &dyn Fn(&Value) -> String| v.as_array().into_iter().flatten().map(f).collect();
    match r {
        Request::VmList {} => list(&vm),
        Request::VmAdd { .. } => vm(v),
        Request::ForwardList {} => list(&forward),
        Request::ForwardAdd { .. } => forward(v),
        Request::RulesList { .. } => list(&|r| text(r) + "\n"),
        Request::Info {} | Request::DnsList {} => {
            v.as_object().into_iter().flatten().map(|(k, v)| format!("{k}\t{}\n", text(v))).collect()
        }
        _ => String::new(),
    }
}

/// Becomes the hypervisor, which gets one end of a pair of sockets; netd has
/// the other. QEMU cannot use that for vhost-user, and gets a path.
fn exec(mut c: Client, mut r: Request, link: Link, cmd: &[String]) -> Result<(), String> {
    if link == Link::VhostUser {
        if !cmd.iter().any(|a| a.contains("{path}")) {
            return Err("the command wants a {path}".into());
        }
        let p = std::env::temp_dir().join(format!("netd-{}-{:08x}.sock", std::process::id(), os::random()));
        let p = p.to_str().ok_or("bad name of the directory for temporary files")?.to_string();
        if let Request::VmAdd { path, once, .. } = &mut r {
            (*path, *once) = (Some(p.clone()), true);
        }
        let vm = c.call(&r, None)?.0;
        let e = format!(
            "{}: {}",
            cmd[0],
            Command::new(&cmd[0]).args(cmd[1..].iter().map(|a| a.replace("{path}", &p))).exec()
        );
        let _ = c.call(&Request::VmRemove { vm: text(&vm["name"]) }, None);
        return Err(e);
    }
    let kind = if link == Link::Dgram { libc::SOCK_DGRAM } else { libc::SOCK_STREAM };
    let (theirs, ours) = os::socket_pair(kind).map_err(|e| e.to_string())?;
    socket::set_buffers(ours.as_raw_fd());
    c.call(&r, Some(theirs.as_fd()))?;
    drop((theirs, c));
    if unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let n = ours.as_raw_fd().to_string();
    let e = Command::new(&cmd[0]).args(cmd[1..].iter().map(|a| a.replace("{fd}", &n))).exec();
    Err(format!("{}: {e}", cmd[0]))
}

/// Standard input and output for a connection.
fn connect(fd: OwnedFd) -> Result<(), String> {
    let s = std::net::TcpStream::from(fd);
    let up = s.try_clone().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut &up);
        let _ = up.shutdown(std::net::Shutdown::Write);
    });
    // Without a buffer that waits for the end of a line.
    let mut out = std::fs::File::from(io::stdout().as_fd().try_clone_to_owned().map_err(|e| e.to_string())?);
    let mut b = vec![0; 64 << 10];
    loop {
        match (&s).read(&mut b) {
            Ok(0) => return Ok(()),
            Ok(n) => out.write_all(&b[..n]).map_err(|e| e.to_string())?,
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let mut a = Args::parse(args)?;
    let control = a.option("control").or_else(|| std::env::var("NETD_CONTROL").ok());
    let action = action(a)?;
    let mut c = Client::connect(&control.ok_or("where is netd's control socket? Set --control or $NETD_CONTROL")?)?;
    match action {
        Action::Request(r) => {
            let (v, _) = c.call(&r, None)?;
            print!("{}", show(&r, &v));
        }
        Action::Exec(r, link, command) => exec(c, r, link, &command)?,
        Action::Connect(r) => connect(c.call(&r, None)?.1.ok_or("netd sent no connection")?)?,
        Action::Raw(r) => {
            let answer = c.call_text(&r, None)?;
            println!("{answer}");
            if answer.starts_with("{\"error\"") {
                exit(1);
            }
        }
    }
    Ok(())
}

/// Runs a command if there is one in `args`, and does not return then.
pub fn try_run(args: &[String]) {
    if !args.first().is_some_and(|a| COMMANDS.contains(&a.as_str())) {
        return;
    }
    if args.iter().take_while(|a| *a != "--").any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        exit(0);
    }
    if let Err(e) = run(args.to_vec()) {
        if io::stderr().is_terminal() && args.len() == 1 {
            eprintln!("{USAGE}");
        }
        fail(e);
    }
    exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Result<Action, String> {
        action(Args::parse(line.split(' ').map(String::from))?)
    }

    #[test]
    fn commands_become_requests() {
        let request = |line: &str| match parsed(line) {
            Ok(Action::Request(r)) => serde_json::to_value(r).unwrap(),
            _ => panic!("{line}"),
        };
        assert_eq!(
            request("vm add a --path /tmp/a --link stream --mac 2:0:0:0:0:1 --ip 192.168.5.20"),
            serde_json::json!({"cmd": "vm_add", "name": "a", "path": "/tmp/a", "link": "stream", "mac": "02:00:00:00:00:01", "ip": "192.168.5.20"})
        );
        assert_eq!(
            request("forward add 127.0.0.1:0 a:80"),
            serde_json::json!({"cmd": "forward_add", "host": "127.0.0.1:0", "vm": "a", "port": 80})
        );
        assert_eq!(
            request("forward add [::1]:53/udp 53"),
            serde_json::json!({"cmd": "forward_add", "proto": "udp", "host": "[::1]:53", "vm": "", "port": 53})
        );
        assert_eq!(
            request("forward add [::1]:0 [fd00::15]:80"),
            serde_json::json!({"cmd": "forward_add", "host": "[::1]:0", "vm": "fd00::15", "port": 80})
        );
        assert_eq!(
            request("forward remove [::1]:53/udp"),
            serde_json::json!({"cmd": "forward_remove", "proto": "udp", "host": "[::1]:53"})
        );
        assert_eq!(
            request("wait 22 --timeout 1.5"),
            serde_json::json!({"cmd": "wait_port", "vm": "", "port": 22, "timeout_ms": 1500})
        );
        let words = |w: &[&str]| match action(Args::parse(w.iter().map(|w| w.to_string())).unwrap()) {
            Ok(Action::Request(r)) => serde_json::to_value(r).unwrap(),
            _ => panic!("{w:?}"),
        };
        assert_eq!(
            words(&["rule", "set", "allow dns", "deny all", "--vm", "a"]),
            serde_json::json!({"cmd": "rules_set", "vm": "a", "rules": ["allow dns", "deny all"]})
        );
        assert_eq!(words(&["rule", "set"]), serde_json::json!({"cmd": "rules_set", "rules": []}));
        assert_eq!(
            words(&["vm", "add", "a", "--path", "/a", "--rule", "allow dns", "--rule", "deny all"])["rules"],
            serde_json::json!(["allow dns", "deny all"])
        );
        assert!(
            matches!(parsed("vm exec a -- qemu --x {fd}"), Ok(Action::Exec(_, _, c)) if c == ["qemu", "--x", "{fd}"])
        );
        for (bad, why) in [
            ("vm add a", "--path"),
            ("vm exec a", "COMMAND"),
            ("vm remove", "missing"),
            ("info now", "what is now?"),
            ("info --x y", "unknown option --x"),
            ("wait a:b", "bad port: b"),
            ("vm add a --path /x --link tap", "unknown link tap"),
        ] {
            assert!(parsed(bad).err().unwrap().contains(why), "{bad}");
        }
    }
}
