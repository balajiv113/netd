//! netd: a network for virtual machines that needs no privileges. It is the
//! guests' network card, ends their TCP connections itself, and carries the data
//! over ordinary sockets of the host (see `engine`).
//!
//! `network` is what programs use, `control` the same as commands in JSON, `cli`
//! the commands of the program, and `ffi` those of C. Below them:
//!
//! * `engine`: switches packets, and ends the guests' connections
//! * `protocol`: what packets look like
//! * `vm`: how VMs connect
//! * `system`: what differs between Linux and macOS

mod cli;
pub mod control;
mod engine;
pub mod ffi;
mod network;
mod options;
mod protocol;
mod saved;
mod system;
mod vm;

pub use network::{Forward, Info, Link, Mac, Network, NewVm, Options, Proto, Rule, Subnet, Subnet6, Vm};

use std::process::exit;

fn fail(m: String) -> ! {
    eprintln!("netd: {m}");
    exit(1)
}

fn die(m: &str) -> ! {
    eprintln!("netd: {m}\n{}", options::USAGE);
    exit(2)
}

/// `netd --run PATH -- COMMAND...`
fn run(mut args: impl Iterator<Item = String>) -> ! {
    let (path, dashes, cmd) = (args.next(), args.next(), args.collect::<Vec<_>>());
    match path {
        Some(path) if dashes.as_deref() == Some("--") && !cmd.is_empty() => {
            fail(vm::socket::run(&path, &cmd).to_string())
        }
        _ => die("--run wants PATH -- COMMAND"),
    }
}

/// The netd program.
pub fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let first = args.first().map(String::as_str);
    if first == Some("--run") {
        run(args.into_iter().skip(1))
    }
    cli::try_run(&args);
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{}\n\n{}", options::USAGE, cli::USAGE);
        return;
    }
    if matches!(first, Some("-V" | "--version")) {
        println!("netd {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let own = usize::from(first == Some("run"));
    let cfg = options::parse_args(args.into_iter().skip(own), false).unwrap_or_else(|e| die(&e));
    system::block_sigpipe();
    // Before anything else can get that number.
    let control = cfg
        .control_fd
        .map(|fd| system::inherited_socket(fd).unwrap_or_else(|e| fail(format!("--control-fd {fd}: {e}"))));
    let net = cfg.start().unwrap_or_else(|e| fail(e));
    if let Some(s) = control {
        control::follow(&net, s).unwrap_or_else(|e| fail(e.to_string()));
    }
    loop {
        std::thread::park();
    }
}
