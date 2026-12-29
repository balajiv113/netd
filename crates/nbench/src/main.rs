//! nbench: latency and connection-rate microbenchmarks (complements iperf3).
//!
//!   nbench server ADDR                 serve rr / crr clients
//!   nbench rr ADDR [COUNT] [SIZE]      round-trip latency on one connection
//!   nbench crr ADDR [SECS]             connect + 1-byte request/response + close rate
//!   nbench up|down ADDR [SECS] [N]     throughput of N connections, as the receiver sees it
//!   nbench verify ADDR [MB] [N]        sends data there and back on N connections, and compares it
//!   nbench udp ADDR SIZE...            the same with a datagram of each size
//!   nbench many ADDR N                 N connections at a time, all of which have to work
//!
//! Clients print one JSON object, and the last three fail if something is wrong.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::process::exit;
use std::thread;
use std::time::{Duration, Instant};

/// macOS by default refuses datagrams of more than 9 KiB.
fn any_size(s: &UdpSocket) {
    let size: libc::c_int = 256 << 10;
    #[cfg(target_vendor = "apple")]
    unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(s),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const size).cast(),
            4,
        )
    };
    let _ = (s, size);
}

/// Data that differs from place to place, and by `seed`.
fn pattern(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let next = |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    (0..n).map(next).collect()
}

fn fail(what: &str) -> ! {
    println!("{{\"error\":\"{what}\"}}");
    exit(1)
}

fn verify(addr: &str, mb: usize, conns: usize) {
    const SIZE: usize = 1 << 20;
    let start = Instant::now();
    let one = |i: usize| {
        let mut c = connect(addr);
        c.write_all(&[&b"R"[..], &(SIZE as u32).to_be_bytes()].concat()).unwrap();
        let mut from = c.try_clone().unwrap();
        thread::scope(|s| {
            // Both ways at once, in pieces that do not match those of the other end.
            s.spawn(move || {
                for n in 0..mb {
                    pattern((i << 32 | n) as u64, SIZE).chunks(77_777).for_each(|d| c.write_all(d).unwrap());
                }
            });
            let mut buf = vec![0; SIZE];
            for n in 0..mb {
                if from.read_exact(&mut buf).is_err() || buf != pattern((i << 32 | n) as u64, SIZE) {
                    fail(&format!("connection {i}, MB {n}"));
                }
            }
        });
    };
    thread::scope(|s| (0..conns).for_each(|i| drop(s.spawn(move || one(i)))));
    println!("{{\"verified_mb\":{},\"secs\":{:.2}}}", mb * conns, start.elapsed().as_secs_f64());
}

fn udp(addr: &str, sizes: &[usize]) {
    let s = UdpSocket::bind(if addr.starts_with('[') { "[::]:0" } else { "0.0.0.0:0" }).unwrap();
    any_size(&s);
    s.connect(addr).unwrap_or_else(|e| fail(&format!("connect: {e}")));
    s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut buf = vec![0; 65536];
    let mut lost = 0;
    'sizes: for &n in sizes {
        // The first may be lost while the addresses are looked up.
        for seed in 0..10 {
            let data = pattern(seed, n);
            if let Err(e) = s.send(&data) {
                fail(&format!("{n} bytes: {e}"));
            }
            while let Ok(got) = s.recv(&mut buf) {
                if buf[..got] == data {
                    continue 'sizes;
                }
                if got == n && (0..seed).all(|i| buf[..got] != pattern(i, n)) {
                    fail(&format!("{n} bytes came back wrong"));
                }
            }
            lost += 1;
        }
        fail(&format!("{n} bytes do not come back"));
    }
    println!("{{\"datagrams\":{},\"lost\":{lost}}}", sizes.len());
}

fn many(addr: &str, n: usize) {
    let start = Instant::now();
    let mut all = Vec::with_capacity(n);
    for i in 0..n {
        let c = TcpStream::connect(addr).and_then(|mut c| c.write_all(&[b'R', 0, 0, 0, 4]).map(|()| c));
        all.push(c.unwrap_or_else(|e| fail(&format!("connection {i}: {e}"))));
    }
    for round in 0..2 {
        for (i, c) in all.iter_mut().enumerate() {
            c.write_all(&((i + round) as u32).to_be_bytes()).unwrap_or_else(|e| fail(&format!("write {i}: {e}")));
        }
        for (i, c) in all.iter_mut().enumerate() {
            let mut b = [0; 4];
            let _ = c.set_read_timeout(Some(Duration::from_secs(20)));
            if c.read_exact(&mut b).is_err() || b != ((i + round) as u32).to_be_bytes() {
                fail(&format!("answer {i}"));
            }
        }
    }
    println!("{{\"open\":{n},\"secs\":{:.2}}}", start.elapsed().as_secs_f64());
}

/// Sends datagrams back.
fn echo_datagrams(addr: &str) {
    let Ok(s) = UdpSocket::bind(addr) else { return };
    any_size(&s);
    std::thread::spawn(move || {
        let mut b = vec![0u8; 65536];
        loop {
            if let Ok((n, from)) = s.recv_from(&mut b) {
                let _ = s.send_to(&b[..n], from);
            }
        }
    });
}

fn serve(addr: &str) {
    echo_datagrams(addr);
    let l = TcpListener::bind(addr).unwrap_or_else(|e| {
        eprintln!("nbench: bind {addr}: {e}");
        exit(1)
    });
    for c in l.incoming().flatten() {
        thread::spawn(move || {
            let mut c = c;
            let _ = c.set_nodelay(true);
            let mut mode = [0u8; 5];
            if c.read_exact(&mut mode).is_err() {
                return;
            }
            let size = u32::from_be_bytes([mode[1], mode[2], mode[3], mode[4]]) as usize;
            match mode[0] {
                b'R' => {
                    let mut buf = vec![0u8; size.max(1)];
                    while c.read_exact(&mut buf).is_ok() {
                        if c.write_all(&buf).is_err() {
                            break;
                        }
                    }
                }
                b'C' => {
                    let _ = c.write_all(b"k");
                    // Server closes first so TIME_WAIT lands on the server port,
                    // not on the client's ephemeral ports.
                    let _ = c.shutdown(Shutdown::Both);
                }
                b'U' => {
                    let n = sink(&mut c, None);
                    let _ = c.write_all(&n.to_be_bytes());
                }
                b'D' => {
                    let buf = vec![0x5au8; CHUNK];
                    while c.write_all(&buf).is_ok() {}
                }
                _ => {}
            }
        });
    }
}

const CHUNK: usize = 256 << 10;

/// Reads until the end, or `until`; returns how much came.
fn sink(c: &mut TcpStream, until: Option<Instant>) -> u64 {
    let mut buf = vec![0u8; CHUNK];
    let mut n = 0;
    while until.is_none_or(|t| Instant::now() < t) {
        match c.read(&mut buf) {
            Ok(got @ 1..) => n += got as u64,
            _ => break,
        }
    }
    n
}

fn throughput(addr: &str, up: bool, secs: u64, conns: usize) {
    let start = Instant::now();
    let end = start + Duration::from_secs(secs);
    let one = || {
        let mut c = connect(addr);
        c.write_all(&[if up { b'U' } else { b'D' }, 0, 0, 0, 0]).unwrap();
        if !up {
            return sink(&mut c, Some(end));
        }
        let buf = vec![0x5au8; CHUNK];
        while Instant::now() < end {
            c.write_all(&buf).unwrap();
        }
        c.shutdown(Shutdown::Write).unwrap();
        let mut n = [0; 8];
        c.read_exact(&mut n).unwrap();
        u64::from_be_bytes(n)
    };
    let bytes: u64 = thread::scope(|s| {
        let all: Vec<_> = (0..conns).map(|_| s.spawn(one)).collect();
        all.into_iter().map(|t| t.join().unwrap()).sum()
    });
    let el = start.elapsed().as_secs_f64();
    println!("{{\"conns\":{conns},\"bytes\":{bytes},\"secs\":{el:.2},\"gbps\":{:.2}}}", bytes as f64 * 8e-9 / el);
}

fn connect(addr: &str) -> TcpStream {
    let c = TcpStream::connect(addr).unwrap_or_else(|e| {
        eprintln!("nbench: connect {addr}: {e}");
        exit(1)
    });
    c.set_nodelay(true).unwrap();
    c
}

fn rr(addr: &str, count: usize, size: usize) {
    let mut c = connect(addr);
    let mut hdr = vec![b'R'];
    hdr.extend_from_slice(&(size as u32).to_be_bytes());
    c.write_all(&hdr).unwrap();
    let msg = vec![7u8; size];
    let mut buf = vec![0u8; size];
    for _ in 0..count / 10 {
        c.write_all(&msg).unwrap();
        c.read_exact(&mut buf).unwrap();
    }
    let mut lat = Vec::with_capacity(count);
    for _ in 0..count {
        let t = Instant::now();
        c.write_all(&msg).unwrap();
        c.read_exact(&mut buf).unwrap();
        lat.push(t.elapsed().as_nanos() as f64 / 1000.0);
    }
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let avg = lat.iter().sum::<f64>() / lat.len() as f64;
    let p = |q: f64| lat[((lat.len() as f64 - 1.0) * q) as usize];
    println!(
        "{{\"count\":{count},\"size\":{size},\"avg_us\":{avg:.2},\"p50_us\":{:.2},\"p99_us\":{:.2},\"tps\":{:.0}}}",
        p(0.5),
        p(0.99),
        1e6 / avg
    );
}

fn crr(addr: &str, secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    let start = Instant::now();
    let mut n = 0u64;
    let mut errors = 0u64;
    let mut b = [0u8; 1];
    while Instant::now() < deadline {
        let ok = (|| -> std::io::Result<()> {
            let mut c = TcpStream::connect(addr)?;
            c.set_nodelay(true)?;
            c.write_all(&[b'C', 0, 0, 0, 1])?;
            c.read_exact(&mut b)?;
            Ok(())
        })();
        match ok {
            Ok(()) => n += 1,
            Err(_) => errors += 1,
        }
    }
    let el = start.elapsed().as_secs_f64();
    println!("{{\"conns\":{n},\"errors\":{errors},\"secs\":{el:.2},\"conn_per_sec\":{:.0}}}", n as f64 / el);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    match a.get(1).map(String::as_str) {
        Some("server") => serve(&arg(2, "0.0.0.0:7000")),
        Some("rr") if a.len() > 2 => rr(&a[2], arg(3, "20000").parse().unwrap(), arg(4, "64").parse().unwrap()),
        Some("crr") if a.len() > 2 => crr(&a[2], arg(3, "5").parse().unwrap()),
        Some(d @ ("up" | "down")) if a.len() > 2 => {
            throughput(&a[2], d == "up", arg(3, "5").parse().unwrap(), arg(4, "1").parse().unwrap())
        }
        Some("verify") if a.len() > 2 => verify(&a[2], arg(3, "32").parse().unwrap(), arg(4, "1").parse().unwrap()),
        Some("udp") if a.len() > 3 => udp(&a[2], &a[3..].iter().map(|n| n.parse().unwrap()).collect::<Vec<_>>()),
        Some("many") if a.len() > 3 => many(&a[2], a[3].parse().unwrap()),
        _ => {
            eprintln!(
                "usage: nbench server ADDR | rr ADDR [COUNT] [SIZE] | crr ADDR [SECS] | up|down|verify ADDR [SECS|MB] [N] | udp ADDR SIZE... | many ADDR N"
            );
            exit(2)
        }
    }
}
