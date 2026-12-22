//! Passes vhost-user messages between QEMU and the vhost crates, putting
//! early SET_VRING_ENABLE messages in order.
//!
//! QEMU's network devices enable their queues before they set any features.
//! The vhost crate rejects that and ends the session, because the message
//! depends on a feature. So such messages are kept until the features are set.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

const HDR: usize = 12;
const SET_FEATURES: u32 = 2;
const SET_VRING_ENABLE: u32 = 18;
/// Message flags: protocol version 1, this is a reply, a reply is wanted.
const VERSION: u32 = 1;
const REPLY: u32 = 4;
const NEED_REPLY: u32 = 8;
const MAX_FDS: usize = 32;
const MAX_BODY: usize = 64 << 10;

/// Receives at most `buf.len()` bytes and any descriptors sent with them.
fn recv(s: RawFd, buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> io::Result<usize> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut ctl = [0u64; 32]; // aligned, and room for MAX_FDS
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = ctl.as_mut_ptr().cast();
    m.msg_controllen = size_of_val(&ctl) as _;
    let n = loop {
        let n = unsafe { libc::recvmsg(s, &mut m, libc::MSG_CMSG_CLOEXEC) };
        if n >= 0 {
            break n as usize;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    // SAFETY: walks the control messages the kernel has just written; the
    // descriptors in them are new and belong to this process.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / size_of::<RawFd>();
                let p = libc::CMSG_DATA(c).cast::<RawFd>();
                fds.extend((0..count).map(|i| OwnedFd::from_raw_fd(p.add(i).read_unaligned())));
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
    }
    Ok(n)
}

/// Sends everything, with the descriptors attached to the first byte.
fn send(s: RawFd, mut buf: &[u8], mut fds: &[OwnedFd]) -> io::Result<()> {
    while !buf.is_empty() {
        let mut iov = libc::iovec { iov_base: buf.as_ptr() as *mut _, iov_len: buf.len() };
        let mut ctl = [0u64; 32];
        let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        if !fds.is_empty() {
            let len = size_of_val(fds) as u32;
            // SAFETY: at most MAX_FDS descriptors, which fit `ctl`.
            unsafe {
                m.msg_control = ctl.as_mut_ptr().cast();
                m.msg_controllen = libc::CMSG_SPACE(len) as _;
                let c = libc::CMSG_FIRSTHDR(&m);
                (*c).cmsg_level = libc::SOL_SOCKET;
                (*c).cmsg_type = libc::SCM_RIGHTS;
                (*c).cmsg_len = libc::CMSG_LEN(len) as _;
                let p = libc::CMSG_DATA(c).cast::<RawFd>();
                for (i, f) in fds.iter().enumerate() {
                    p.add(i).write_unaligned(f.as_raw_fd());
                }
            }
        }
        let n = unsafe { libc::sendmsg(s, &m, libc::MSG_NOSIGNAL) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        buf = &buf[n as usize..];
        fds = &[];
    }
    Ok(())
}

/// Reads one message from QEMU; None at the end of the session.
fn read_message(s: RawFd, fds: &mut Vec<OwnedFd>) -> io::Result<Option<Vec<u8>>> {
    let mut m = vec![0u8; HDR];
    let mut at = 0;
    while at < m.len() {
        let n = recv(s, &mut m[at..], fds)?;
        if n == 0 {
            return Ok(None);
        }
        at += n;
        if at == HDR && m.len() == HDR {
            let body = u32::from_le_bytes(m[8..12].try_into().unwrap()) as usize;
            if body > MAX_BODY || fds.len() > MAX_FDS {
                return Err(io::ErrorKind::InvalidData.into());
            }
            m.resize(HDR + body, 0);
        }
    }
    Ok(Some(m))
}

/// Relays a session until either side ends it.
pub fn relay(qemu: UnixStream, daemon: UnixStream) -> io::Result<()> {
    let (q, d) = (qemu.as_raw_fd(), daemon.as_raw_fd());
    let mut features = false;
    let mut early: Vec<Vec<u8>> = Vec::new();
    let mut buf = vec![0u8; 4096];
    loop {
        let mut p = [q, d].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
        if unsafe { libc::poll(p.as_mut_ptr(), 2, -1) } < 0 {
            continue;
        }
        if p[1].revents != 0 {
            let mut fds = Vec::new();
            match recv(d, &mut buf, &mut fds)? {
                0 => return Ok(()),
                n => send(q, &buf[..n], &fds)?,
            }
        }
        if p[0].revents != 0 {
            let mut fds = Vec::new();
            let Some(mut m) = read_message(q, &mut fds)? else { return Ok(()) };
            let request = u32::from_le_bytes(m[..4].try_into().unwrap());
            if request == SET_VRING_ENABLE && !features {
                let flags = u32::from_le_bytes(m[4..8].try_into().unwrap());
                if flags & NEED_REPLY != 0 {
                    // QEMU waits for this; the daemon must not answer again.
                    m[4..8].copy_from_slice(&(flags & !NEED_REPLY).to_le_bytes());
                    let ok = [SET_VRING_ENABLE.to_le_bytes(), (VERSION | REPLY).to_le_bytes(), 8u32.to_le_bytes(), [0; 4], [0; 4]];
                    send(q, ok.as_flattened(), &[])?;
                }
                early.push(m);
                continue;
            }
            send(d, &m, &fds)?;
            if request == SET_FEATURES {
                features = true;
                for m in early.drain(..) {
                    send(d, &m, &[])?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn message(request: u32, body: &[u8]) -> Vec<u8> {
        let mut m = request.to_le_bytes().to_vec();
        m.extend(1u32.to_le_bytes());
        m.extend((body.len() as u32).to_le_bytes());
        m.extend(body);
        m
    }

    #[test]
    fn early_enables_follow_the_features_and_fds_pass() {
        let (mut qemu, a) = UnixStream::pair().unwrap();
        let (b, mut daemon) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || relay(a, b));
        let (enable, features, late) = (message(18, &[1; 8]), message(2, &[2; 8]), message(18, &[3; 8]));
        let mut asking = enable.clone();
        asking[4] |= NEED_REPLY as u8;
        qemu.write_all(&asking).unwrap();
        let mut ack = [0xff; 20];
        qemu.read_exact(&mut ack).unwrap();
        assert_eq!((ack[0], ack[4], ack[8], &ack[12..]), (18, 5, 8, &[0u8; 8][..]));
        // Split across writes.
        qemu.write_all(&features[..5]).unwrap();
        qemu.write_all(&features[5..]).unwrap();
        qemu.write_all(&late).unwrap();
        let mut got = vec![0; 60];
        daemon.read_exact(&mut got).unwrap();
        assert_eq!(got, [features, enable, late].concat());

        let (mut r, w) = UnixStream::pair().unwrap();
        send(qemu.as_raw_fd(), &message(5, &[0; 40]), &[w.into()]).unwrap();
        let mut fds = Vec::new();
        assert_eq!(read_message(daemon.as_raw_fd(), &mut fds).unwrap().unwrap().len(), 52);
        UnixStream::from(fds.pop().unwrap()).write_all(b"!").unwrap();
        r.read_exact(&mut [0; 1]).unwrap();

        daemon.write_all(b"reply").unwrap();
        qemu.read_exact(&mut [0; 5]).unwrap();
        drop(qemu);
        t.join().unwrap().unwrap();
        assert_eq!(daemon.read(&mut [0; 1]).unwrap(), 0);
    }
}
