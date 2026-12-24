//! A second thread for the upload of a busy connection, on Linux: the worker
//! copies the guest's data to a pipe, and this thread moves the pipe's pages
//! to the socket and does the work of TCP. The data is copied once, as by a
//! write to the socket.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

const SIZE: i32 = 1 << 20;

pub(super) struct Relay {
    pipe: OwnedFd,
    error: Arc<AtomicI32>,
}

impl Relay {
    pub fn new(socket: RawFd, spin: Duration) -> io::Result<Self> {
        let mut p = [0; 2];
        if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: just opened, or just duplicated.
        let (from, pipe) = unsafe { (File::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) };
        let to = unsafe { libc::fcntl(socket, libc::F_DUPFD_CLOEXEC, 0) };
        if to < 0 {
            return Err(io::Error::last_os_error());
        }
        let to = unsafe { OwnedFd::from_raw_fd(to) };
        unsafe { libc::fcntl(p[1], libc::F_SETPIPE_SZ, super::knob("NETD_PIPE_SIZE", SIZE as usize) as i32) };
        let error = Arc::new(AtomicI32::new(0));
        let e = error.clone();
        std::thread::Builder::new().name("netd-relay".into()).spawn(move || work(from, to, &e, spin))?;
        Ok(Relay { pipe, error })
    }

    pub fn fd(&self) -> RawFd {
        self.pipe.as_raw_fd()
    }

    /// What went wrong with the socket.
    pub fn error(&self) -> Option<io::Error> {
        let e = self.error.load(Ordering::Acquire);
        (e != 0).then(|| io::Error::from_raw_os_error(e))
    }
}

fn wait(fd: RawFd, events: i16) {
    let mut p = libc::pollfd { fd, events, revents: 0 };
    unsafe { libc::poll(&mut p, 1, -1) };
}

/// Until the other end of the pipe is closed and all has been written.
fn work(from: File, to: OwnedFd, error: &AtomicI32, spin: Duration) {
    let (from, to) = (&from, &to);
    let (from, to) = (from.as_raw_fd(), to.as_raw_fd());
    let mut since = Instant::now();
    loop {
        let n = unsafe { libc::splice(from, std::ptr::null_mut(), to, std::ptr::null_mut(), 1 << 20, libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE) };
        if n > 0 {
            since = Instant::now();
            continue;
        }
        if n == 0 {
            unsafe { libc::shutdown(to, libc::SHUT_WR) };
            return;
        }
        match super::errno() {
            libc::EINTR => {}
            libc::EAGAIN => {
                let mut left = 0;
                unsafe { libc::ioctl(from, libc::FIONREAD, &mut left) };
                if left > 0 {
                    wait(to, libc::POLLOUT);
                } else if since.elapsed() < spin {
                    std::hint::spin_loop();
                } else {
                    wait(from, libc::POLLIN);
                }
            }
            e => {
                error.store(e, Ordering::Release);
                return;
            }
        }
    }
}
