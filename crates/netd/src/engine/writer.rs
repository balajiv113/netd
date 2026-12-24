//! A thread that writes to host sockets for a worker with several busy
//! connections. The guest tends to put all of its senders on one queue, so
//! more queues alone would leave all copying to one thread.

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::TcpId;
use crate::system::{errno, prefer_fast_cores};

/// How long the thread waits for the next write before it goes to sleep.
const SPIN: Duration = Duration::from_micros(50);

const IDLE: u8 = 0;
const QUEUED: u8 = 1;
const DONE: u8 = 2;
const QUIT: u8 = 3;

struct Job {
    fd: RawFd,
    iov: Vec<libc::iovec>,
    /// Bytes written, or an errno.
    res: Result<usize, i32>,
}

// SAFETY: the worker keeps socket and memory until it has seen DONE.
unsafe impl Send for Job {}

struct Shared {
    state: AtomicU8,
    job: Mutex<Job>,
}

pub struct Writer {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
    /// Connection being written, and the size of the write.
    current: Option<(TcpId, usize)>,
}

impl Writer {
    /// With `fast`, the thread stays off slow cores.
    pub fn new(fast: bool) -> std::io::Result<Self> {
        let job = Mutex::new(Job { fd: -1, iov: Vec::new(), res: Ok(0) });
        let shared = Arc::new(Shared { state: AtomicU8::new(IDLE), job });
        let s = shared.clone();
        let thread = std::thread::Builder::new().name("netd-writer".into()).spawn(move || {
            if fast {
                prefer_fast_cores();
            }
            work(&s)
        })?;
        Ok(Writer { shared, thread: Some(thread), current: None })
    }

    pub fn busy(&self) -> bool {
        self.current.is_some()
    }

    /// Starts writing; `fill` lists the data and returns its size.
    ///
    /// # Safety
    /// No other write may be in progress, and `fd` and the data must stay
    /// valid until `finished` has returned the result.
    pub unsafe fn start(&mut self, tok: TcpId, fd: RawFd, fill: impl FnOnce(&mut Vec<libc::iovec>) -> usize) {
        debug_assert!(!self.busy());
        let mut job = self.shared.job.lock().unwrap();
        job.fd = fd;
        let want = fill(&mut job.iov);
        drop(job);
        self.current = Some((tok, want));
        self.shared.state.store(QUEUED, Ordering::Release);
        self.thread.as_ref().unwrap().thread().unpark();
    }

    /// Waits for the write, but leaves its result where it is.
    #[cfg(test)]
    pub fn wait(&self) {
        while self.shared.state.load(Ordering::Acquire) != DONE {
            std::thread::yield_now();
        }
    }

    /// The connection, the size asked for and the result of a completed write.
    pub fn finished(&mut self, wait: bool) -> Option<(TcpId, usize, Result<usize, i32>)> {
        let (tok, want) = self.current?;
        while self.shared.state.load(Ordering::Acquire) != DONE {
            if !wait {
                return None;
            }
            std::thread::yield_now();
        }
        self.shared.state.store(IDLE, Ordering::Relaxed);
        self.current = None;
        Some((tok, want, self.shared.job.lock().unwrap().res))
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.finished(true);
        self.shared.state.store(QUIT, Ordering::Release);
        if let Some(t) = self.thread.take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}

fn work(s: &Shared) {
    let mut since = Instant::now();
    loop {
        match s.state.load(Ordering::Acquire) {
            QUEUED => {
                let mut job = s.job.lock().unwrap();
                let n = unsafe { libc::writev(job.fd, job.iov.as_ptr(), job.iov.len() as i32) };
                job.res = if n < 0 { Err(errno()) } else { Ok(n as usize) };
                drop(job);
                s.state.store(DONE, Ordering::Release);
                since = Instant::now();
            }
            QUIT => return,
            _ if since.elapsed() < SPIN => std::hint::spin_loop(),
            _ => {
                std::thread::park();
                since = Instant::now();
            }
        }
    }
}
