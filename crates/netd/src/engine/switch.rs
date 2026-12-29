//! Threads: a worker for each queue pair, and one for each guest that waits for its
//! hypervisor and serves it until it leaves.

use super::*;

/// A queue pair's thread and what others need to reach it.
pub struct Worker {
    pub dev: Mutex<Dev>,
    poller: Arc<Poller>,
    waker: Arc<Waker>,
    /// Others who wait for `dev`; the lock itself would favour the worker.
    wanted: AtomicUsize,
    quit: AtomicBool,
}

impl Worker {
    pub fn new(dev: Dev) -> Self {
        let (poller, waker) = (dev.poller.clone(), dev.waker.clone());
        Worker { dev: Mutex::new(dev), poller, waker, wanted: AtomicUsize::new(0), quit: AtomicBool::new(false) }
    }

    /// Locks the device from outside its thread.
    pub fn lock(&self) -> MutexGuard<'_, Dev> {
        self.wanted.fetch_add(1, Ordering::SeqCst);
        let dev = self.dev.lock().unwrap();
        self.wanted.fetch_sub(1, Ordering::SeqCst);
        dev
    }

    pub fn wake(&self) {
        self.waker.wake();
    }

    pub fn stop(&self) {
        self.quit.store(true, Ordering::SeqCst);
        self.wake();
    }

    pub fn run(&self) {
        let mut fast = false;
        let mut events = Vec::with_capacity(os::MAX_EVENTS);
        let mut timeout = None;
        // Looked at after each pass as well: that may have cleared the wakeup
        // which came with it.
        while !self.quit.load(Ordering::SeqCst) {
            self.poller.wait(&mut events, timeout);
            if self.quit.load(Ordering::SeqCst) {
                return;
            }
            while self.wanted.load(Ordering::SeqCst) > 0 {
                std::thread::yield_now();
            }
            let mut dev = self.dev.lock().unwrap();
            if dev.lent && !fast {
                os::prefer_fast_cores();
                fast = true;
            }
            timeout = if dev.run(&events) {
                Some(Duration::ZERO)
            } else {
                dev.deadline().map(|t| t.saturating_duration_since(Instant::now()))
            };
        }
    }
}

/// The network that guests are attached to.
pub struct Switch {
    cfg: Config,
    net: Arc<Net>,
}

/// Where a guest's hypervisor is to be found.
pub enum Source {
    /// It connects to a socket of this name, `once` or again after each time it
    /// left.
    Path { path: String, once: bool },
    /// It is at the other end of this one.
    Socket(OwnedFd),
}

/// Ends the service of a guest from another thread.
pub struct Stop {
    set: AtomicBool,
    wait: OwnedFd,
    wake: OwnedFd,
    /// The hypervisor's connection while there is one.
    live: Mutex<Option<OwnedFd>>,
}

impl Stop {
    fn stop(&self) {
        self.set.store(true, Ordering::SeqCst);
        os::notify(self.wake.as_raw_fd());
        self.hang_up();
    }

    fn hang_up(&self) {
        if let Some(fd) = &*self.live.lock().unwrap() {
            unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
        }
    }

    fn connected(&self, fd: RawFd) -> io::Result<()> {
        // SAFETY: open, as the caller uses it.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?;
        *self.live.lock().unwrap() = Some(fd);
        if self.set.load(Ordering::SeqCst) {
            self.hang_up();
        }
        Ok(())
    }
}

/// A guest as the rest of the program sees it. It stays until `detach`.
pub struct Attached {
    pub(super) port: Arc<Port>,
    pub forwards: Arc<Forwards>,
    stop: Arc<Stop>,
    ended: Mutex<Receiver<()>>,
}

impl Attached {
    /// Whether its hypervisor is there.
    pub fn connected(&self) -> bool {
        self.stop.live.lock().unwrap().is_some()
    }

    /// The MAC address it uses, once it has said something.
    pub fn mac(&self) -> Option<Mac> {
        Some(self.port.guest.lock().unwrap().0).filter(|m| *m != UNKNOWN)
    }

    /// The IPv6 address that it uses, once it is known.
    pub fn ip6(&self) -> Option<Ipv6Addr> {
        *self.port.guest6.lock().unwrap()
    }

    /// For what it opens from now on, before those of the network.
    pub fn set_rules(&self, rules: Vec<Rule>) {
        *self.port.rules.write().unwrap() = rules;
    }

    pub fn rules(&self) -> Vec<Rule> {
        self.port.rules.read().unwrap().clone()
    }

    /// Ends its connections and frees its address and socket.
    pub fn detach(&self) {
        self.stop.stop();
        // Not forever: this may be called from something that a device in this
        // program waits for.
        let _ = self.ended.lock().unwrap().recv_timeout(Duration::from_secs(5));
    }
}

impl Switch {
    pub fn new(cfg: Config) -> Arc<Self> {
        // One descriptor per guest connection.
        os::raise_file_limit();
        if !os::probe_peek_off() {
            eprintln!(
                "netd: this system has no SO_PEEK_OFF for TCP (Linux 6.9 has): host-to-guest transfers take an extra copy"
            );
        }
        Arc::new(Switch { cfg, net: Net::new([]) })
    }

    /// For what all guests open from now on.
    pub fn set_rules(&self, rules: Vec<Rule>) {
        *self.net.rules.write().unwrap() = rules;
    }

    pub fn rules(&self) -> Vec<Rule> {
        self.net.rules.read().unwrap().clone()
    }

    /// Serves a guest until it is detached, or until the socket that it came
    /// with ends; `gone` is called then.
    pub fn attach(
        self: &Arc<Self>,
        link: Link,
        source: Source,
        ip: Ipv4Addr,
        rules: Vec<Rule>,
        gone: impl FnOnce() + Send + 'static,
    ) -> io::Result<Attached> {
        let once = !matches!(source, Source::Path { once: false, .. });
        let mut first = Some(match source {
            Source::Path { path, .. } => (Place::bind(&path, link)?, Some(path)),
            Source::Socket(fd) => (Place::Connected(fd), None),
        });
        let (wait, wake) = os::signal()?;
        let stop = Arc::new(Stop { set: AtomicBool::new(false), wait, wake, live: Mutex::default() });
        let forwards = Arc::new(Forwards::default());
        let port = self.net.add(ip, rules);
        let (end, ended) = std::sync::mpsc::channel();
        let g =
            Attached { port: port.clone(), forwards: forwards.clone(), stop: stop.clone(), ended: Mutex::new(ended) };
        let sw = self.clone();
        let id = port.id;
        let serve = move || {
            os::block_sigpipe();
            let path = first.as_ref().and_then(|f| f.1.clone());
            let name = path.clone().unwrap_or_else(|| ip.to_string());
            let mut next = first.take().map(|f| f.0);
            while !stop.set.load(Ordering::SeqCst) {
                let place = match (next.take(), &path) {
                    (Some(p), _) => Ok(p),
                    (None, Some(path)) if !once => Place::bind(path, link),
                    _ => break,
                };
                if let (Ok(p), Some(path), false) = (&place, &path, once) {
                    next = p.again(path);
                }
                let served = place.and_then(|p| serve_once(&sw, link, p, &port, forwards.clone(), &stop));
                *stop.live.lock().unwrap() = None;
                sw.net.detach(id);
                if let Err(e) = served
                    && !stop.set.load(Ordering::SeqCst)
                {
                    eprintln!("netd: {name}: {e}");
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
            sw.net.remove(id);
            if let Some(path) = path {
                remove_socket(&path);
            }
            // `detach` returns then: nothing may listen for the guest any more.
            drop(forwards);
            drop(end);
            gone();
        };
        std::thread::Builder::new().name("netd-guest".into()).spawn(serve).inspect_err(|_| self.net.remove(id))?;
        Ok(g)
    }
}

/// Where the hypervisor is, or will be.
pub enum Place {
    Listening(vm::socket::Listening),
    Connected(OwnedFd),
}

impl Place {
    fn bind(path: &str, link: Link) -> io::Result<Self> {
        remove_socket(path);
        let l = vm::socket::Listening::bind(path, link == Link::Dgram)?;
        eprintln!("netd: {} listening on {path}", socket_name(link));
        Ok(Place::Listening(l))
    }

    /// The same place for the next hypervisor, which may come before netd is
    /// done with the last one: it waits then, instead of being refused.
    fn again(&self, path: &str) -> Option<Self> {
        match self {
            Place::Listening(vm::socket::Listening::Stream(l)) if std::fs::symlink_metadata(path).is_ok() => {
                Some(Place::Listening(vm::socket::Listening::Stream(l.try_clone().ok()?)))
            }
            _ => None,
        }
    }
}

/// The option of netd that asks for it.
fn socket_name(link: Link) -> &'static str {
    match link {
        Link::VhostUser => "vhost-user-net",
        Link::Stream => "net-stream",
        Link::Dgram => "net-dgram",
        Link::Vz => "net-vz",
    }
}

/// Makes room for a socket; other files stay.
pub fn remove_socket(path: &str) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
    }
}

pub fn serve_once(
    sw: &Switch,
    link: Link,
    place: Place,
    port: &Arc<Port>,
    forwards: Arc<Forwards>,
    stop: &Stop,
) -> io::Result<()> {
    // Sockets carry a single queue.
    let pairs = if link == Link::VhostUser { MAX_PAIRS } else { 1 };
    let workers = (0..pairs)
        .map(|p| {
            let mut dev = Dev::new(&sw.cfg, sw.net.clone(), port.clone(), p, forwards.clone())?;
            dev.bounce = link != Link::VhostUser;
            Ok(Worker::new(dev))
        })
        .collect::<io::Result<Vec<_>>>()?;
    if let Place::Listening(l) = &place
        && !os::wait_readable(l.fd(), stop.wait.as_raw_fd())?
    {
        return Ok(());
    }
    // Only one frontend at a time; others wait until it leaves.
    let run: Box<dyn FnOnce() -> io::Result<()>> = if matches!(link, Link::Stream | Link::Dgram) {
        let carrier = match place {
            Place::Listening(l) => vm::socket::Carrier::accept(l)?,
            Place::Connected(fd) => vm::socket::Carrier::new(fd)?,
        };
        stop.connected(carrier.fd())?;
        let worker = &workers[0];
        Box::new(move || carrier.run(worker, &stop.set))
    } else {
        let s = match place {
            Place::Listening(vm::socket::Listening::Stream(l)) => l.accept()?.0,
            Place::Connected(fd) => {
                os::set_blocking(fd.as_raw_fd())?;
                fd.into()
            }
            Place::Listening(_) => unreachable!("bound as a stream"),
        };
        os::no_sigpipe(&s);
        stop.connected(s.as_raw_fd())?;
        let workers = &workers;
        match link {
            #[cfg(target_os = "macos")]
            Link::Vz => Box::new(move || vm::vz::server::run(&s, &workers[0])),
            Link::VhostUser => Box::new(move || vm::vhost::Session::new(workers).run(&s)),
            _ => return Err(io::ErrorKind::Unsupported.into()),
        }
    };
    let ended = std::thread::scope(|s| {
        let threads = workers.iter().try_for_each(|w| {
            std::thread::Builder::new().name("netd-worker".into()).spawn_scoped(s, || w.run()).map(drop)
        });
        let ended = threads.and_then(|()| run());
        workers.iter().for_each(Worker::stop);
        ended
    });
    // Loans in there would keep the guest's memory.
    port.pairs.iter().for_each(|p| p.inbox.reset(None));
    ended
}
