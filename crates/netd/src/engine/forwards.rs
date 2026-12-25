//! Ports of the host that lead to a guest, and connections that netd itself opens to one.

use super::*;

/// What a port of the host is forwarded for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    #[default]
    Tcp,
    Udp,
}

impl Proto {
    pub fn is_tcp(&self) -> bool {
        *self == Proto::Tcp
    }
}

/// A port of the host.
pub enum Listener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl From<TcpListener> for Listener {
    fn from(l: TcpListener) -> Self {
        Listener::Tcp(l)
    }
}

impl From<UdpSocket> for Listener {
    fn from(s: UdpSocket) -> Self {
        Listener::Udp(s)
    }
}

impl Listener {
    pub fn bind(proto: Proto, addr: SocketAddr) -> io::Result<Self> {
        Ok(match proto {
            Proto::Tcp => {
                let l = TcpListener::bind(addr)?;
                // Connections inherit it. Far away peers have smaller ones anyway.
                os::set_segment(l.as_raw_fd(), segment(&Ipv4Addr::UNSPECIFIED.into(), OUR_MSS));
                Listener::Tcp(l)
            },
            Proto::Udp => Listener::Udp(UdpSocket::bind(addr)?),
        })
    }

    pub fn addr(&self) -> io::Result<(Proto, SocketAddr)> {
        Ok(match self {
            Listener::Tcp(l) => (Proto::Tcp, l.local_addr()?),
            Listener::Udp(s) => (Proto::Udp, s.local_addr()?),
        })
    }

    pub fn fd(&self) -> RawFd {
        match self {
            Listener::Tcp(l) => l.as_raw_fd(),
            Listener::Udp(s) => s.as_raw_fd(),
        }
    }
}

/// Host listeners and the guest port each leads to.
#[derive(Default)]
pub struct Forwards {
    pub list: Mutex<Vec<Arc<Forward>>>,
    /// Connections that begin here.
    pub dials: Mutex<Vec<Dial>>,
    /// The number of the last of either that was added.
    pub last: AtomicU64,
    /// The worker that accepts for all, while there is one.
    pub waker: Mutex<Option<Arc<Waker>>>,
}

/// A port of the guest, at its IPv4 address or the IPv6 one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct To {
    pub port: u16,
    pub ip6: bool,
}

impl From<u16> for To {
    fn from(port: u16) -> Self {
        To { port, ip6: false }
    }
}

pub struct Forward {
    pub id: ForwardId,
    pub listener: Listener,
    pub to: To,
}

pub struct Dial {
    id: ForwardId,
    pub stream: TcpStream,
    pub to: To,
    /// Told when the guest accepts; dropped if it does not.
    pub opened: SyncSender<()>,
}

impl Forwards {
    /// Takes over a listener whose connections, or datagrams, go `to` a port of
    /// the guest.
    pub fn add(&self, listener: impl Into<Listener>, to: impl Into<To>) -> io::Result<()> {
        let (listener, to) = (listener.into(), to.into());
        match &listener {
            Listener::Tcp(l) => l.set_nonblocking(true)?,
            Listener::Udp(s) => {
                os::large_datagrams(s);
                s.set_nonblocking(true)?;
            }
        }
        let mut list = self.list.lock().unwrap();
        let id = self.last.load(Ordering::SeqCst) + 1;
        list.push(Arc::new(Forward { id: ForwardId(id), listener, to }));
        self.last.store(id, Ordering::SeqCst);
        drop(list);
        self.wake();
        Ok(())
    }

    fn wake(&self) {
        if let Some(w) = &*self.waker.lock().unwrap() {
            w.wake();
        }
    }

    /// Connects to a port of the guest.
    pub fn dial(&self, to: impl Into<To>, timeout: Duration) -> io::Result<TcpStream> {
        let (ours, stream) = os::tcp_pair()?;
        stream.set_nonblocking(true)?;
        let (opened, wait) = std::sync::mpsc::sync_channel(1);
        let id = {
            // Its lock is what keeps the numbers in order.
            let _list = self.list.lock().unwrap();
            let id = self.last.load(Ordering::SeqCst) + 1;
            self.dials.lock().unwrap().push(Dial { id: ForwardId(id), stream, to: to.into(), opened });
            self.last.store(id, Ordering::SeqCst);
            id
        };
        self.wake();
        match wait.recv_timeout(timeout) {
            Ok(()) => Ok(ours),
            Err(RecvTimeoutError::Disconnected) => Err(io::ErrorKind::ConnectionRefused.into()),
            Err(RecvTimeoutError::Timeout) => {
                self.dials.lock().unwrap().retain(|d| d.id != ForwardId(id));
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }

    /// Where it listens, and the guest's ports.
    pub fn list(&self) -> Vec<((Proto, SocketAddr), To)> {
        self.list.lock().unwrap().iter().filter_map(|f| Some((f.listener.addr().ok()?, f.to))).collect()
    }

    /// Stops listening on `addr`; connections stay. Returns false if there is
    /// no such forward.
    pub fn remove(&self, proto: Proto, addr: SocketAddr) -> bool {
        let mut list = self.list.lock().unwrap();
        let n = list.len();
        // Closing it also ends the watch.
        list.retain(|f| f.listener.addr().ok() != Some((proto, addr)));
        list.len() < n
    }
}
