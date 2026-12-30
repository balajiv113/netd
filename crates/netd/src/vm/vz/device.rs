//! A device's life: the guest comes and goes, and so does netd.

use std::cell::Cell;
use std::ffi::{CStr, CString, c_void};
use std::io::Write;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use super::framework::Framework;
use super::guest::{Broken, Rx, Tx, can_search};
use super::layout::{self, MAGIC, is_ours};
use super::memory::{Ram, Shared};
use super::packets::{Buffers, Held};
use super::system::{self, Dispatch, Lock, Watch};
use crate::system as os;
use crate::vm::virtio::{Features, Queue};

/// How long to look for more work before sleeping, which is long enough for the
/// next request.
const SPIN: Duration = Duration::from_micros(50);
/// How long to keep the framework from calling us at most.
const TURN: Duration = Duration::from_millis(5);
const RETRY: Duration = Duration::from_millis(200);
/// How often to look for buffers of the guest.
const LOOK: (Duration, Duration) = (Duration::from_micros(100), Duration::from_millis(10));

pub(super) fn warn(what: &str) {
    eprintln!("netd_vz: {what}");
}

/// What netd is to send next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    Hello,
    Go,
    /// Nothing: packets flow.
    Ready,
}

/// A connection to netd.
struct Link {
    /// Hears from its socket, and from its descriptor for `Shared`.
    _sock: Watch,
    call: Option<Watch>,
}

/// The guest's driver is ready, with these sizes of its queues.
#[derive(Clone, Copy)]
struct Up {
    features: Features,
    rx: u16,
    tx: u16,
}

struct Inner {
    path: CString,
    fw: Framework,
    queue: Dispatch,
    /// Whoever holds it can use shared memory and the guest's, if `expect` says
    /// `Ready`; that and what follows it change with it held.
    life: Lock,
    expect: Expect,
    shared: Option<Shared>,

    up: Option<Up>,
    link: Option<Link>,
    session: u32,
    /// By netd's thread, in this program.
    pumped: bool,
    ram: Option<Ram>,
    held: Held,
    buffers: Buffers,
    rx: Rx,
    tx: Tx,
    /// Set while a timer runs, and how long the last one was.
    timer: bool,
    delay: Duration,
    /// `turn` is at work. The framework may notify us while we call it.
    turning: Cell<bool>,
    /// It did meanwhile.
    notified: Cell<bool>,
}

/// Names a device; it is never freed, as the framework does not keep those that
/// it reports to. Its functions run on the device's queue, `pump` excepted.
#[derive(Clone, Copy)]
pub(super) struct Device(*mut Inner);

impl Device {
    /// `queue` is null for the current one.
    ///
    /// # Safety
    /// `queue` must be a dispatch queue or null, and `fw` that of a device on it.
    pub unsafe fn new(path: &CStr, fw: Framework, queue: *mut c_void) -> Self {
        let queue = unsafe { Dispatch::keep(queue) };
        // What a netd outside of this program leaves to do here is little, but
        // never ends. On a fast core that would cost a quarter of the speed, as an
        // M1 has four: for netd, the host's program, and the guest's processors.
        queue.lower_priority();
        Device(Box::into_raw(Box::new(Inner {
            path: path.to_owned(),
            fw,
            queue,
            life: Lock::default(),
            expect: Expect::Hello,
            shared: None,
            up: None,
            link: None,
            session: 0,
            pumped: false,
            ram: None,
            held: Held::default(),
            buffers: Buffers::default(),
            rx: Rx::New,
            tx: Tx::New,
            timer: false,
            delay: Duration::ZERO,
            turning: Cell::new(false),
            notified: Cell::new(false),
        })))
    }

    pub fn as_ptr(self) -> *mut c_void {
        self.0.cast()
    }

    /// # Safety
    /// It has to be from `as_ptr`.
    pub unsafe fn from_ptr(p: *mut c_void) -> Self {
        Device(p.cast())
    }

    fn inner(&mut self) -> &mut Inner {
        // SAFETY: only used on the device's queue, and not while `turn` works.
        unsafe { &mut *self.0 }
    }

    pub fn start(mut self, features: Features, rx: u16, tx: u16) {
        self.inner().up = (rx > 0 && tx > 0).then_some(Up { features, rx, tx });
        self.dial();
    }

    pub fn stop(mut self) {
        let c = self.inner();
        c.up = None;
        c.disconnect();
        // The guest's memory moves when it restarts.
        c.ram = None;
        (c.rx, c.tx) = (Rx::New, Tx::New);
    }

    fn after(mut self, d: Duration, f: extern "C" fn(*mut c_void)) {
        let ctx = self.as_ptr();
        self.inner().queue.after(d, ctx, f);
    }

    pub fn turn_soon(mut self) {
        extern "C" fn run(c: *mut c_void) {
            unsafe { Device::from_ptr(c) }.turn();
        }
        let ctx = self.as_ptr();
        self.inner().queue.soon(ctx, run);
    }

    fn retry(self) {
        extern "C" fn run(c: *mut c_void) {
            unsafe { Device::from_ptr(c) }.dial();
        }
        self.after(RETRY, run);
    }

    fn dial(mut self) {
        let ctx = self.as_ptr();
        let c = self.inner();
        if c.up.is_none() || c.link.is_some() {
            return;
        }
        let Ok(s) = c.path.to_str().map_err(drop).and_then(|p| UnixStream::connect(p).map_err(drop)) else {
            return self.retry();
        };
        os::no_sigpipe(&s);
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        c.session += 1;
        // Never waits for netd: its thread may be waiting for this queue.
        let sock = Watch::new(c.queue, s.into(), ctx, c.session, |ctx, session, fd| {
            let mut c = unsafe { Device::from_ptr(ctx) };
            if session == c.inner().session && c.inner().link.is_some() {
                c.hear(fd);
            }
        });
        c.link = Some(Link { _sock: sock, call: None });
    }

    fn hear(mut self, fd: BorrowedFd) {
        let me = self.as_ptr();
        let c = self.inner();
        let next = match c.expect {
            Expect::Hello => c.greet(me, fd).map(|()| Expect::Go),
            _ => match (system::receive_byte(fd), c.expect) {
                (Ok(None), _) => return,
                (Ok(Some(_)), Expect::Go) => Ok(Expect::Ready),
                (Ok(Some(_)), e) => Ok(e),
                (Err(()), Expect::Ready) => Err("netd has left; waiting for it to come back".into()),
                (Err(()), _) => Err(String::new()),
            },
        };
        match next {
            Ok(e) => {
                let Inner { life, expect, .. } = c;
                life.with(|| *expect = e);
                if e == Expect::Ready {
                    self.turn();
                }
            }
            Err(why) => {
                if !why.is_empty() {
                    warn(&why);
                }
                c.disconnect();
                self.retry();
            }
        }
    }

    /// Does what there is to do, or has netd's thread do it.
    pub fn turn(mut self) {
        // This may come from within `work`, which has the rest for itself.
        // SAFETY: fields of their own.
        if unsafe { (*self.0).turning.get() } {
            return unsafe { (*self.0).notified.set(true) };
        }
        let c = self.inner();
        if c.up.is_none() {
            return;
        }
        if c.expect != Expect::Ready {
            return c.discard();
        }
        if c.pumped {
            if let Some(s) = &c.shared {
                s.tx.kick();
            }
            return;
        }
        let start = Instant::now();
        let mut last = start;
        loop {
            let any = self.work(false);
            let t = Instant::now();
            if any {
                last = t;
            }
            if t - start > TURN {
                // Lets the framework have its say.
                return self.turn_soon();
            }
            if t - last > SPIN {
                let more = self.work(true);
                if !(self.inner().shared.as_ref().is_some_and(|s| s.tx.ask()) | more) {
                    return;
                }
                last = t;
            }
            if self.inner().shared.is_none() {
                return;
            }
        }
    }

    /// See `Inner::work`.
    fn work(mut self, sleep: bool) -> bool {
        unsafe { (*self.0).turning.set(true) };
        let c = self.inner();
        let res = if c.expect == Expect::Ready { c.work(sleep) } else { Ok(false) };
        let look = res.is_ok() && sleep && c.wants_look();
        if let Err(Broken(what)) = &res {
            warn(&format!("{what}; the guest's network goes on, slower, without the connections it had"));
            c.disconnect();
            (c.rx, c.tx) = (Rx::NotFound, Tx::NotFound);
            self.retry();
        }
        let notified = unsafe {
            (*self.0).turning.set(false);
            (*self.0).notified.take()
        };
        if look {
            self.look_later();
        }
        res.is_ok_and(|any| any | notified)
    }

    /// The framework would tell of new buffers only when all are used, and one is
    /// not enough for a packet from another guest. So look now and then.
    fn look_later(mut self) {
        extern "C" fn run(c: *mut c_void) {
            let mut c = unsafe { Device::from_ptr(c) };
            c.inner().timer = false;
            c.turn();
        }
        let c = self.inner();
        c.timer = true;
        if let Rx::Found(q) = &mut c.rx
            && std::mem::take(&mut q.fed)
        {
            c.delay = Duration::ZERO;
        }
        c.delay = (2 * c.delay).clamp(LOOK.0, LOOK.1);
        let d = c.delay;
        self.after(d, run);
    }
}

impl Inner {
    /// Takes netd's memory, and gives it the guest's. See `server::run`.
    fn greet(&mut self, me: *mut c_void, sock: BorrowedFd) -> Result<(), String> {
        let up = self.up.ok_or("no guest")?;
        let (mut hello, mut fds) = ([0; 96], Vec::new());
        let n = os::recv_with_fds(sock.as_raw_fd(), &mut hello, &mut fds).unwrap_or(0);
        let word = |i: usize| u64::from_le_bytes(hello[8 * i..8 * i + 8].try_into().unwrap());
        let (known, size, slots) = (Features(word(1)), word(2), word(3) as u32);
        let service = CStr::from_bytes_until_nul(&hello[32..]);
        // Memory, kicks for the guest's packets and for buffers, and what netd notifies.
        let (Ok(service), Ok([memory, tx, rx, call]), true) =
            (service, <[OwnedFd; 4]>::try_from(fds), n == hello.len() && hello[..8] == *MAGIC)
        else {
            return Err("netd did not answer as expected".into());
        };
        let features = up.features.only(layout::NET);
        if !known.has(features) {
            return Err("this netd cannot handle the guest's features".into());
        }
        // Netd may leave at any time, which must not end this program.
        for fd in [&tx, &rx, &call] {
            system::keep_private(fd);
        }
        let mut shared = Shared::new(&memory, size, slots, rx, tx)?;
        self.ram = self.ram.or_else(|| Ram::find(self.fw));
        // Gives netd access to the guest's memory; packets are copied otherwise.
        shared.ram = self.ram.filter(|ram| match system::send_memory(ram.at, ram.size, service) {
            Ok(()) => true,
            Err(e) => {
                warn(&format!("cannot share the guest's memory: {e}"));
                false
            }
        });
        match &mut self.rx {
            Rx::New => {}
            Rx::NotFound => shared.offer_slots(),
            Rx::Found(q) => {
                let ram = shared.ram.ok_or("netd cannot serve this guest any more")?;
                q.start_over();
                q.lend(&mut shared, ram).map_err(|e| e.0)?;
            }
        }
        let call = Watch::new(self.queue, call, me, self.session, |ctx, session, fd| {
            os::drain(fd.as_raw_fd());
            let mut c = unsafe { Device::from_ptr(ctx) };
            if session == c.inner().session {
                c.turn();
            }
        });
        let ram = shared.ram.map_or((0, 0), |r| (r.start, r.size));
        self.life.with(|| self.shared = Some(shared));
        if let Some(l) = &mut self.link {
            l.call = Some(call);
        }
        self.pumped = is_ours(sock);
        // For its thread to call.
        let pump = if self.pumped { (pump as *const () as u64, me as u64) } else { (0, 0) };
        let mut ready = MAGIC.to_vec();
        for word in [features.0, ram.0, ram.1, pump.0, pump.1] {
            ready.extend(word.to_le_bytes());
        }
        let s = sock.try_clone_to_owned().map_err(|e| e.to_string())?;
        UnixStream::from(s).write_all(&ready).map_err(|e| format!("answering netd: {e}"))
    }

    fn disconnect(&mut self) {
        if self.link.take().is_none() {
            return;
        }
        self.life.with(|| self.expect = Expect::Hello);
        let (fw, up) = (self.fw, self.up.is_some());
        let end = |e| if up { fw.give_back(e) } else { fw.forget(e) };
        self.held.drain().for_each(end);
        if !up {
            self.buffers.drain().for_each(end);
        }
        if let Tx::Found(q) = &mut self.tx {
            if up { q.take_back(fw) } else { q.elements().for_each(end) }
        } else if up && let Tx::Checking(_) = self.tx {
            // The first packet has just gone back, so it is marked now.
            if let Tx::Checking(c) = std::mem::take(&mut self.tx) {
                self.tx = c.decide();
            }
        }
        self.life.with(|| self.shared = None);
    }

    fn transmit(&mut self, sleep: bool) -> Result<bool, Broken> {
        let Inner { fw, shared: Some(s), up: Some(up), held, tx, .. } = self else { return Ok(false) };
        let fw = *fw;
        let mut any = false;
        if let Tx::New = tx {
            match s.ram.filter(|_| can_search(up.features, up.tx)) {
                Some(ram) => {
                    let Some(next) = Tx::first(fw, s, held, ram, up.tx) else { return Ok(false) };
                    *tx = next;
                    return Ok(true);
                }
                None => *tx = Tx::NotFound,
            }
        }
        if let Tx::Checking(_) = tx {
            any = held.give_back(fw, s);
            if !any {
                return Ok(false);
            }
            if let Tx::Checking(c) = std::mem::take(tx) {
                *tx = c.decide();
            }
        }
        Ok(any
            | match (tx, s.ram) {
                (Tx::Found(q), Some(ram)) => q.work(fw, s, ram, sleep)?,
                _ => held.transmit(fw, s),
            })
    }

    fn receive(&mut self) -> Result<bool, Broken> {
        let Inner { fw, shared: Some(s), up: Some(up), buffers, rx, .. } = self else { return Ok(false) };
        let fw = *fw;
        let merge = up.features.has(Features::MERGE);
        if let Rx::New = rx {
            *rx = match s.ram.filter(|_| merge && can_search(up.features, up.rx)) {
                Some(ram) => match Rx::find(fw, ram, up.rx) {
                    Some(found) => found,
                    None => return Ok(false),
                },
                None => Rx::NotFound,
            };
            match (&mut *rx, s.ram) {
                (Rx::Found(q), Some(ram)) => drop(q.lend(s, ram)?),
                _ => s.offer_slots(),
            }
        }
        match (rx, s.ram) {
            (Rx::Found(q), Some(ram)) => q.work(fw, s, ram),
            _ => Ok(buffers.receive(fw, s, merge)),
        }
    }

    /// Everything there is to do now; true if there was something. With `sleep`,
    /// for the last time before we wait to be notified.
    fn work(&mut self, sleep: bool) -> Result<bool, Broken> {
        let mut any = self.transmit(sleep)?;
        any |= self.receive()?;
        if sleep && let Some(s) = &mut self.shared {
            if let (Rx::Found(q), Some(ram)) = (&mut self.rx, s.ram) {
                any |= q.lend(s, ram)?;
            }
            // Other guests' threads fill buffers too. Without buffers, the guest
            // notifies of new ones.
            any |= s.rx.ask() && !self.buffers.dry;
        }
        Ok(any)
    }

    /// See `Device::look_later`.
    fn wants_look(&self) -> bool {
        !self.timer && matches!(&self.rx, Rx::Found(q) if q.few())
    }

    /// Without netd there is nobody to send packets to.
    fn discard(&mut self) {
        if let Tx::New | Tx::Checking(_) = self.tx {
            return; // the search needs them
        }
        while let Some(e) = self.fw.next(Queue::Tx) {
            if let Tx::Found(q) = &mut self.tx {
                q.skip();
            }
            self.fw.give_back(e);
        }
    }

    /// Whether there may be something to do. Saves entering the device's queue for
    /// nothing, which netd would do all the time. For netd's thread, with `life`
    /// held.
    fn peek(&self) -> bool {
        let (Expect::Ready, Some(s)) = (self.expect, &self.shared) else { return false };
        // Only that thread changes the rest while packets flow.
        match (&self.rx, &self.tx) {
            (Rx::Found(rx), Tx::Found(tx)) => s.rx.ready() != 0 || s.tx.ready() != 0 || tx.peek(&s.free) || rx.peek(),
            _ => true,
        }
    }
}

/// For netd's thread, if that is in this program; see `engine::dev::Pump`.
extern "C" fn pump(device: *mut c_void, sleep: bool) -> bool {
    let c = unsafe { Device::from_ptr(device) };
    // SAFETY: never freed, and see `Inner::life`.
    let (life, queue) = unsafe { (&(*c.0).life, (*c.0).queue) };
    if !sleep && !life.with(|| unsafe { (*c.0).peek() }) {
        return false;
    }
    queue.enter(|| c.work(sleep))
}
