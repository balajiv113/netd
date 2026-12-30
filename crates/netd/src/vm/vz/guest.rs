//! PRIVATE: the fast way, through the guest's own queues.
//!
//! The framework names packets and buffers one by one, at 1.5 microseconds or
//! more for each, and keeps to itself where the guest's buffers are. But the
//! queues are in the guest's memory, as the virtio standard has them. So here
//! netd is told of packets straight from there, and fills the guest's buffers
//! itself.
//!
//! The framework still has to know what was used, as it keeps count and
//! interrupts the guest. A run of packets is made to look like one that has all
//! their descriptors: we link them, take that one from the framework, mark what
//! is behind its first descriptor as used, and return it. The guest waits for
//! the first one and so sees all of them at once.
//!
//! None of this is promised by Apple. What it relies on:
//!
//! 1. The framework offers packed queues, and reads a descriptor from the guest's
//!    memory only when `nextElement` gets to it.
//! 2. An element that it returns is written to the first descriptor of its
//!    chain, with the length that was written through it.
//! 3. It counts the descriptors of a chain by their NEXT flags, and goes on
//!    behind them.
//!
//! If a queue is not found (1), `packets` does the work, slower. If the framework
//! does not follow (2, 3), the queue is `Broken`, and the same happens from then
//! on. `NETD_VZ_SEARCH=0` turns all of this off, and `break` breaks it after a
//! while, for tests. See docs/private.md.

use std::collections::VecDeque;
use std::sync::OnceLock;
use std::sync::atomic::{Ordering, fence};

use super::device::warn;
use super::framework::{Element, Framework};
use super::memory::{Ram, Shared};
use super::packets::Held;
use super::ring::{AVAIL, Name, Packed, PackedRing, Place, SIZE, USED};
use super::system;
use crate::vm::virtio::{Desc, Features, INDIRECT, NEXT, Queue, VNET, WRITE};

/// Something unexpected: what is here cannot be used any more.
#[derive(Debug)]
pub(super) struct Broken(pub &'static str);

/// Packets behind one that takes longer until they are given back one by one.
const STUCK: usize = 64;
const CANDIDATES: usize = 8;
/// Runs of buffers until it breaks, if that is wanted.
const BREAK: u32 = 2000;

/// What NETD_VZ_SEARCH says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wanted {
    Yes,
    No,
    Break,
}

fn wanted() -> Wanted {
    static WANTED: OnceLock<Wanted> = OnceLock::new();
    *WANTED.get_or_init(|| match std::env::var("NETD_VZ_SEARCH").as_deref() {
        Ok("0") => Wanted::No,
        Ok("break") => Wanted::Break,
        _ => Wanted::Yes,
    })
}

/// Whether queues are looked for at all.
pub(super) fn is_on() -> bool {
    wanted() != Wanted::No
}

/// Whether a queue of this size can be looked for.
pub(super) fn can_search(features: Features, size: u16) -> bool {
    is_on() && features.has(Features::PACKED) && usize::from(size) <= SIZE
}

// Search

/// Places in the guest's memory that look like the queue.
struct Candidates {
    list: Vec<PackedRing>,
}

impl Candidates {
    /// Looks for a queue that nothing was used of yet by its first descriptor.
    fn search(ram: Ram, size: u16, matches: impl Fn(PackedRing) -> bool) -> Self {
        let page = system::page();
        let (all, length) = (ram.size as usize, usize::from(size) * size_of::<Packed>());
        let mut list = Vec::new();
        let mut there = [0u8; 256];
        for at in (0..all).step_by(there.len() * page) {
            let n = there.len().min((all - at) / page);
            // Do not make the host allocate what the guest has never used.
            system::resident(unsafe { ram.at.add(at) }, &mut there[..n], page);
            for i in (0..n).filter(|&i| there[i] != 0) {
                let first = at + i * page;
                for p in (first..first + page).step_by(4096).filter(|p| p + length <= all) {
                    // SAFETY: inside, as was just checked.
                    let ring = unsafe { PackedRing::new(ram.at.add(p).cast(), size) };
                    if ring.flags(0) & (AVAIL | USED) == AVAIL && matches(ring) && list.len() < CANDIDATES {
                        list.push(ring);
                    }
                }
            }
        }
        Candidates { list }
    }

    /// The one that the framework has marked, after its first entry was returned.
    /// Others are what an earlier system has left behind.
    fn marked(self, what: &str) -> Option<PackedRing> {
        let found = self.list.iter().find(|r| r.flags(0) & (AVAIL | USED) == AVAIL | USED).copied();
        if found.is_none() {
            warn(&format!(
                "{what} queue not found ({} candidates); it will be slower, and less so with NETD_VZ_SEARCH=0",
                self.list.len()
            ));
        }
        found
    }
}

/// The descriptors that `d` stands for: its own, or a list elsewhere.
fn parts(ram: Ram, d: Packed) -> Option<impl Iterator<Item = Packed>> {
    let (list, n) = if d.flags & INDIRECT != 0 {
        let list = ram.host(d.addr, d.len).filter(|_| d.addr.is_multiple_of(8))?;
        (list.cast::<Packed>().cast_const(), d.len as usize / size_of::<Packed>())
    } else {
        (std::ptr::null(), 1)
    };
    // Each is read once: the guest may change it.
    Some((0..n).map(move |i| if list.is_null() { d } else { unsafe { list.add(i).read_volatile() } }))
}

/// Whether the first packet of a queue has these contents.
fn has_packet(ram: Ram, ring: PackedRing, mut packet: &[u8]) -> bool {
    for slot in 0..ring.size {
        let d = ring.read(slot);
        let Some(parts) = parts(ram, d) else { return false };
        for s in parts {
            let len = s.len as usize;
            let Some(at) = ram.host(s.addr, s.len) else { return false };
            if s.flags & WRITE != 0 || len == 0 || len > packet.len() || !system::same(at, &packet[..len]) {
                return false;
            }
            packet = &packet[len..];
        }
        if d.flags & NEXT == 0 {
            return packet.is_empty();
        }
    }
    false
}

// Transmit

/// The guest's queue of packets for us.
#[derive(Default)]
pub(super) enum Tx {
    #[default]
    New,
    /// The first packet is with netd, and then tells which one is the queue.
    /// Then there is where the second one will be.
    Checking(Checking),
    Found(Box<Transmit>),
    NotFound,
}

pub(super) struct Checking {
    candidates: Candidates,
    second: Place,
}

impl Tx {
    /// Takes the first packet, and looks for it in the guest's memory. Nothing
    /// else is taken until it is back.
    pub fn first(fw: Framework, s: &mut Shared, held: &mut Held, ram: Ram, size: u16) -> Option<Self> {
        let e = fw.next(Queue::Tx)?;
        let name = s.free.pop()?;
        let Some(packet) = s.offer_copy(fw, name, &e) else {
            s.free.push(name);
            fw.give_back(e);
            return Some(Tx::NotFound);
        };
        let candidates = Candidates::search(ram, size, |r| has_packet(ram, r, packet));
        let mut second = Place { slot: 0, wrap: true };
        while let Some(r) = candidates.list.first() {
            let more = r.flags(second.slot) & NEXT != 0;
            second.step(size);
            if !more || second.slot == 0 {
                break;
            }
        }
        held.keep(name, e);
        s.tx.publish();
        Some(Tx::Checking(Checking { candidates, second }))
    }
}

impl Checking {
    /// The first packet is back.
    pub fn decide(self) -> Tx {
        match self.candidates.marked("transmit") {
            Some(ring) => Tx::Found(Box::new(Transmit {
                ring,
                peek: self.second,
                armed: false,
                packets: [const { Packet { at: Place { slot: 0, wrap: false }, n: 0, id: 0, done: false, element: None } };
                    SIZE],
                waiting: VecDeque::with_capacity(SIZE),
                named: 0,
                batch: Vec::with_capacity(SIZE),
            })),
            None => Tx::NotFound,
        }
    }
}

/// A packet from the guest that netd works on: its place in the queue, and what
/// the framework calls it once asked.
struct Packet {
    at: Place,
    /// Descriptors, and the guest's name for the last one.
    n: u16,
    id: u16,
    done: bool,
    element: Option<Element>,
}

pub(super) struct Transmit {
    ring: PackedRing,
    /// Of the next packet.
    peek: Place,
    /// The guest notifies of that one.
    armed: bool,
    packets: [Packet; SIZE],
    /// Packets without an element, in the guest's order.
    waiting: VecDeque<Name>,
    /// Packets with one.
    named: usize,
    batch: Vec<Name>,
}

impl Transmit {
    /// Whether there may be something to do.
    pub fn peek(&self, free: &[Name]) -> bool {
        !free.is_empty() && self.ring.offered(self.peek).is_some()
    }

    /// Passes what the guest has queued to netd.
    fn take(&mut self, fw: Framework, s: &mut Shared, ram: Ram) -> Result<bool, Broken> {
        let had = self.waiting.len();
        while let Some(&name) = s.free.last() {
            let Some(mut d) = self.ring.offered(self.peek) else { break };
            let mut p = Packet { at: self.peek, n: 0, id: 0, done: false, element: None };
            let mut list = s.list(name);
            let mut good = true;
            loop {
                let more = d.flags & NEXT != 0;
                if more && p.n == self.ring.size {
                    return Err(Broken("endless packet"));
                }
                p.id = d.id;
                p.n += 1;
                self.peek.step(self.ring.size);
                good = good
                    && parts(ram, d).is_some_and(|mut parts| {
                        parts.all(|q| {
                            q.flags & WRITE == 0
                                && ram.host(q.addr, q.len).is_some()
                                && list.push(q.addr, q.len).is_ok()
                        })
                    });
                if !more {
                    break;
                }
                d = self.ring.read(self.peek.slot);
            }
            s.free.pop();
            self.waiting.push_back(name);
            p.done = !good || !list.plausible();
            if !p.done {
                s.offer_list(name, list);
            }
            self.packets[name.index()] = p;
        }
        if self.waiting.len() == had {
            return Ok(false);
        }
        s.tx.publish();
        // Has the framework stop the guest's notifications.
        if std::mem::take(&mut self.armed) {
            self.name(fw, 1)?;
        }
        Ok(true)
    }

    /// Has the framework name the next `n` packets one by one; `batch` has them.
    fn name(&mut self, fw: Framework, n: usize) -> Result<(), Broken> {
        self.batch.clear();
        for _ in 0..n {
            let Some(name) = self.waiting.front().copied() else { break };
            let e = fw.next(Queue::Tx).ok_or(Broken("a packet vanished"))?;
            self.waiting.pop_front();
            self.set_element(name, e);
            self.batch.push(name);
        }
        Ok(())
    }

    fn set_element(&mut self, name: Name, e: Element) {
        self.packets[name.index()].element = Some(e);
        self.named += 1;
    }

    fn give_back_named(&mut self, fw: Framework, free: &mut Vec<Name>, name: Name) {
        if let Some(e) = self.packets[name.index()].element.take() {
            fw.give_back(e);
            self.named -= 1;
            free.push(name);
        }
    }

    /// Gives back the first `n` that wait. None before them may be left.
    fn give_back_waiting(&mut self, fw: Framework, free: &mut Vec<Name>, n: usize) -> Result<(), Broken> {
        let (first, last) = (&self.packets[self.waiting[0].index()], &self.packets[self.waiting[n - 1].index()]);
        let size = self.ring.size;
        let tail = (last.at.slot + last.n - 1) % size;
        let mut at = first.at.slot;
        while at != tail {
            self.ring.change_flags(at, |f| f & !INDIRECT | NEXT);
            at = (at + 1) % size;
        }
        self.ring.change_flags(tail, |f| f & !(INDIRECT | NEXT));
        self.ring.set_id(tail, first.id);
        fence(Ordering::SeqCst);
        let e = fw.next(Queue::Tx).ok_or(Broken("packets vanished"))?;
        for (i, name) in self.waiting.drain(..n).enumerate() {
            free.push(name);
            let p = &self.packets[name.index()];
            if i > 0 {
                self.ring.set_used(p.at, p.id, 0);
            }
        }
        fence(Ordering::SeqCst);
        fw.give_back(e);
        self.armed = false;
        Ok(())
    }

    /// Gives back what netd is done with: together if that is possible.
    fn give_back(&mut self, fw: Framework, s: &mut Shared, sleep: bool) -> Result<bool, Broken> {
        let mut any = false;
        while let Some((id, _)) = s.tx.first() {
            s.tx.done();
            any = true;
            if let Some(name) = Name::new(id) {
                self.packets[name.index()].done = true;
                self.give_back_named(fw, &mut s.free, name);
            }
        }
        let done = |t: &Self, name: &Name| t.packets[name.index()].done;
        let n = self.waiting.iter().take_while(|name| done(self, name)).count();
        if n > 0 && self.named == 0 {
            self.give_back_waiting(fw, &mut s.free, n)?;
            any = true;
        }
        let mut n = self.waiting.len();
        if n == 0 || (self.named == 0 && !sleep && n <= STUCK) {
            return Ok(any);
        }
        // The first one takes longer than others, so all get names, and go back
        // one by one. Before sleeping, too: only a queue that the framework finds
        // empty makes the guest notify.
        while !sleep && n > 0 && !done(self, &self.waiting[n - 1]) {
            n -= 1;
        }
        self.name(fw, n)?;
        for i in 0..self.batch.len() {
            let name = self.batch[i];
            if done(self, &name) {
                self.give_back_named(fw, &mut s.free, name);
            }
        }
        Ok(any)
    }

    pub fn work(&mut self, fw: Framework, s: &mut Shared, ram: Ram, sleep: bool) -> Result<bool, Broken> {
        let mut any = self.give_back(fw, s, sleep)?;
        any |= self.take(fw, s, ram)?;
        while sleep && !self.armed {
            self.name(fw, self.waiting.len())?;
            let Some(e) = fw.next(Queue::Tx) else {
                self.armed = true;
                break;
            };
            // Came just now.
            if !self.take(fw, s, ram)? {
                return Err(Broken("unexpected packet"));
            }
            if let Some(name) = self.waiting.pop_front() {
                self.set_element(name, e);
            }
            any = true;
        }
        Ok(any)
    }

    /// Netd has left. What it had goes back.
    pub fn take_back(&mut self, fw: Framework) {
        if let Err(Broken(e)) = self.name(fw, self.waiting.len()) {
            warn(e);
        }
        for p in &mut self.packets {
            if let Some(e) = p.element.take() {
                fw.give_back(e);
            }
        }
        self.forget();
    }

    fn forget(&mut self) {
        self.waiting.clear();
        self.named = 0;
        self.armed = false;
    }

    /// The guest is gone.
    pub fn elements(&mut self) -> impl Iterator<Item = Element> {
        self.forget();
        self.packets.iter_mut().filter_map(|p| p.element.take())
    }

    /// Drops a packet that the framework has just handed out.
    pub fn skip(&mut self) {
        loop {
            let more = self.ring.read(self.peek.slot).flags & NEXT != 0;
            self.peek.step(self.ring.size);
            if !more {
                break;
            }
        }
    }
}

// Receive

/// The guest's queue of buffers.
#[derive(Default)]
pub(super) enum Rx {
    #[default]
    New,
    Found(Box<Receive>),
    NotFound,
}

pub(super) struct Receive {
    ring: PackedRing,
    /// The guest's buffers from `at` to `peek` are lent to netd.
    at: Place,
    peek: Place,
    lent: u16,
    /// It has got some since this was looked at.
    pub fed: bool,
    /// For tests: runs of buffers until this breaks.
    left: Option<u32>,
    /// As they were, by their slots.
    was: [Packed; SIZE],
}

impl Rx {
    /// None if there are no buffers yet.
    pub fn find(fw: Framework, ram: Ram, size: u16) -> Option<Self> {
        let e = fw.next(Queue::Rx)?;
        // Given back at once: too short to be a packet.
        let mark: [u8; VNET] = system::random();
        let mut candidates = Candidates { list: Vec::new() };
        if fw.writable(&e) >= mark.len() && fw.write(&e, mark.as_ptr(), mark.len()) {
            candidates = Candidates::search(ram, size, |r| {
                let d = r.read(0);
                d.flags & (WRITE | NEXT | INDIRECT) == WRITE
                    && d.len as usize >= mark.len()
                    && ram.host(d.addr, d.len).is_some_and(|at| system::same(at, &mark))
            });
        }
        fw.give_back(e);
        let second = Place { slot: 1 % size, wrap: size > 1 };
        Some(candidates.marked("receive").map_or(Rx::NotFound, |ring| {
            Rx::Found(Box::new(Receive {
                ring,
                at: second,
                peek: second,
                lent: 0,
                fed: false,
                left: (wanted() == Wanted::Break).then_some(BREAK),
                was: [Packed { addr: 0, len: 0, id: 0, flags: 0 }; SIZE],
            }))
        }))
    }
}

impl Receive {
    /// Whether there may be something to do.
    pub fn peek(&self) -> bool {
        self.lent < self.ring.size / 2 && self.ring.offered(self.peek).is_some()
    }

    /// Whether netd should get more soon.
    pub fn few(&self) -> bool {
        self.lent < self.ring.size / 4
    }

    /// Another netd has none yet.
    pub fn start_over(&mut self) {
        self.peek = self.at;
        self.lent = 0;
    }

    /// Lends netd what the guest offers; true if that was something.
    pub fn lend(&mut self, s: &mut Shared, ram: Ram) -> Result<bool, Broken> {
        let had = self.lent;
        while self.lent < self.ring.size {
            let Some(d) = self.ring.offered(self.peek) else { break };
            let name = Name::new(self.peek.slot.into()).ok_or(Broken("receive queue too large"))?;
            if d.flags & (WRITE | NEXT | INDIRECT) != WRITE || ram.host(d.addr, d.len).is_none() {
                return Err(Broken("unexpected receive buffer"));
            }
            self.was[name.index()] = d;
            s.rx.offer(name, Desc { addr: d.addr, len: d.len, flags: WRITE, next: 0 });
            self.lent += 1;
            self.peek.step(self.ring.size);
        }
        s.rx.publish();
        self.fed |= self.lent > had;
        Ok(self.lent > had)
    }

    /// Netd has filled buffers in their order, and publishes whole packets.
    pub fn work(&mut self, fw: Framework, s: &mut Shared, ram: Ram) -> Result<bool, Broken> {
        let n = s.rx.ready();
        if n == 0 {
            return self.lend(s, ram);
        }
        if n > self.lent {
            return Err(Broken("netd used more than it had"));
        }
        let size = self.ring.size;
        let first = self.was[usize::from(self.at.slot)];
        let mut lens = [0; SIZE];
        let mut at = self.at.slot;
        for i in 0..n {
            let was = self.was[usize::from(at)];
            match s.rx.first() {
                Some((id, len)) if id == u32::from(at) && len <= was.len => lens[usize::from(i)] = len,
                _ => return Err(Broken("netd used the wrong buffer")),
            }
            s.rx.done();
            if i + 1 < n {
                self.ring.change_flags(at, |_| was.flags | NEXT);
            } else {
                self.ring.set_id(at, first.id);
            }
            at = (at + 1) % size;
        }
        fence(Ordering::SeqCst);
        let e = fw.next(Queue::Rx).ok_or(Broken("buffers vanished"))?;
        // Copies the data onto itself, which costs nothing and records the length.
        let from = ram.host(first.addr, first.len).ok_or(Broken("a buffer moved"))?;
        let mut good = lens[0] == 0 || fw.write(&e, from, lens[0] as usize);
        if let Some(left) = &mut self.left {
            *left = left.saturating_sub(1);
            good &= *left > 0;
        }
        for (i, len) in lens[..usize::from(n)].iter().enumerate() {
            if i > 0 {
                self.ring.set_used(self.at, self.was[usize::from(self.at.slot)].id, *len);
            }
            self.at.step(size);
        }
        fence(Ordering::SeqCst);
        fw.give_back(e);
        self.lent -= n;
        if !good {
            // A packet is lost, but the guest's queue is as it should be.
            return Err(Broken("cannot fill a buffer"));
        }
        self.lend(s, ram)?;
        Ok(true)
    }
}
