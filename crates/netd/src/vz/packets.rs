//! Packets through the framework's functions. It hands them out one by one, at
//! 1.5 microseconds or more for each, so this is only for what `guest` cannot do.

use super::framework::{Element, Framework, Queue};
use super::memory::Shared;
use super::ring::{Name, SIZE};
use crate::engine::vz::SLOT;

/// Of virtio-net, in front of each packet.
pub(super) const HEADER: usize = 12;
/// Packets after which netd is told.
const BATCH: usize = 8;

/// Packets of the guest that netd works on.
pub(super) struct Held([Option<Element>; SIZE]);

impl Default for Held {
    fn default() -> Self {
        Held([const { None }; SIZE])
    }
}

impl Held {
    pub fn keep(&mut self, name: Name, e: Element) {
        self.0[name.index()] = Some(e);
    }

    /// Gives back what netd is done with.
    pub fn give_back(&mut self, fw: Framework, s: &mut Shared) -> bool {
        let mut any = false;
        while let Some((id, _)) = s.tx.first() {
            s.tx.done();
            let Some(name) = Name::new(id) else { continue };
            if let Some(e) = self.0[name.index()].take() {
                fw.give_back(e);
                s.free.push(name);
                any = true;
            }
        }
        any
    }

    /// Those that netd still had when it left. They are lost, as on a real network.
    pub fn drain(&mut self) -> impl Iterator<Item = Element> {
        self.0.iter_mut().filter_map(Option::take)
    }

    pub fn transmit(&mut self, fw: Framework, s: &mut Shared) -> bool {
        let mut any = self.give_back(fw, s);
        let mut n = 0;
        while let Some(&name) = s.free.last() {
            let Some(e) = fw.next(Queue::Tx) else { break };
            any = true;
            if pass(fw, s, name, &e) {
                s.free.pop();
                self.keep(name, e);
            } else {
                fw.give_back(e);
            }
            n += 1;
            if n % BATCH == 0 {
                s.tx.publish();
            }
        }
        s.tx.publish();
        any
    }
}

/// Names the parts of a packet from the guest, or copies it if that fails.
fn pass(fw: Framework, s: &mut Shared, name: Name, e: &Element) -> bool {
    if fw.readable(e) <= HEADER || fw.readable(e) > SLOT as usize {
        return false;
    }
    match s.list_of(fw, name, e) {
        Some(l) => {
            s.offer_list(name, l);
            true
        }
        None => s.offer_copy(fw, name, e).is_some(),
    }
}

/// The guest's receive buffers. It offers up to 16 MB, so in their order each
/// would have left the caches when its turn comes: 2 to 3 times slower here and
/// for the guest. Its latest are those it has just worked with.
#[derive(Default)]
pub(super) struct Buffers {
    list: Vec<Element>,
    /// The guest has no more.
    pub dry: bool,
}

impl Buffers {
    fn refill(&mut self, fw: Framework) {
        while self.list.len() < SIZE {
            let Some(e) = fw.next(Queue::Rx) else { break };
            self.list.push(e);
        }
    }

    pub fn drain(&mut self) -> impl Iterator<Item = Element> {
        self.list.drain(..)
    }

    /// `merge`: a packet may take several buffers.
    pub fn receive(&mut self, fw: Framework, s: &mut Shared, merge: bool) -> bool {
        let mut any = false;
        self.dry = false;
        let mut n = 0;
        while let Some((id, len)) = s.rx.first() {
            let len = len as usize;
            self.refill(fw);
            let have = self.list.len();
            let (mut k, mut room) = (0, 0);
            while room < len && k < have && (k == 0 || merge) {
                k += 1;
                room += fw.writable(&self.list[have - k]);
            }
            if have == 0 || (merge && room < len && have < SIZE) {
                self.dry = true;
                break;
            }
            s.rx.done();
            any = true;
            n += 1;
            let Some(from) = s.slot(id) else { continue };
            if len > HEADER && len <= SLOT as usize && len <= room {
                self.fill(fw, from, len, k);
            }
            s.offer_slot(id);
            if n % BATCH == 0 {
                s.rx.publish();
            }
        }
        s.rx.publish();
        any
    }

    /// Copies a packet to the latest `k` buffers.
    fn fill(&mut self, fw: Framework, mut from: *mut u8, len: usize, k: usize) {
        // SAFETY: within the slot, whose size was checked.
        unsafe { from.add(10).cast::<u16>().write_unaligned(k as u16) };
        let used = self.list.len() - k;
        let mut left = len;
        for e in self.list[used..].iter().rev() {
            let part = left.min(fw.writable(e));
            fw.write(e, from, part);
            from = unsafe { from.add(part) };
            left -= part;
        }
        for e in self.list.drain(used..).rev() {
            fw.give_back(e);
        }
    }
}
