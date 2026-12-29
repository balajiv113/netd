//! What a connection has read from its host socket for the guest, until the
//! guest has acknowledged it, on systems where a socket cannot be read twice.
//! The blocks go around among all connections, latest first, so that they stay in the caches.

use std::collections::VecDeque;

const BLOCK: usize = 64 << 10;
/// Free blocks held on to; 4 MB.
const MAX_SPARE: usize = 64;

/// Free blocks of a worker.
#[derive(Default)]
pub struct Spare(Vec<Box<[u8]>>);

#[derive(Default)]
pub struct Kept {
    blocks: VecDeque<Box<[u8]>>,
    /// Bytes of the first block that are gone.
    start: usize,
    len: usize,
}

impl Kept {
    pub fn len(&self) -> usize {
        self.len
    }

    /// Lists room for `n` more bytes; `add` tells how many were written.
    pub fn room(&mut self, n: usize, iov: &mut Vec<libc::iovec>, spare: &mut Spare) {
        iov.clear();
        let end = self.start + self.len;
        while self.blocks.len() * BLOCK < end + n {
            self.blocks.push_back(spare.0.pop().unwrap_or_else(|| vec![0; BLOCK].into_boxed_slice()));
        }
        let (mut at, mut left) = (end, n);
        while left > 0 {
            let b = &mut self.blocks[at / BLOCK][at % BLOCK..];
            let len = b.len().min(left);
            iov.push(libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: len });
            at += len;
            left -= len;
        }
    }

    pub fn add(&mut self, n: usize) {
        self.len += n;
        assert!(self.start + self.len <= self.blocks.len() * BLOCK);
    }

    /// Appends the first `n` bytes of the buffers.
    ///
    /// # Safety
    /// The buffers must be readable, for `n` bytes in all.
    pub unsafe fn save(&mut self, n: usize, from: &[libc::iovec], room: &mut Vec<libc::iovec>, spare: &mut Spare) {
        self.room(n, room, spare);
        let mut to = room.iter().map(|v| (v.iov_base.cast::<u8>(), v.iov_len));
        let (mut at, mut free) = (std::ptr::null_mut(), 0);
        let mut left = n;
        for v in from {
            let (mut p, mut len) = (v.iov_base.cast::<u8>().cast_const(), v.iov_len.min(left));
            left -= len;
            while len > 0 {
                if free == 0 {
                    (at, free) = to.next().expect("room for n bytes");
                }
                let k = len.min(free);
                // SAFETY: both have that much left.
                unsafe {
                    stream(p, at, k);
                    (p, at) = (p.add(k), at.add(k));
                }
                (len, free) = (len - k, free - k);
            }
        }
        self.add(n - left);
    }

    /// Forgets the first `n` bytes, or all.
    pub fn drop_first(&mut self, n: usize, spare: &mut Spare) {
        let n = n.min(self.len);
        self.len -= n;
        self.start += n;
        while self.start >= BLOCK || (self.len == 0 && !self.blocks.is_empty()) {
            let b = self.blocks.pop_front().unwrap();
            self.start = self.start.saturating_sub(BLOCK);
            if spare.0.len() < MAX_SPARE {
                spare.0.push(b);
            }
        }
        if self.blocks.is_empty() {
            self.start = 0;
        }
    }

    /// Fills the buffers from byte `at` on, as far as there is data.
    ///
    /// # Safety
    /// The buffers must be writable.
    pub unsafe fn copy(&self, at: usize, iov: &[libc::iovec]) {
        let (mut at, end) = (self.start + at, self.start + self.len);
        for v in iov {
            let (mut to, mut room) = (v.iov_base.cast::<u8>(), v.iov_len);
            while room > 0 && at < end {
                let b = &self.blocks[at / BLOCK][at % BLOCK..];
                let n = b.len().min(room).min(end - at);
                // SAFETY: the buffer has that much room left.
                unsafe {
                    stream(b.as_ptr(), to, n);
                    to = to.add(n);
                }
                room -= n;
                at += n;
            }
        }
    }
}

/// Copies without loading the destination into the caches first.
///
/// # Safety
/// As for `copy_nonoverlapping`.
#[inline]
#[cfg_attr(not(target_arch = "aarch64"), allow(unused_mut))]
unsafe fn stream(mut from: *const u8, mut to: *mut u8, mut n: usize) {
    #[cfg(target_arch = "aarch64")]
    if n >= 1024 {
        // SAFETY: the caller's; every round has 64 bytes left.
        unsafe {
            let head = to.align_offset(64);
            std::ptr::copy_nonoverlapping(from, to, head);
            (from, to, n) = (from.add(head), to.add(head), n - head);
            std::arch::asm!(
                "2:",
                "ldp q0, q1, [{f}]",
                "ldp q2, q3, [{f}, #32]",
                "add {f}, {f}, #64",
                "stnp q0, q1, [{t}]",
                "stnp q2, q3, [{t}, #32]",
                "add {t}, {t}, #64",
                "sub {n}, {n}, #64",
                "cmp {n}, #64",
                "b.hs 2b",
                f = inout(reg) from, t = inout(reg) to, n = inout(reg) n,
                out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                options(nostack)
            );
        }
    }
    // SAFETY: the caller's.
    unsafe { std::ptr::copy_nonoverlapping(from, to, n) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iov(d: &mut [u8], n: usize) -> Vec<libc::iovec> {
        d.chunks_mut(n).map(|c| libc::iovec { iov_base: c.as_mut_ptr().cast(), iov_len: c.len() }).collect()
    }

    #[test]
    fn keeps_data_for_resending() {
        let data: Vec<u8> = (0..500_000u32).map(|i| (i * 7 + (i >> 8)) as u8).collect();
        let (mut k, mut spare, mut room) = (Kept::default(), Spare::default(), vec![]);
        let (mut sent, mut acked) = (0, 0);
        // More room than data, as after a short read.
        for (more, n, ack) in [
            (0, 150_000, 0),
            (9, 1, 65_535),
            (70_000, 65_535, 1),
            (0, 100_000, 0),
            (5, 0, 131_072),
            (0, 84_464, 100_001),
        ] {
            k.room(n + more, &mut room, &mut spare);
            assert_eq!(room.iter().map(|v| v.iov_len).sum::<usize>(), n + more);
            let mut left = &data[sent..sent + n];
            for v in &room {
                let (now, later) = left.split_at(left.len().min(v.iov_len));
                unsafe { std::ptr::copy_nonoverlapping(now.as_ptr(), v.iov_base.cast(), now.len()) };
                left = later;
            }
            k.add(n);
            sent += n;
            k.drop_first(ack, &mut spare);
            acked += ack;
            assert_eq!(k.len(), sent - acked);
            for (at, len, part) in
                [(0, 999, 100), (1, 9_999, 4_096), (65_535, 5_000, 3_000), (65_536, 999, 999), (65_537, 70_000, 4_064)]
            {
                if at + len <= k.len() {
                    let mut out = vec![0; len];
                    unsafe { k.copy(at, &iov(&mut out, part)) };
                    assert!(out == data[acked + at..acked + at + len], "{at} after {acked}");
                }
            }
        }
        // Saved from scattered buffers, of which not all is data.
        let mut from = data[..200_000].to_vec();
        let before = k.len();
        unsafe { k.save(150_001, &iov(&mut from, 4_084), &mut room, &mut spare) };
        let mut out = vec![0; 150_001];
        unsafe { k.copy(before, &iov(&mut out, 70_000)) };
        assert!(k.len() == before + 150_001 && out == data[..150_001]);
        k.len = before;
        // Not beyond the end.
        let mut out = vec![0; 100];
        unsafe { k.copy(k.len() - 10, &iov(&mut out, 100)) };
        assert!(out[..10] == data[sent - 10..sent] && out[10..] == [0; 90]);
        k.drop_first(usize::MAX, &mut spare);
        assert!(k.len() == 0 && k.start == 0 && k.blocks.is_empty());
        // Blocks are used again.
        let n = spare.0.len();
        k.room(10, &mut room, &mut spare);
        assert_eq!(spare.0.len(), n - 1);
    }
}
