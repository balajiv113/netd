//! Pieces of guest memory, as listed by descriptors.

use crate::protocol::checksum::Sum;

/// A contiguous piece of guest memory mapped into netd.
#[derive(Clone, Copy)]
pub struct Seg {
    pub ptr: *mut u8,
    pub len: usize,
}

pub fn segs_len(segs: &[Seg]) -> usize {
    segs.iter().map(|s| s.len).sum()
}

/// Calls `f(ptr, len)` for every piece of `segs` in the byte range `off..off+len`.
pub fn segs_range(segs: &[Seg], mut off: usize, mut len: usize, mut f: impl FnMut(*mut u8, usize)) {
    for s in segs {
        if len == 0 {
            break;
        }
        if off >= s.len {
            off -= s.len;
            continue;
        }
        let n = (s.len - off).min(len);
        // SAFETY: off < s.len, so the pointer stays inside the mapped segment.
        f(unsafe { s.ptr.add(off) }, n);
        off = 0;
        len -= n;
    }
}

pub fn segs_read(segs: &[Seg], off: usize, out: &mut [u8]) {
    let mut o = 0;
    segs_range(segs, off, out.len(), |p, n| {
        // SAFETY: p..p+n is guest memory mapped for the lifetime of the memory guard.
        unsafe { std::ptr::copy_nonoverlapping(p, out[o..].as_mut_ptr(), n) };
        o += n;
    });
}

pub fn segs_write(segs: &[Seg], off: usize, data: &[u8]) {
    let mut o = 0;
    segs_range(segs, off, data.len(), |p, n| {
        // SAFETY: as in segs_read; the descriptor is device-writable.
        unsafe { std::ptr::copy_nonoverlapping(data[o..].as_ptr(), p, n) };
        o += n;
    });
}

pub fn segs_iov(segs: &[Seg], off: usize, len: usize, iov: &mut Vec<libc::iovec>) {
    segs_range(segs, off, len, |p, n| iov.push(libc::iovec { iov_base: p.cast(), iov_len: n }));
}

/// The checksum of the byte range `off..off + len`.
pub fn segs_sum(segs: &[Seg], off: usize, len: usize) -> Sum {
    let (mut sum, mut odd) = (Sum::default(), false);
    segs_range(segs, off, len, |p, n| {
        // SAFETY: mapped; at worst the guest changes it and spoils its sum.
        sum = sum.with_part(Sum::of(unsafe { std::slice::from_raw_parts(p, n) }), odd);
        odd ^= n % 2 == 1;
    });
    sum
}

/// Copies the first `len` bytes of `src` to `dst`.
pub fn segs_copy(src: &[Seg], dst: &[Seg], len: usize) {
    let mut off = 0;
    segs_range(src, 0, len, |p, n| {
        // SAFETY: segs_range stays inside mapped guest memory of the sender.
        segs_write(dst, off, unsafe { std::slice::from_raw_parts(p, n) });
        off += n;
    });
}
