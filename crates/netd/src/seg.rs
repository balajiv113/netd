//! Pieces of guest memory, as listed by descriptors.

/// A contiguous piece of guest memory mapped into netd.
#[derive(Clone, Copy)]
pub(crate) struct Seg {
    pub(crate) ptr: *mut u8,
    pub(crate) len: usize,
}

pub(crate) fn segs_len(segs: &[Seg]) -> usize {
    segs.iter().map(|s| s.len).sum()
}

/// Calls `f(ptr, len)` for every piece of `segs` in the byte range `off..off+len`.
pub(crate) fn segs_range(segs: &[Seg], mut off: usize, mut len: usize, mut f: impl FnMut(*mut u8, usize)) {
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

pub(crate) fn segs_read(segs: &[Seg], off: usize, out: &mut [u8]) {
    let mut o = 0;
    segs_range(segs, off, out.len(), |p, n| {
        // SAFETY: p..p+n is guest memory mapped for the lifetime of the memory guard.
        unsafe { std::ptr::copy_nonoverlapping(p, out[o..].as_mut_ptr(), n) };
        o += n;
    });
}

pub(crate) fn segs_write(segs: &[Seg], off: usize, data: &[u8]) {
    let mut o = 0;
    segs_range(segs, off, data.len(), |p, n| {
        // SAFETY: as in segs_read; the descriptor is device-writable.
        unsafe { std::ptr::copy_nonoverlapping(data[o..].as_ptr(), p, n) };
        o += n;
    });
}

pub(crate) fn segs_iov(segs: &[Seg], off: usize, len: usize, iov: &mut Vec<libc::iovec>) {
    segs_range(segs, off, len, |p, n| iov.push(libc::iovec { iov_base: p.cast(), iov_len: n }));
}
