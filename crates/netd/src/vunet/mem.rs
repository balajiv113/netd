//! Guest memory as shared by the hypervisor.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

struct Region {
    /// Guest-physical address and size.
    start: u64,
    len: u64,
    host: *mut u8,
    /// Where the hypervisor has it mapped, which queue addresses refer to.
    user: u64,
    /// The mapping to undo.
    base: *mut u8,
    mapped: usize,
}

/// Mapped guest memory; unmapped when dropped.
#[derive(Default)]
pub struct Mem(Vec<Region>);

// SAFETY: plain shared memory; see `ring` for how it is accessed.
unsafe impl Send for Mem {}
unsafe impl Sync for Mem {}

/// One entry of the hypervisor's memory table.
pub struct Share {
    pub start: u64,
    pub len: u64,
    pub user: u64,
    pub offset: u64,
    pub fd: OwnedFd,
}

/// Maps at a multiple of a huge page, which is needed to make use of them.
#[cfg(target_os = "linux")]
fn map_aligned(fd: RawFd, len: usize) -> io::Result<*mut u8> {
    let none = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;
    let base = unsafe { libc::mmap(std::ptr::null_mut(), len + HUGE, libc::PROT_NONE, none, -1, 0) };
    if base == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    let base = base.cast::<u8>();
    let before = base.align_offset(HUGE);
    // SAFETY: inside of what was just reserved; the rest of it is given back.
    unsafe {
        let at = base.add(before);
        let p = libc::mmap(at.cast(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_FIXED, fd, 0);
        if p == libc::MAP_FAILED {
            let e = io::Error::last_os_error();
            libc::munmap(base.cast(), len + HUGE);
            return Err(e);
        }
        if before > 0 {
            libc::munmap(base.cast(), before);
        }
        let end = len.next_multiple_of(4096);
        if before + end < len + HUGE {
            libc::munmap(at.add(end).cast(), HUGE - before - (end - len));
        }
        Ok(at)
    }
}

#[cfg(not(target_os = "linux"))]
fn map_aligned(fd: RawFd, len: usize) -> io::Result<*mut u8> {
    map(fd, len, libc::MAP_SHARED)
}

const HUGE: usize = 2 << 20;

fn map(fd: RawFd, len: usize, flags: i32) -> io::Result<*mut u8> {
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, flags, fd, 0) };
    if p == libc::MAP_FAILED { Err(io::Error::last_os_error()) } else { Ok(p.cast()) }
}

impl Mem {
    pub fn new(shares: Vec<Share>) -> io::Result<Self> {
        let mut m = Mem(Vec::new());
        for s in shares {
            let bad = || io::Error::new(io::ErrorKind::InvalidData, "memory region");
            let end = s.offset.checked_add(s.len).filter(|_| s.len > 0 && s.start.checked_add(s.len).is_some()).ok_or_else(bad)?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(s.fd.as_raw_fd(), &mut st) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // Beyond the end of the file, access would be a fault.
            if (st.st_size as u64) < end {
                return Err(bad());
            }
            // From the start of the file, since offsets need not be aligned;
            // whole huge pages where the file consists of them.
            let page = (st.st_blksize as u64).clamp(4096, 1 << 30);
            let mapped = usize::try_from(end.checked_next_multiple_of(page).ok_or_else(bad)?).map_err(|_| bad())?;
            let base = map_aligned(s.fd.as_raw_fd(), mapped)?;
            #[cfg(target_os = "linux")]
            // Only a hint; needs shmem_enabled=advise on the host.
            unsafe {
                libc::madvise(base.cast(), mapped, libc::MADV_HUGEPAGE)
            };
            #[cfg(target_os = "linux")]
            if super::knob("NETD_HUGE", 0) == 1 {
                let at = base as usize;
                std::thread::spawn(move || {
                    let mut left: Vec<usize> = (0..mapped / HUGE).collect();
                    for _ in 0..12 {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        let t = std::time::Instant::now();
                        let mut err = std::collections::BTreeMap::new();
                        left.retain(|i| {
                            let bad = unsafe { libc::madvise((at + i * HUGE) as *mut _, HUGE, 25) } != 0;
                            if bad { *err.entry(io::Error::last_os_error().raw_os_error()).or_insert(0) += 1 }
                            bad
                        });
                        eprintln!("netd: stats huge left {} {err:?} {:?}", left.len(), t.elapsed());
                    }
                });
            }
            // SAFETY: offset < mapped.
            let host = unsafe { base.add(s.offset as usize) };
            m.0.push(Region { start: s.start, len: s.len, host, user: s.user, base, mapped });
        }
        m.0.sort_by_key(|r| std::cmp::Reverse(r.len)); // most hits first
        Ok(m)
    }

    /// Memory of our own.
    pub fn anonymous(ranges: &[(u64, usize)]) -> io::Result<Self> {
        let region = |&(start, len): &(u64, usize)| {
            let base = map(-1, len, libc::MAP_PRIVATE | libc::MAP_ANON)?;
            Ok(Region { start, len: len as u64, host: base, user: start, base, mapped: len })
        };
        ranges.iter().map(region).collect::<io::Result<_>>().map(Mem)
    }

    /// Adds memory that is mapped already.
    ///
    /// # Safety
    /// `host` must be mapped for `len` bytes, and nobody else may unmap it.
    #[cfg(target_os = "macos")]
    pub unsafe fn adopt(&mut self, start: u64, host: *mut u8, len: usize) {
        self.0.push(Region { start, len: len as u64, host, user: start, base: host, mapped: len });
        self.0.sort_by_key(|r| std::cmp::Reverse(r.len));
    }

    /// Host address of a range that lies within one region.
    pub fn get(&self, addr: u64, len: u64) -> Option<*mut u8> {
        self.0.iter().find_map(|r| {
            let off = addr.checked_sub(r.start)?;
            // SAFETY: inside the mapping.
            (off < r.len && len <= r.len - off).then(|| unsafe { r.host.add(off as usize) })
        })
    }

    /// Guest-physical address of one of the hypervisor's own.
    pub fn guest_addr(&self, user: u64) -> Option<u64> {
        self.0.iter().find_map(|r| user.checked_sub(r.user).filter(|o| *o < r.len).map(|o| r.start + o))
    }
}

impl Drop for Mem {
    fn drop(&mut self) {
        for r in &self.0 {
            unsafe { libc::munmap(r.base.cast(), r.mapped) };
        }
    }
}

/// Access to memory known to be there.
impl Mem {
    pub fn write_obj<T: Copy>(&self, v: T, at: u64) {
        unsafe { self.get(at, size_of::<T>() as u64).unwrap().cast::<T>().write_unaligned(v) };
    }

    pub fn read_obj<T: Copy>(&self, at: u64) -> T {
        unsafe { self.get(at, size_of::<T>() as u64).unwrap().cast::<T>().read_unaligned() }
    }
}

#[cfg(test)]
impl Mem {
    pub fn write_slice(&self, d: &[u8], at: u64) {
        let p = self.get(at, d.len() as u64).unwrap();
        unsafe { std::ptr::copy_nonoverlapping(d.as_ptr(), p, d.len()) };
    }

    pub fn read_slice(&self, d: &mut [u8], at: u64) {
        let p = self.get(at, d.len() as u64).unwrap();
        unsafe { std::ptr::copy_nonoverlapping(p, d.as_mut_ptr(), d.len()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, Write};

    #[test]
    fn maps_shares_and_checks_them() {
        let path = std::env::temp_dir().join(format!("netd-mem-{}", std::process::id()));
        let mut f = std::fs::File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        f.write_all(&[0; 100_000]).unwrap();
        let g = f.try_clone().unwrap();
        let share = |start, len, offset: u64| Share { start, len, user: offset.wrapping_add(0x7000_0000), offset, fd: g.try_clone().unwrap().into() };
        let m = Mem::new(vec![share(0, 1000, 0), share(1 << 32, 99_000, 1000)]).unwrap();
        m.write_slice(b"hello", (1 << 32) + 5);
        f.seek(io::SeekFrom::Start(1005)).unwrap();
        let mut b = [0; 5];
        f.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"hello");
        assert_eq!(m.guest_addr(0x7000_0000 + 1005), Some((1 << 32) + 5));
        assert_eq!(m.guest_addr(0x7000_0000 + 100_000), None);
        assert!(m.get(999, 2).is_none() && m.get(999, 1).is_some() && m.get(u64::MAX, 2).is_none());
        for bad in [share(0, 100_001, 0), share(0, 1, u64::MAX), share(u64::MAX, 2, 0), share(0, 0, 0)] {
            assert!(Mem::new(vec![bad]).is_err());
        }
    }
}
