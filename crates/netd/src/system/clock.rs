//! `clock_gettime` for static builds. musl finds the kernel's fast version, the
//! vDSO, only by a table that newer kernels have left out in favour of the GNU
//! one, and then makes a system call each time. Workers read the clock on
//! every pass. This definition takes the place of musl's in the program.

use std::sync::atomic::{AtomicUsize, Ordering};

type Fast = unsafe extern "C" fn(libc::clockid_t, *mut libc::timespec) -> libc::c_int;

#[cfg(target_arch = "x86_64")]
const NAME: &[u8] = b"__vdso_clock_gettime\0";
#[cfg(target_arch = "aarch64")]
const NAME: &[u8] = b"__kernel_clock_gettime\0";

/// Not looked for yet.
const UNKNOWN: usize = 0;
const NONE: usize = 1;
static FAST: AtomicUsize = AtomicUsize::new(UNKNOWN);

/// # Safety
/// As the C function's.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clock_gettime(clock: libc::clockid_t, t: *mut libc::timespec) -> libc::c_int {
    let mut f = FAST.load(Ordering::Relaxed);
    if f == UNKNOWN {
        // SAFETY: the kernel's own image, or 0.
        f = unsafe { find(libc::getauxval(libc::AT_SYSINFO_EHDR) as usize) }.unwrap_or(NONE);
        FAST.store(f, Ordering::Relaxed);
    }
    // SAFETY: `find` has returned the address of this function.
    if f != NONE && unsafe { std::mem::transmute::<usize, Fast>(f)(clock, t) } == 0 {
        return 0;
    }
    // Also sets errno.
    unsafe { libc::syscall(libc::SYS_clock_gettime, clock, t) as libc::c_int }
}

/// The function's address in the image at `base`. Allocates nothing and does
/// not read the clock.
///
/// # Safety
/// `base` must be 0 or that of a loaded ELF image.
unsafe fn find(base: usize) -> Option<usize> {
    if base == 0 {
        return None;
    }
    // SAFETY: laid out as the ELF format says.
    unsafe {
        let h = &*(base as *const libc::Elf64_Ehdr);
        let headers =
            std::slice::from_raw_parts((base + h.e_phoff as usize) as *const libc::Elf64_Phdr, h.e_phnum.into());
        let load = headers.iter().find(|p| p.p_type == libc::PT_LOAD)?;
        let shift = base.wrapping_add(load.p_offset as usize).wrapping_sub(load.p_vaddr as usize);
        let at = |v: u64| shift.wrapping_add(v as usize);
        let mut d = at(headers.iter().find(|p| p.p_type == libc::PT_DYNAMIC)?.p_vaddr) as *const [u64; 2];
        let (mut names, mut symbols, mut hash) = (None, None, None);
        while (*d)[0] != 0 {
            match (*d)[0] {
                5 => names = Some(at((*d)[1])),
                6 => symbols = Some(at((*d)[1]) as *const libc::Elf64_Sym),
                0x6fff_fef5 => hash = Some(at((*d)[1]) as *const u32),
                _ => {}
            }
            d = d.add(1);
        }
        let (names, symbols, hash) = (names?, symbols?, hash?);
        // Buckets, first symbol, words of the filter; then filter, buckets, chains.
        let (n, first, words) = (*hash as usize, *hash.add(1) as usize, *hash.add(2) as usize);
        let buckets = hash.add(4 + 2 * words);
        let chains = buckets.add(n);
        for b in 0..n {
            let mut i = *buckets.add(b) as usize;
            while i >= first && i != 0 {
                let s = &*symbols.add(i);
                let name = (names + s.st_name as usize) as *const u8;
                if s.st_shndx != 0 && NAME.iter().enumerate().all(|(k, &c)| *name.add(k) == c) {
                    return Some(at(s.st_value));
                }
                if *chains.add(i - first) & 1 != 0 {
                    break;
                }
                i += 1;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agrees_with_the_kernel() {
        let mut t: [libc::timespec; 3] = unsafe { std::mem::zeroed() };
        for clock in [libc::CLOCK_MONOTONIC, libc::CLOCK_REALTIME] {
            unsafe {
                libc::syscall(libc::SYS_clock_gettime, clock, &mut t[0]);
                assert_eq!(clock_gettime(clock, &mut t[1]), 0);
                libc::syscall(libc::SYS_clock_gettime, clock, &mut t[2]);
            }
            let ns = t.map(|t| t.tv_sec as i128 * 1_000_000_000 + t.tv_nsec as i128);
            // The two may round differently.
            assert!(ns[0] <= ns[1] + 1000 && ns[1] <= ns[2] + 1000, "{ns:?}");
        }
        assert_eq!(unsafe { clock_gettime(12345, &mut t[0]) }, -1);
        assert_ne!(FAST.load(Ordering::Relaxed), UNKNOWN);
    }
}
