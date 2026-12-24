//! A weakness of some processors that makes guests slow, and can be avoided.
//!
//! Linux copies with `rep movsb` where the processor claims to be fast at it
//! (FSRM, ERMS). AMD's Zen 3 is, except if the destination is up to 28 bytes
//! further into its page than the source: then it is more than ten times
//! slower. A guest gets into that state by chance and stays in it for seconds.
//! It copies in another way if it does not see the two features.

use std::sync::LazyLock;

/// What to append to QEMU's `-cpu host` on this computer, if anything.
pub fn qemu_flags() -> Option<&'static str> {
    static WEAK: LazyLock<bool> = LazyLock::new(weak);
    WEAK.then_some(",-fsrm,-erms")
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
fn weak() -> bool {
    false
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn weak() -> bool {
    use std::arch::x86_64::{__cpuid, __cpuid_count};
    use std::time::{Duration, Instant};

    const SIZE: usize = 16 << 10;
    // Without the feature, guests do not have it either.
    #[allow(unused_unsafe)]
    let fsrm = unsafe { __cpuid(0).eax >= 7 && __cpuid_count(7, 0).edx & 1 << 4 != 0 };
    if !fsrm {
        return false;
    }
    #[repr(align(4096))]
    struct Pages([u8; SIZE + 4096]);
    let (from, mut to) = (Box::new(Pages([1; _])), Box::new(Pages([0; _])));
    let mut time = |further: usize| -> Duration {
        let once = |to: &mut Pages| {
            let t = Instant::now();
            // SAFETY: both are longer than SIZE by more than `further`.
            unsafe {
                std::arch::asm!("rep movsb", inout("rcx") SIZE => _, inout("rsi") from.0.as_ptr() => _,
                    inout("rdi") to.0.as_mut_ptr().add(further) => _, options(nostack, preserves_flags));
            }
            t.elapsed()
        };
        // The fastest: others may have been interrupted.
        (0..8).map(|_| once(&mut to)).min().unwrap()
    };
    time(8) > 5 * time(64)
}

#[cfg(test)]
mod tests {
    #[test]
    fn is_quick_and_does_not_change_its_mind() {
        let t = std::time::Instant::now();
        let first = super::weak();
        assert!(t.elapsed().as_millis() < 100);
        assert!((0..5).all(|_| super::weak() == first));
        assert!(!first || cfg!(target_arch = "x86_64"));
    }
}
