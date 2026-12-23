//! Helpers for the generated code in `gen/`.

/// A value barrier: the compiler must assume the returned value is unrelated to `x`, so it
/// cannot use what it could infer about `x` (for example that a mask is 0 or all ones) to
/// introduce a branch or a secret-dependent memory access. On x86-64 and AArch64 it is an empty
/// assembly statement on a register; on other targets (WebAssembly among them) it is
/// `core::hint::black_box`, which the Rust documentation describes as best effort only.
#[inline(always)]
pub(crate) fn vb(x: u64) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut x = x;
        // SAFETY: the assembly is empty; it reads and writes only the register holding `x`.
        unsafe { core::arch::asm!("/* {0} */", inout(reg) x, options(nomem, nostack, preserves_flags)) };
        x
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        core::hint::black_box(x)
    }
}

/// An array index. A value too large for `usize` becomes `usize::MAX`, which is out of bounds,
/// so on a 32-bit target an index cannot wrap into range.
#[inline(always)]
pub(crate) fn ix(i: u64) -> usize {
    if i > usize::MAX as u64 {
        usize::MAX
    } else {
        i as usize
    }
}

#[allow(dead_code)]
/// Division as Lean's `UInt64` defines it (`a / 0 = 0`). The checker only allows public
/// operands.
#[inline(always)]
pub(crate) fn ct_div(a: u64, b: u64) -> u64 {
    if b != 0 {
        a / b
    } else {
        0
    }
}

/// Remainder as Lean's `UInt64` defines it (`a % 0 = a`).
#[inline(always)]
pub(crate) fn ct_mod(a: u64, b: u64) -> u64 {
    if b != 0 {
        a % b
    } else {
        a
    }
}

/// Called after each `declassify`: the program publishes this value on purpose.
#[inline(always)]
pub(crate) fn declassified(x: &u64) {
    #[cfg(feature = "memcheck")]
    memcheck::make_defined(x as *const u64 as *const u8, 8);
    #[cfg(not(feature = "memcheck"))]
    let _ = x;
}

/// Overwrite with zeros, with volatile writes so that the compiler keeps them.
pub(crate) fn wipe(a: &mut [u64]) {
    for w in a.iter_mut() {
        // SAFETY: `w` is a valid, aligned, exclusive reference.
        unsafe { core::ptr::write_volatile(w, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Valgrind memcheck client requests (`valgrind/memcheck.h`), for tests. Outside valgrind they
/// do nothing.
#[cfg(feature = "memcheck")]
pub mod memcheck {
    #[cfg(not(target_arch = "x86_64"))]
    compile_error!("the memcheck feature is for x86-64");

    const MAKE_MEM_UNDEFINED: u64 = ((b'M' as u64) << 24 | (b'C' as u64) << 16) + 1;
    const MAKE_MEM_DEFINED: u64 = ((b'M' as u64) << 24 | (b'C' as u64) << 16) + 2;

    fn request(req: u64, a1: u64, a2: u64) {
        let args: [u64; 6] = [req, a1, a2, 0, 0, 0];
        let mut res: u64 = 0;
        // SAFETY: valgrind's "special instruction" sequence: the rotations (by 128 in all)
        // leave rdi as it was, though they change the flags, and `xchg rbx, rbx` changes
        // nothing; under valgrind it reads `args` through rax and writes the result to rdx.
        unsafe {
            core::arch::asm!(
                "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51", "xchg rbx, rbx",
                inout("rdx") res, in("rax") args.as_ptr(), options(nostack)
            )
        };
        let _ = res;
    }

    /// Tell memcheck that `len` bytes at `p` are undefined: any branch or address computed from
    /// them is then reported.
    pub fn make_undefined(p: *const u8, len: usize) {
        request(MAKE_MEM_UNDEFINED, p as u64, len as u64);
    }

    /// Tell memcheck that `len` bytes at `p` are defined.
    pub fn make_defined(p: *const u8, len: usize) {
        request(MAKE_MEM_DEFINED, p as u64, len as u64);
    }
}
