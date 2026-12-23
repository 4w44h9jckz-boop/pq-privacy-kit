//! The programs of `gen/` compiled without value barriers, for `kem_ct::plain` (feature
//! `plain`). `build.rs` copies each file into `OUT_DIR` with its import of `crate::ct` replaced
//! by `rt` below; the copy is otherwise the file `lake exe emit-rust` wrote.

pub(crate) mod rt {
    #[allow(unused_imports)]
    pub(crate) use crate::ct::{ct_div, ct_mod, declassified, ix, wipe};

    /// No barrier: the compiler may use whatever it can infer about `x`, such as that a mask
    /// is 0 or all ones.
    #[inline(always)]
    pub(crate) fn vb(x: u64) -> u64 {
        x
    }
}

macro_rules! plain {
    ($m:ident) => {
        #[allow(unused_assignments, unused_variables, unused_mut, unused_parens, unused_imports)]
        #[allow(non_snake_case, clippy::all)]
        pub(crate) mod $m {
            include!(concat!(env!("OUT_DIR"), "/plain/", stringify!($m), ".rs"));
        }
    };
}

plain!(mlkem512);
plain!(mlkem768);
plain!(mlkem1024);
plain!(xwing);
