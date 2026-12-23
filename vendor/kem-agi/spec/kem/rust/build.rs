//! With the `plain` feature, writes the copy of the generated programs that `kem_ct::plain`
//! compiles: each file of `src/gen/` with its one import of `crate::ct` pointed at
//! `crate::plain_gen::rt`, whose value barrier is the identity, and its three inner attributes
//! blanked (`src/plain_gen.rs` puts them on the module), so that line numbers stay those of
//! `src/gen/`. Nothing else changes. Without the feature it does nothing.

use std::{env, fs, path::Path};

const FILES: [&str; 4] = ["mlkem512", "mlkem768", "mlkem1024", "xwing"];
const IMPORT: &str = "use crate::ct::{ct_div, ct_mod, declassified, ix, vb, wipe};";
const PLAIN: &str = "use crate::plain_gen::rt::{ct_div, ct_mod, declassified, ix, vb, wipe};";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_PLAIN").is_none() {
        return;
    }
    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("plain");
    fs::create_dir_all(&out).unwrap();
    for f in FILES {
        let src = format!("src/gen/{f}.rs");
        println!("cargo::rerun-if-changed={src}");
        let text = fs::read_to_string(&src).unwrap();
        let (mut imports, mut inner) = (0, 0);
        let mut copy = String::with_capacity(text.len());
        for line in text.lines() {
            if line == IMPORT {
                imports += 1;
                copy.push_str(PLAIN);
            } else if line.starts_with("#![") {
                inner += 1;
            } else {
                copy.push_str(line);
            }
            copy.push('\n');
        }
        assert!(imports == 1 && inner == 3, "{src}: expected one import of crate::ct and three inner attributes");
        fs::write(out.join(format!("{f}.rs")), copy).unwrap();
    }
}
