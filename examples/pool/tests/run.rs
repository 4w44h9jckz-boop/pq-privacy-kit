//! The whole run, and the rule that the example reaches the vendored code only through the kit.
//!
//! The run proves two transfers on 2^22 rows: run it with `RUSTFLAGS="-C target-cpu=native"` and
//! `--ignored`, as CI's pool-proofs job does.
use pqkit_example_pool::{ETH, Systems, run};
use std::sync::Arc;

#[test]
#[ignore = "two transfer proofs; run natively with --ignored"]
fn a_shield_a_transfer_and_a_withdrawal() {
    let report = run(Arc::new(Systems::new())).unwrap();
    for line in &report.lines {
        println!("{line}");
    }
    // Bob finds his note and his change, Carol hers and the empty change of her withdrawal.
    assert_eq!(report.found, [("Bob", ETH), ("Carol", 6 * ETH / 10), ("Bob", 4 * ETH / 10), ("Carol", 0)]);
    assert_eq!(
        report.balances,
        [
            ("Bob in the pool", 4 * ETH / 10),
            ("Carol in the pool", 0),
            ("Carol's account", 6 * ETH / 10),
            ("the pool", 4 * ETH / 10),
        ]
    );
}

#[test]
fn the_example_depends_on_the_kit_alone() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let deps = manifest.split("[dependencies]").nth(1).unwrap().split("\n[").next().unwrap();
    for line in deps.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
        let name = line.split(['.', ' ', '=']).next().unwrap();
        assert!(name.starts_with("pqkit-") || name == "zeroize", "{name} is not a kit crate");
    }
}
