//! The whole run, and the rule that the example reaches the vendored code only through the kit.
//!
//! The run proves two transfers on 2^22 rows: run it with `RUSTFLAGS="-C target-cpu=native"` and
//! `--ignored`, as CI's pool-proofs job does.
use pqkit_example_pool::{ETH, Form, Systems, run, run_as};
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

/// The same run with each transaction in a block of its own and its statement files in its wrapper: a
/// leanPCS frame keeps its statement and transcript in the transaction either way, so nothing changes on
/// chain.
#[test]
#[ignore = "two transfer proofs; run natively with --ignored"]
fn the_aggregated_form_costs_the_same() {
    let systems = Arc::new(Systems::new());
    let inline = run(systems.clone()).unwrap();
    let aggregated = run_as(systems, Form::Aggregated).unwrap();
    assert_eq!(aggregated.found, inline.found);
    assert_eq!(aggregated.balances, inline.balances);
    for (i, a) in inline.steps.iter().zip(&aggregated.steps) {
        println!("{:<14} {:>8} gas {:>5} bytes  ->  {:>8} gas {:>5} bytes", i.name, i.gas, i.bytes, a.gas, a.bytes);
        assert_eq!((&i.name, i.bytes), (&a.name, a.bytes));
        assert!(i.gas.abs_diff(a.gas) < 1_000, "{i:?} {a:?}");
    }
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
