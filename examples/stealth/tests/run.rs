//! The whole run, and the rule that the example reaches the vendored code only through the kit.
use pqkit_example_stealth::{ETH, run};

#[test]
fn every_payment_is_found_claimed_and_swept() {
    let report = run().unwrap();
    for line in &report.lines {
        println!("{line}");
    }
    assert_eq!(
        report.found,
        [("Bob", "ERC-8441"), ("Bob", "blob"), ("Bob", "channel memo"), ("Carol", "agile suites")]
    );
    let swept: Vec<_> = report.swept.iter().map(|(who, wei)| (*who, *wei)).collect();
    // Paid: 1 + 0.5 + 0.25 ETH to Bob and 1 ETH to Carol. The rest went to fees, and to refunds left in
    // the swept accounts, which are below one thousandth of an ether each.
    assert!(swept[0].1 > 7 * ETH / 4 - 3 * ETH / 1_000 && swept[0].1 < 7 * ETH / 4, "{swept:?}");
    assert!(swept[1].1 > ETH - ETH / 1_000 && swept[1].1 < ETH, "{swept:?}");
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
