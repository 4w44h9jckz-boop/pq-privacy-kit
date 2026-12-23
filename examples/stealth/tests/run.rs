//! The whole run, and the rule that the example reaches the vendored code only through the kit.
use pqkit_example_stealth::{ETH, Form, run, run_as};

#[test]
fn every_payment_is_found_claimed_and_swept() {
    let report = run().unwrap();
    for line in &report.lines {
        println!("{line}");
    }
    assert_eq!(
        report.found,
        [("Bob", "ERC-8441"), ("Bob", "blob"), ("Bob", "channel memo"), ("Carol", "agile suites"), ("Dave", "Row Z")]
    );
    let swept: Vec<_> = report.swept.iter().map(|(who, wei)| (*who, *wei)).collect();
    // Paid: 1 + 0.5 + 0.25 ETH to Bob, 1 ETH to Carol and 1 ETH to Dave. The rest went to fees, and to
    // refunds left in the swept accounts, which are below one thousandth of an ether each.
    assert!(swept[0].1 > 7 * ETH / 4 - 3 * ETH / 1_000 && swept[0].1 < 7 * ETH / 4, "{swept:?}");
    assert!(swept[1].1 > ETH - ETH / 1_000 && swept[1].1 < ETH, "{swept:?}");
    assert!(swept[2].1 > ETH - ETH / 1_000 && swept[2].1 < ETH, "{swept:?}");
}

/// The same run with leanSPHINCS proofs in the block's aggregate: the same steps, the same bytes where no
/// proof leaves, and claims, sweeps and Row Z's opening without the floor on 6,772 bytes. Row Z's leanPCS
/// frame stays in the transaction in both forms.
#[test]
fn the_aggregated_form_takes_the_same_steps_for_less() {
    let inline = run().unwrap();
    let aggregated = run_as(Form::Aggregated).unwrap();
    assert_eq!(aggregated.found, inline.found);
    assert_eq!(inline.steps.len(), aggregated.steps.len());
    for (i, a) in inline.steps.iter().zip(&aggregated.steps) {
        assert_eq!(i.name, a.name);
        println!("{:<28} {:>9} gas {:>6} bytes  ->  {:>9} gas {:>6} bytes", i.name, i.gas, i.bytes, a.gas, a.bytes);
        if i.name.contains("/claim") || i.name.contains("/sweep") {
            assert!(a.gas < i.gas / 2 && a.bytes < i.bytes / 10, "{i:?} {a:?}");
        } else if i.name == "row-z/open" {
            assert!(a.gas < i.gas / 2 && a.bytes + 6_000 < i.bytes, "{i:?} {a:?}");
        } else {
            assert_eq!(a.bytes, i.bytes, "{}", i.name);
        }
    }
    // Sweeps keep less back for fees.
    for ((_, i), (_, a)) in inline.swept.iter().zip(&aggregated.swept) {
        assert!(a > i);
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
