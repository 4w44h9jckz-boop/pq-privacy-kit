//! The kit's records: every transaction of both examples, in both carrier forms, with its gas and its
//! length, and the code of every contract they ran, by its Keccak-256.
//!
//! ```text
//! cargo run --release -p pqkit-records -- --check    # compares with records.json, exits 1 on a difference
//! cargo run --release -p pqkit-records -- --write    # rewrites records.json
//! ```
//!
//! The pool's proofs are on 2^22 rows: build with `RUSTFLAGS='-C target-cpu=native'` where the CPU has
//! vector instructions, or proving takes about ten times longer.
//!
//! The gas is the local chain's (`pqkit-devchain`): a model's figures, not a client's. A transaction
//! whose calldata holds fresh randomness (KEM ciphertexts, proofs) has a different number of zero bytes
//! each run, so its gas moves by some tens. A step's gas therefore matches its record when it is within
//! [`GAS_TOLERANCE`] parts in 10,000. Lengths and code match exactly.
use pqkit_example_pool as pool;
use pqkit_example_stealth as stealth;
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use std::{process::ExitCode, sync::Arc};

const RECORDS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/records.json");

/// How far a step's gas may be from its record, in parts in 10,000: 0.1%.
const GAS_TOLERANCE: u64 = 10;

const FORMS: [(stealth::Form, &str); 2] =
    [(stealth::Form::Inline, "inline"), (stealth::Form::Aggregated, "aggregated")];

/// One step in both forms: gas and bytes inline, then aggregated.
struct Step {
    name: String,
    forms: [(u64, usize); 2],
}

struct Code {
    name: String,
    bytes: usize,
    keccak256: String,
}

fn code(name: &str, code: &[u8]) -> Code {
    Code { name: name.to_owned(), bytes: code.len(), keccak256: format!("0x{}", hex::encode(Keccak256::digest(code))) }
}

/// Joins one example's steps in the two forms, which take the same steps.
fn join(inline: Vec<(String, u64, usize)>, aggregated: Vec<(String, u64, usize)>) -> Result<Vec<Step>, String> {
    if inline.len() != aggregated.len() {
        return Err("the two forms took different steps".into());
    }
    inline
        .into_iter()
        .zip(aggregated)
        .map(|(i, a)| {
            if i.0 == a.0 {
                Ok(Step { name: i.0, forms: [(i.1, i.2), (a.1, a.2)] })
            } else {
                Err(format!("{} != {}", i.0, a.0))
            }
        })
        .collect()
}

fn measure() -> Result<(Vec<Step>, Vec<Code>), String> {
    let mut codes = Vec::new();
    let mut runs = Vec::new();
    for (form, name) in FORMS {
        eprintln!("stealth, {name}");
        let r = stealth::run_as(form).map_err(|e| format!("stealth, {name}: {}", e.0))?;
        runs.push(r.steps.iter().map(|s| (s.name.clone(), s.gas, s.bytes)).collect::<Vec<_>>());
        if codes.is_empty() {
            codes.extend(r.code.iter().map(|(n, c)| code(n, c)));
        }
    }
    let mut steps = join(runs.remove(0), runs.remove(0))?;
    eprintln!("pool: indexing the circuits");
    let systems = Arc::new(pool::Systems::new());
    let mut pool_codes = Vec::new();
    for (form, name) in FORMS {
        eprintln!("pool, {name}");
        let r = pool::run_as(systems.clone(), form).map_err(|e| format!("pool, {name}: {}", e.0))?;
        runs.push(r.steps.iter().map(|s| (s.name.clone(), s.gas, s.bytes)).collect::<Vec<_>>());
        if pool_codes.is_empty() {
            pool_codes.extend(r.code.iter().map(|(n, c)| code(n, c)));
        }
    }
    steps.extend(join(runs.remove(0), runs.remove(0))?);
    codes.extend(pool_codes);
    Ok((steps, codes))
}

fn to_json(steps: &[Step], codes: &[Code]) -> Value {
    let form = |(gas, bytes): (u64, usize)| json!({ "gas": gas, "bytes": bytes });
    json!({
        "about": "Every transaction of examples/stealth and examples/pool, in both carrier forms, with the gas \
                  its payer paid for and its length as the block holds it, on the kit's local chain; and the \
                  code of every contract the two runs used. Written and checked by examples/records.",
        "command": "cargo run --release -p pqkit-records -- --check",
        "tolerance": format!(
            "Gas within {GAS_TOLERANCE} parts in 10,000 of the record: calldata with fresh randomness has a \
             different number of zero bytes each run. Lengths and code exactly."
        ),
        "steps": steps.iter().map(|s| json!({
            "name": s.name,
            "inline": form(s.forms[0]),
            "aggregated": form(s.forms[1]),
        })).collect::<Vec<_>>(),
        "code": codes.iter().map(|c| json!({ "name": c.name, "bytes": c.bytes, "keccak256": c.keccak256 })).collect::<Vec<_>>(),
    })
}

fn within(recorded: u64, got: u64) -> bool {
    recorded.abs_diff(got) * 10_000 <= recorded * GAS_TOLERANCE
}

/// Prints each figure against its record; returns how many differ.
fn compare(recorded: &Value, got: &Value) -> usize {
    let mut bad = 0;
    let list = |v: &Value, key: &str| v[key].as_array().cloned().unwrap_or_default();
    let (rs, gs) = (list(recorded, "steps"), list(got, "steps"));
    if rs.len() != gs.len() {
        println!("DIFFERS  {} steps recorded, {} taken", rs.len(), gs.len());
        bad += 1;
    }
    for (r, g) in rs.iter().zip(&gs) {
        for form in ["inline", "aggregated"] {
            let n = |v: &Value, k: &str| v[form][k].as_u64().unwrap_or(0);
            let ok = r["name"] == g["name"] && within(n(r, "gas"), n(g, "gas")) && n(r, "bytes") == n(g, "bytes");
            bad += usize::from(!ok);
            println!(
                "{}  {:<28} {:<10} {:>9} gas {:>6} bytes   recorded {:>9} gas {:>6} bytes",
                if ok { "ok     " } else { "DIFFERS" },
                g["name"].as_str().unwrap_or_default(),
                form,
                n(g, "gas"),
                n(g, "bytes"),
                n(r, "gas"),
                n(r, "bytes"),
            );
        }
    }
    let (rc, gc) = (list(recorded, "code"), list(got, "code"));
    if rc.len() != gc.len() {
        println!("DIFFERS  {} contracts recorded, {} used", rc.len(), gc.len());
        bad += 1;
    }
    for (r, g) in rc.iter().zip(&gc) {
        let ok = r == g;
        bad += usize::from(!ok);
        println!(
            "{}  {:<52} {:>6} bytes  {}",
            if ok { "ok     " } else { "DIFFERS" },
            g["name"].as_str().unwrap_or_default(),
            g["bytes"],
            g["keccak256"].as_str().unwrap_or_default(),
        );
    }
    bad
}

fn main() -> ExitCode {
    let arg = std::env::args().nth(1);
    let write = match arg.as_deref() {
        Some("--check") => false,
        Some("--write") => true,
        _ => {
            eprintln!("usage: cargo run --release -p pqkit-records -- --check | --write");
            return ExitCode::from(2);
        }
    };
    let (steps, codes) = match measure() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("the run failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let got = to_json(&steps, &codes);
    if write {
        let text = serde_json::to_string_pretty(&got).expect("json") + "\n";
        std::fs::write(RECORDS, text).expect("records.json is writable");
        println!("wrote {RECORDS}");
        return ExitCode::SUCCESS;
    }
    let recorded: Value = match std::fs::read_to_string(RECORDS).map(|t| serde_json::from_str(&t)) {
        Ok(Ok(v)) => v,
        _ => {
            eprintln!("cannot read {RECORDS}");
            return ExitCode::FAILURE;
        }
    };
    let bad = compare(&recorded, &got);
    if bad == 0 {
        println!("every figure matches its record");
        ExitCode::SUCCESS
    } else {
        println!("{bad} figures differ from their records");
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recorded() -> Value {
        serde_json::from_str(include_str!("../records.json")).unwrap()
    }

    /// The comparison alone, on the records as committed: a figure past the tolerance, a length, a code
    /// hash or a missing step each count.
    #[test]
    fn a_figure_that_moves_is_caught() {
        let r = recorded();
        assert_eq!(compare(&r, &r), 0);
        let gas = r["steps"][0]["inline"]["gas"].as_u64().unwrap();
        let moved = |by: u64| {
            let mut g = r.clone();
            g["steps"][0]["inline"]["gas"] = json!(gas + by);
            compare(&r, &g)
        };
        assert_eq!(moved(gas * GAS_TOLERANCE / 10_000), 0);
        assert_eq!(moved(gas * GAS_TOLERANCE / 10_000 + 1), 1);
        let mut g = r.clone();
        g["steps"][1]["aggregated"]["bytes"] = json!(1);
        assert_eq!(compare(&r, &g), 1);
        let mut g = r.clone();
        g["code"][0]["keccak256"] = json!("0x00");
        assert_eq!(compare(&r, &g), 1);
        let mut g = r.clone();
        g["steps"].as_array_mut().unwrap().pop();
        assert!(compare(&r, &g) > 0);
    }
}
