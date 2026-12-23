//! A planted fault in each constraint is caught: by a vector the faulty circuit computes wrong, or by a
//! cheat that it accepts and the real circuit refuses.
mod common;
use common::*;
use pqkit_interfaces::Bytes32;
use pqkit_pool::{
    LEVELS,
    circuit::{self, AUTHORITY_FAULTS, Built, Fault, TRANSFER_FAULTS, bits},
    note,
    statement::{SHAPES, TransferPublic, TransferWitness},
};

/// A dishonest prover's attempt: what it claims, and how it fills the circuit's inputs.
struct Cheat {
    what: &'static str,
    fault: Fault,
    witness: TransferWitness,
    loose: Vec<bool>,
    claimed: TransferPublic,
}

fn other(tag: u8) -> Bytes32 {
    note::keccak(&[b"another value", &[tag]])
}

fn low_bits(x: u128, n: usize) -> Vec<bool> {
    (0..n).map(|j| (x >> j) & 1 == 1).collect()
}

/// The cheats on one honest transfer. Each is accepted by the fault named with it.
fn cheats(v: &Vector) -> Vec<Cheat> {
    let w = &v.witness;
    let p = &v.public;
    let mut out = Vec::new();

    let mut more = w.clone();
    more.outputs[0].amount += 1;
    out.push(Cheat {
        what: "one more out than in",
        fault: Fault::NoBalance,
        claimed: more.public(),
        witness: more,
        loose: vec![],
    });

    let token = other(1);
    let mut claimed = p.clone();
    claimed.outputs = w.outputs.iter().map(|c| note::note(&c.npk, &token, c.amount)).collect();
    out.push(Cheat {
        what: "outputs in another token",
        fault: Fault::OutputToken,
        witness: w.clone(),
        loose: bits(&token),
        claimed,
    });

    let index = w.inputs[0].path.index ^ 1;
    let mut claimed = p.clone();
    claimed.nullifiers[0] = note::nullifier(&w.nk, index);
    out.push(Cheat {
        what: "a second nullifier for the same note",
        fault: Fault::NullifierIndex,
        witness: w.clone(),
        loose: low_bits(u128::from(index), 2 * LEVELS),
        claimed,
    });

    let nk = other(2);
    let mut claimed = p.clone();
    claimed.nullifiers = w.inputs.iter().map(|s| note::nullifier(&nk, s.path.index)).collect();
    out.push(Cheat {
        what: "nullifiers under another key",
        fault: Fault::NullifierKey,
        witness: w.clone(),
        loose: bits(&nk),
        claimed,
    });

    let thief = note::authority(&other(3));
    let mut claimed = p.clone();
    claimed.auth = note::auth(&w.salt, &thief);
    out.push(Cheat {
        what: "another authority's auth for these notes",
        fault: Fault::AuthAuthority,
        witness: w.clone(),
        loose: bits(&thief),
        claimed,
    });

    let mut inflated = w.clone();
    inflated.inputs[0].amount += 1000;
    inflated.outputs[0].amount += 1000;
    let mut claimed = inflated.public();
    assert_ne!(claimed.roots[0], p.roots[0], "the inflated note is not in the tree");
    claimed.roots[0] = p.roots[0];
    out.push(Cheat {
        what: "a note that is not in the tree, under a root that is",
        fault: Fault::FreeRoot,
        witness: inflated,
        loose: bits(&p.roots[0]),
        claimed,
    });

    let mut counted = w.clone();
    counted.outputs[0].amount += 1000;
    out.push(Cheat {
        what: "an input counted above its note",
        fault: Fault::InputAmount,
        claimed: counted.public(),
        witness: counted,
        loose: low_bits(w.inputs[0].amount + 1000, 128),
    });

    let mut counted = w.clone();
    counted.outputs[0].amount += 1000;
    out.push(Cheat {
        what: "an output counted below its note",
        fault: Fault::OutputAmount,
        claimed: counted.public(),
        witness: counted,
        loose: low_bits(w.outputs[0].amount, 128),
    });
    out
}

fn accepts(built: &Built, w: &TransferWitness, bound: &Bytes32, loose: &[bool], claimed: &TransferPublic) -> bool {
    let has = built.layout.iter().any(|(f, _)| *f == circuit::Field::Loose);
    let loose = if has { loose } else { &[][..] };
    built.evaluate(&circuit::transfer_inputs(built, w, bound, loose)) == (claimed.digest(), *bound)
}

/// What a fault's loose input holds for an honest prover: the value the missing constraint would force.
fn honest_loose(fault: Fault, v: &Vector) -> Vec<bool> {
    let w = &v.witness;
    match fault {
        Fault::OutputToken => bits(&w.token),
        Fault::NullifierIndex => low_bits(u128::from(w.inputs[0].path.index), 2 * LEVELS),
        Fault::NullifierKey => bits(&w.nk),
        Fault::AuthAuthority => bits(&w.authority),
        Fault::FreeRoot => bits(&v.public.roots[0]),
        Fault::InputAmount => low_bits(w.inputs[0].amount, 128),
        Fault::OutputAmount => low_bits(w.outputs[0].amount, 128),
        _ => vec![],
    }
}

/// The vectors are the cheats' base, so none can overflow an amount.
fn base() -> Vec<Vector> {
    transfers().into_iter().filter(|v| v.witness.outputs[0].amount < u128::MAX - 2000).collect()
}

#[test]
fn the_circuits_refuse_every_cheat() {
    let all = base();
    for shape in SHAPES {
        let built = circuit::transfer(shape, None);
        for v in all.iter().filter(|v| v.witness.shape() == shape) {
            for c in cheats(v) {
                assert!(!accepts(&built, &c.witness, &v.bound, &c.loose, &c.claimed), "{}: {}", v.name, c.what);
            }
        }
    }
}

#[test]
fn every_planted_fault_in_a_transfer_is_caught() {
    let all = transfers();
    let base = base();
    for shape in SHAPES {
        for fault in TRANSFER_FAULTS {
            let built = circuit::transfer(shape, Some(fault));
            let wrong = all
                .iter()
                .filter(|v| v.witness.shape() == shape)
                .find(|v| !accepts(&built, &v.witness, &v.bound, &honest_loose(fault, v), &v.public));
            let through = base
                .iter()
                .filter(|v| v.witness.shape() == shape)
                .flat_map(|v| cheats(v).into_iter().map(move |c| (v.bound, c)))
                .find(|(bound, c)| c.fault == fault && accepts(&built, &c.witness, bound, &c.loose, &c.claimed));
            // A fault that drops a constraint passes every vector (a freed value fed what the constraint
            // forced), and only its cheat catches it. One that hashes the wrong thing fails a vector.
            let frees = base.iter().flat_map(cheats).any(|c| c.fault == fault);
            match (wrong, through) {
                (Some(v), _) if !frees => eprintln!("{shape:?} {fault:?}: caught by the vector {:?}", v.name),
                (None, Some((_, c))) if frees => eprintln!("{shape:?} {fault:?}: caught, it lets through {}", c.what),
                (w, t) => {
                    panic!("{shape:?} {fault:?}: vector {:?}, cheat {:?}", w.map(|v| &v.name), t.map(|c| c.1.what))
                }
            }
        }
    }
}

#[test]
fn every_planted_fault_in_an_approval_is_caught() {
    let honest = circuit::authority(None);
    for fault in AUTHORITY_FAULTS {
        let built = circuit::authority(Some(fault));
        let wrong = approvals().into_iter().any(|(msk, salt, auth, bound)| {
            let loose = if fault == Fault::AuthorityFree { bits(&note::authority(&msk)) } else { vec![] };
            built.evaluate(&circuit::authority_inputs(&built, &msk, &salt, &bound, &loose)) != (auth, bound)
        });
        // The device that proves transfers knows A, not msk.
        let through = approvals().into_iter().any(|(msk, salt, auth, bound)| {
            let a = note::authority(&msk);
            let guess = other(4);
            let cheat = |b: &Built| {
                let loose = if b.layout.iter().any(|(f, _)| *f == circuit::Field::Loose) { bits(&a) } else { vec![] };
                b.evaluate(&circuit::authority_inputs(b, &guess, &salt, &bound, &loose)) == (auth, bound)
            };
            assert!(!cheat(&honest), "the approval refuses A without msk");
            cheat(&built)
        });
        assert!(wrong || through, "{fault:?} is not caught");
        eprintln!("{fault:?}: caught by {}", if wrong { "a vector" } else { "A without msk" });
    }
}
