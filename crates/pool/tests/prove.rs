//! Real proofs on leanPCS: both statements prove and verify, and a proof is refused for anything but
//! its own values, transaction and contract.
mod common;
use common::*;
use pqkit_interfaces::{
    Error, TxDigest,
    proof::{ProofSystem, prove_private},
};
use pqkit_pool::{
    prover::{Approvals, FRAME_BYTES, Transfers, proven, split},
    statement::{SHAPES, Shape},
};
use std::time::Instant;

const PIOP: [u8; 20] = [0x77; 20];

fn tx(bound: &[u8; 32]) -> TxDigest {
    let mut d = [0; 40];
    d[..32].copy_from_slice(bound);
    TxDigest(d)
}

/// Flips one bit of a proof at `at`.
fn flip(proof: &[u8], at: usize) -> Vec<u8> {
    let mut p = proof.to_vec();
    p[at] ^= 1;
    p
}

/// Both shapes, one after another: each proof takes about 3 GB, and 7 s where leanPCS can use the CPU's
/// vector instructions (70 s where it cannot).
#[test]
#[ignore = "2^22 rows: RUSTFLAGS='-C target-cpu=native' cargo test -p pqkit-pool -- --ignored"]
fn transfers_verify_and_are_bound_to_their_values_transaction_and_contract() {
    let all = transfers();
    for shape in SHAPES {
        let t = Instant::now();
        let system = Transfers::new(shape, PIOP);
        let setup = t.elapsed();
        let v = all.iter().find(|v| v.witness.shape() == shape).unwrap();
        let tx = tx(&v.bound);
        let t = Instant::now();
        let proof = prove_private(&system, &v.public, &v.witness, &tx).unwrap();
        let proving = t.elapsed();
        let (frame, file) = split(&proof).unwrap();
        assert_eq!(frame.len(), FRAME_BYTES);
        assert_eq!(proven(file).map(|s| s.to_vec()), Some(frame[98..138].to_vec()), "the file proves the statement");
        eprintln!(
            "{shape:?}: setup {setup:.1?}, proving {proving:.1?}, frame {} bytes, statement file {} bytes",
            frame.len(),
            file.len()
        );
        assert!(system.verify(&v.public, &tx, &proof), "{}", v.name);
        assert_eq!(&frame[..98], &system.system().claim(&v.public.digest(), &v.bound)[..]);

        let mut other_tx = tx;
        other_tx.0[0] ^= 1;
        assert!(!system.verify(&v.public, &other_tx, &proof), "another transaction");
        let mut later = tx;
        later.0[39] ^= 1;
        assert!(system.verify(&v.public, &later, &proof), "the bound is the digest's first 32 bytes");
        let mut public = v.public.clone();
        public.outputs[1][0] ^= 1;
        assert!(!system.verify(&public, &tx, &proof), "another output");
        let mut public = v.public.clone();
        public.nullifiers[0][0] ^= 1;
        assert!(!system.verify(&public, &tx, &proof), "another nullifier");
        for at in [10, 120, 200, 385, FRAME_BYTES + 4 + 100, proof.len() - 1] {
            assert!(!system.verify(&v.public, &tx, &flip(&proof, at)), "a bit flipped at {at}");
        }
        assert!(!system.verify(&v.public, &tx, &proof[..proof.len() - 1]), "cut short");
        assert!(!system.verify(&v.public, &tx, &[&proof[..], &[0]].concat()), "a byte too many");
        let unbalanced = {
            let mut w = v.witness.clone();
            w.outputs[0].amount += 1;
            w
        };
        assert_eq!(system.prove(&unbalanced.public(), &unbalanced, &tx), Err(Error::Unsatisfied));
        let other_shape = Shape { inputs: 3 - shape.inputs, outputs: 2 };
        assert!(!system.verify(&with_inputs(other_shape, v), &tx, &proof), "another shape");

        if shape.inputs == 1 {
            let elsewhere = Transfers::new(shape, [0x78; 20]);
            assert!(!elsewhere.verify(&v.public, &tx, &proof), "a proof for another contract");
        }
    }
}

/// 2^18 rows, so it runs with every test.
#[test]
fn approvals_verify_and_are_bound_to_their_auth_and_transaction() {
    let (msk, salt, auth, bound) = approvals()[0];
    let approvals = Approvals::new([0x79; 20]);
    let tx = tx(&bound);
    let t = Instant::now();
    let proof = prove_private(&approvals, &auth, &(msk, salt), &tx).unwrap();
    eprintln!("approval: proving {:.1?}, {} bytes with its openings", t.elapsed(), proof.len());
    assert!(approvals.verify(&auth, &tx, &proof));
    let (frame, file) = split(&proof).unwrap();
    assert_eq!(proven(file).map(|s| s.to_vec()), Some(frame[98..138].to_vec()));
    for at in [0, 39, 44, 1000, file.len() / 2, file.len() - 1] {
        assert_eq!(proven(&flip(file, at)), None, "a statement file with a bit flipped at {at}");
    }
    assert_eq!(proven(&file[..file.len() - 1]), None, "a statement file cut short");
    let mut other_auth = auth;
    other_auth[0] ^= 1;
    assert!(!approvals.verify(&other_auth, &tx, &proof), "another auth");
    let mut other_tx = tx;
    other_tx.0[5] ^= 1;
    assert!(!approvals.verify(&auth, &other_tx, &proof), "another transaction");
    assert_eq!(approvals.prove(&auth, &(salt, msk), &tx), Err(Error::Unsatisfied));
}

/// The vector's public values with one input more or fewer.
fn with_inputs(shape: Shape, v: &Vector) -> pqkit_pool::statement::TransferPublic {
    let mut p = v.public.clone();
    p.roots.resize(shape.inputs, p.roots[0]);
    p.nullifiers.resize(shape.inputs, p.nullifiers[0]);
    p
}
