//! The crate against `tools/vectors/pool.py`, which shares no code with it.
mod common;
use common::*;
use pqkit_interfaces::{
    membership::{HeldSet, Set},
    proof::Statement,
};
use pqkit_pool::{
    circuit,
    note::{self, label},
    statement::{Approves, SHAPES, Shape, Transfer},
    tree::{self, Notes, Tree},
};
use sha2::{Digest, Sha256};

#[test]
fn labels_and_empty_nodes() {
    let v = json();
    for (name, text) in
        [("spend", note::SPEND), ("mpk", note::MPK), ("npk", note::NPK), ("note", note::NOTE), ("null", note::NULL)]
    {
        assert_eq!(b32(&v["labels"][name]), label(text), "{name}");
    }
    let empty: Vec<_> = v["empty"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(empty, tree::empty().to_vec());
}

#[test]
fn a_held_tree_has_the_reference_root_and_paths() {
    let t = &json()["tree"];
    let mut tree = Tree::new();
    for i in 0..t["leaves"].as_u64().unwrap() {
        let leaf: [u8; 32] = Sha256::digest(format!("pqkit/pool/vectors/fill/{i}")).into();
        assert_eq!(tree.append(leaf), Some(i));
    }
    assert_eq!(tree.root(), b32(&t["root"]));
    for p in t["paths"].as_array().unwrap() {
        let path = tree.path(p["index"].as_u64().unwrap()).unwrap();
        assert_eq!(path.siblings, siblings(&p["siblings"]));
        let leaf: [u8; 32] = Sha256::digest(format!("pqkit/pool/vectors/fill/{}", path.index)).into();
        assert_eq!(tree.root_of(&leaf, &path), tree.root());
    }
    assert_eq!(tree.path(tree.len()), None);
}

#[test]
fn every_transfer_value_matches_and_the_statement_holds() {
    for v in transfers() {
        let (w, t) = (&v.witness, &v.raw);
        assert_eq!(note::authority(&b32(&t["msk"])), w.authority, "{}", v.name);
        let mpk = note::mpk(&w.authority, &w.nk);
        assert_eq!(mpk, b32(&t["mpk"]), "{}", v.name);
        for (s, raw) in w.inputs.iter().zip(t["spent"].as_array().unwrap()) {
            let npk = note::npk(&mpk, &s.random);
            assert_eq!(npk, b32(&raw["npk"]));
            let leaf = note::note(&npk, &w.token, s.amount);
            assert_eq!(leaf, b32(&raw["note"]));
            assert_eq!(Notes.root_of(&leaf, &s.path), b32(&raw["root"]), "{}", v.name);
        }
        assert_eq!(w.public(), v.public, "{}", v.name);
        assert_eq!(v.public.digest(), b32(&t["digest"]), "{}", v.name);
        assert!(Transfer::holds(&v.public, w), "{}", v.name);
    }
}

#[test]
fn the_statement_refuses_what_does_not_balance_or_does_not_match() {
    let v = &transfers()[0];
    let mut w = v.witness.clone();
    w.outputs[0].amount += 1;
    assert!(!Transfer::holds(&w.public(), &w), "one more out than in");
    let mut p = v.public.clone();
    p.roots[0][0] ^= 1;
    assert!(!Transfer::holds(&p, &v.witness), "another root");
    let mut w = v.witness.clone();
    w.inputs[0].path.siblings.pop();
    assert!(!Transfer::holds(&w.public(), &w), "a short path");
    let mut w = v.witness.clone();
    w.inputs[0].path.index = pqkit_pool::LEAVES;
    assert!(!Transfer::holds(&w.public(), &w), "an index past the tree");
}

#[test]
fn every_approval_holds() {
    for (msk, salt, auth, _) in approvals() {
        assert!(Approves::holds(&auth, &(msk, salt)));
        assert!(!Approves::holds(&auth, &(salt, msk)));
    }
}

#[test]
fn the_circuits_compute_every_vector() {
    let all = transfers();
    for shape in SHAPES {
        let built = circuit::transfer(shape, None);
        assert_eq!(built.permutations, shape.permutations(), "{shape:?}");
        assert_eq!(built.log_rows, 22, "{shape:?}");
        eprintln!("{shape:?}: {} rows, {} permutations", built.rows, built.permutations);
        let mine: Vec<_> = all.iter().filter(|v| v.witness.shape() == shape).collect();
        assert!(!mine.is_empty(), "{shape:?} has vectors");
        for v in mine {
            let inputs = circuit::transfer_inputs(&built, &v.witness, &v.bound, &[]);
            assert_eq!(built.evaluate(&inputs), (v.public.digest(), v.bound), "{}", v.name);
        }
    }
    let built = circuit::authority(None);
    assert_eq!((built.permutations, built.log_rows), (2, 18));
    eprintln!("approval: {} rows", built.rows);
    for (msk, salt, auth, bound) in approvals() {
        let inputs = circuit::authority_inputs(&built, &msk, &salt, &bound, &[]);
        assert_eq!(built.evaluate(&inputs), (auth, bound));
    }
}

/// PLAN's measure of being wrong: a 2-in-2-out transfer that needs more than 2^22 rows.
#[test]
fn two_in_two_out_fits_2_to_the_22() {
    let built = circuit::transfer(Shape { inputs: 2, outputs: 2 }, None);
    assert_eq!(built.permutations, 32);
    assert!(built.rows < 1 << 22, "{} rows", built.rows);
}
