//! Row Z: the circuit against the vendored vectors, each planted fault caught, the pinned PIOP contract,
//! and real proofs bound to their account and designation.
use pqkit_interfaces::{
    Bytes32, Error, Family, Secret, TxDigest,
    proof::{ProofSystem, Statement, prove_private},
    spending::{Account, Spending},
};
use pqkit_spending::{
    eip8141::{LEANPCS_VERIFIER, LEANSPHINCS_VERIFIER},
    row_z::{self, Designations, FAULTS, Fault, Opens, PIOP, RowZ},
};
use pqsa_spending::wallet::PqMaster;
use serde_json::Value;
use std::time::Instant;
use zeroize::Zeroizing;

struct Vector {
    name: String,
    msk: Bytes32,
    ss: Bytes32,
    c: Bytes32,
    acct: Bytes32,
}

fn hex32(v: &Value, key: &str) -> Bytes32 {
    hex::decode(v[key].as_str().unwrap()).unwrap().try_into().unwrap()
}

/// The vendored Row Z rows: `msk`, `ss`, `C` and `acct_commit`.
fn vectors() -> Vec<Vector> {
    let v: Value =
        serde_json::from_str(include_str!("../../../vendor/scheme666/vectors/spending/vectors.json")).unwrap();
    v["row_z"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Vector {
            name: r["name"].as_str().unwrap().into(),
            msk: hex32(r, "msk"),
            ss: hex32(r, "ss"),
            c: hex32(r, "spend_pk_c"),
            acct: hex32(r, "acct_commit"),
        })
        .collect()
}

const BOUND: Bytes32 = [0x5a; 32];

#[test]
fn the_circuit_computes_the_vectors() {
    let built = row_z::circuit(None);
    eprintln!("Row Z: {} rows of 2^{}, {} permutations", built.rows, built.log_rows, built.permutations);
    for v in vectors() {
        assert_eq!(row_z::commitment(&v.msk), v.c, "{}", v.name);
        assert_eq!(row_z::acct_commit(&v.c, &v.ss), v.acct, "{}", v.name);
        assert!(Opens::holds(&v.acct, &(v.msk, v.ss)));
        assert!(!Opens::holds(&v.acct, &(v.ss, v.msk)));
        let inputs = row_z::inputs(&built, &v.msk, &v.ss, &BOUND, &[]);
        assert_eq!(built.evaluate(&inputs), (v.acct, BOUND), "{}", v.name);
    }
}

/// Each fault either computes a vector wrong or accepts a cheat that the real circuit refuses. The
/// cheat is the one a sender or a scanner could try: they know `C` and `ss`, not `msk`.
#[test]
fn every_planted_fault_is_caught() {
    let real = row_z::circuit(None);
    let v = &vectors()[0];
    for fault in FAULTS {
        let built = row_z::circuit(Some(fault));
        let caught = match fault {
            Fault::WithoutSs => built.evaluate(&row_z::inputs(&built, &v.msk, &v.ss, &BOUND, &[])).0 != v.acct,
            Fault::CommitmentFree => {
                let guess = [0; 32];
                let cheat = row_z::inputs(&built, &guess, &v.ss, &BOUND, &pqkit_leanpcs::circuit::bits(&v.c));
                let honest = row_z::inputs(&real, &guess, &v.ss, &BOUND, &[]);
                built.evaluate(&cheat).0 == v.acct && real.evaluate(&honest).0 != v.acct
            }
        };
        assert!(caught, "{fault:?}");
    }
}

/// The account's code ends with the claim's lengths, the PIOP's key and `acct_commit`, and the factory
/// puts it where `CREATE2` says.
#[test]
fn the_account_holds_its_commitment() {
    let v = &vectors()[0];
    let init = row_z::initcode(&v.acct);
    assert_eq!(init.len(), 12 + row_z::runtime().len() + 66);
    assert_eq!(&init[init.len() - 32..], &v.acct);
    assert_eq!(&init[init.len() - 66..init.len() - 64], &[0x20, 0x40]);
    assert_eq!(row_z::address(&v.acct), row_z::create2(&init));
    assert_ne!(row_z::address(&v.acct), row_z::address(&vectors()[1].acct));
}

/// One index of the circuit for the slow tests.
fn designations() -> &'static Designations {
    use std::sync::OnceLock;
    static D: OnceLock<Designations> = OnceLock::new();
    D.get_or_init(Designations::new)
}

#[test]
fn the_piop_contract_is_where_the_factory_puts_its_code() {
    let code = designations().system().piop_code();
    let at = row_z::create2(&[row_z::constructor(), code.clone()].concat());
    assert_eq!(at, PIOP, "PIOP should be {} ({} bytes of code)", hex::encode(at), code.len());
}

fn tx(bound: &Bytes32) -> TxDigest {
    TxDigest::from(*bound)
}

#[test]
fn proofs_are_bound_to_their_account_and_designation() {
    let d = designations();
    let v = &vectors()[0];
    let t = Instant::now();
    let proof = prove_private(d, &v.acct, &(v.msk, v.ss), &tx(&BOUND)).unwrap();
    eprintln!("Row Z proof: {:.1?}, {} bytes with its statement file", t.elapsed(), proof.len());
    assert!(d.verify(&v.acct, &tx(&BOUND), &proof));
    assert!(!d.verify(&v.acct, &tx(&[0x5b; 32]), &proof), "another designation");
    assert!(!d.verify(&vectors()[1].acct, &tx(&BOUND), &proof), "another account");
    assert_eq!(prove_private(d, &v.acct, &(v.ss, v.msk), &tx(&BOUND)), Err(Error::Unsatisfied));
    assert_eq!(prove_private(d, &v.acct, &([0; 32], v.ss), &tx(&BOUND)), Err(Error::Unsatisfied));
}

/// The row's two authorizations: the proof for the account and `R`, and `K`'s signature of the
/// transaction. `K` differs by account, and from Row M's key for the same secret.
#[test]
fn the_row_designates_one_key_per_account() {
    let d = designations();
    let row = RowZ { designations: d, chain_id: 7 };
    let root = row_z::Root { msk: Zeroizing::new(vectors()[0].msk), pq: PqMaster::from_wallet_seed(&[3; 64]) };
    let secret = |b: Bytes32| Secret::new(Family("pqsap/v1"), Zeroizing::new(b));
    let (s1, s2) = (secret([1; 32]), secret([2; 32]));
    let (acct, account) = row.account(&root, &s1).unwrap();
    assert_eq!(row.target(&root.commitment(), &s1, &()).unwrap(), account);
    let (k1, r1) = row.key(&root, &s1).unwrap();
    assert_eq!(r1, row_z::designation(7, &account, &k1));
    assert_ne!(k1, row.key(&root, &s2).unwrap().0);
    assert_ne!(r1, RowZ { designations: d, chain_id: 8 }.key(&root, &s1).unwrap().1, "R names the chain");
    assert_eq!(row.installs(&root, &s1).unwrap(), None);

    let digest = TxDigest([9; 40]);
    let a = row.spend(&root, &s1, &digest).unwrap();
    assert_eq!(a[1], row.sign(&root, &s1, &digest).unwrap());
    assert_eq!(a.len(), 2);
    assert_eq!((a[0].verifier.as_slice(), a[0].tx), (&LEANPCS_VERIFIER[..], tx(&r1)));
    assert_eq!(a[0].public, [&PIOP[..], &[0; 12], &acct, &r1].concat());
    assert_eq!(
        (a[1].verifier.as_slice(), a[1].public.as_slice(), a[1].tx),
        (&LEANSPHINCS_VERIFIER[..], &k1[..], digest)
    );
    let other = Secret::new(Family("pq-stealth/v1"), Zeroizing::new([1; 32]));
    assert_eq!(row.spend(&root, &other, &digest), Err(Error::WrongFamily));
}
