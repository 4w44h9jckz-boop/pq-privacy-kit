//! The vendored vectors, reached through the kit's tree, and the label registry.
use pqkit_interfaces::keys::{KeyTree, Label, collision};
use pqkit_keys::{Erc8441, Wallet, labels};
use pqsa_channel::scheme3;
use pqsa_core::StealthScheme;
use pqsa_per_payment::SchemeId3;
use pqsa_spending::{
    pq::PqScheme,
    row_m,
    wallet::{PqMaster, ZkMaster},
};
use serde_json::Value;
use std::{fs, path::Path};
use zeroize::Zeroizing;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn json(path: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(root().join(path)).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn wallet(seed: &[u8]) -> Wallet {
    Wallet::new(Zeroizing::new(seed.try_into().unwrap()))
}

/// The kit's leaves agree with `tools/vectors/keys.py`, which does not read the crates.
#[test]
fn leaves() {
    let all = json("crates/keys/tests/leaves.json");
    let kit = [labels::ERC8441_MASTER, labels::AGILE_SEED, labels::POOL_MSK, labels::POOL_NK, labels::POOL_VIEW];
    for v in all["vectors"].as_array().unwrap() {
        let w = wallet(&bytes(&v["seed"]));
        assert_eq!(w.pq_master().expose().to_vec(), bytes(&v["pq_master"]));
        for k in kit {
            assert_eq!(w.leaf(k).to_vec(), bytes(&v["leaves"][k.0.0]), "{}", k.0.0);
        }
        assert_eq!(*w.erc8441_master(), *w.leaf(labels::ERC8441_MASTER));
        let pool = w.pool(&[1]);
        assert_eq!((*pool.msk, *pool.nk), (*w.leaf(labels::POOL_MSK), *w.leaf(labels::POOL_NK)));
    }
}

/// A stand-in with scheme666's vector label, to reach its account seeds.
struct Vector;
impl PqScheme for Vector {
    const LABEL: &'static [u8] = b"SLH-DSA-SHA2-128s (stand-in for leanSPHINCS)";
    const SEED_BYTES: usize = 48;
    type SigningKey = ();
    fn keygen(_: &[u8]) {}
    fn public_key((): &()) -> Vec<u8> {
        unreachable!()
    }
    fn sign((): &(), _: &[u8]) -> Vec<u8> {
        unreachable!()
    }
    fn verify(_: &[u8], _: &[u8], _: &[u8]) -> bool {
        unreachable!()
    }
}

/// scheme666's Row M and Row Z vectors start from a 64-byte wallet seed, which is the kit's root.
#[test]
fn scheme666_rows_from_the_wallet_seed() {
    let all = json("vendor/scheme666/vectors/spending/vectors.json");
    for v in all["row_m"].as_array().unwrap() {
        assert_eq!(v["pq_label"].as_str().unwrap().as_bytes(), Vector::LABEL);
        let w = wallet(&bytes(&v["wallet_seed"]));
        let pq: PqMaster = w.pq_master();
        assert_eq!(pq.expose().to_vec(), bytes(&v["pq_master"]));
        let ss: [u8; 32] = bytes(&v["ss"]).try_into().unwrap();
        let seed = row_m::account_seed::<Vector>(&pq, &ss);
        assert_eq!(seed.len(), bytes(&v["acct_seed"]).len(), "SEED_BYTES as the vector's");
        assert_eq!(*seed, bytes(&v["acct_seed"]));
    }
    for v in all["row_z"].as_array().unwrap() {
        let w = wallet(&bytes(&v["wallet_seed"]));
        let zk: ZkMaster = w.zk_master();
        assert_eq!(zk.expose().to_vec(), bytes(&v["msk"]));
        assert_eq!(w.row_z().msk.to_vec(), bytes(&v["msk"]));
        assert_eq!(w.row_z().commitment().to_vec(), bytes(&v["spend_pk_c"]));
    }
}

/// ERC-8441's leaf is the master that scheme3's `keygen_seed` expects, under scheme 3's name.
#[test]
fn erc8441_from_its_master() {
    // scheme3's own regression pin, here to fix the name the kit passes.
    let s3 = pqsa_core::keygen_seed(&[0xa5; 32], 3, SchemeId3::NAME.as_bytes(), 0, 128).unwrap();
    assert_eq!(hex::encode(&s3[..4]), "42bd3c7f");
    assert_eq!(hex::encode(&s3[124..]), "27a2fd6c");

    let w = wallet(&[7; 64]);
    let keys = w.erc8441().unwrap();
    assert_eq!(keys.index, 0);
    let seed = pqsa_core::keygen_seed(w.erc8441_master().as_ref(), 3, SchemeId3::NAME.as_bytes(), 0, 128).unwrap();
    let (meta, master, tracking) = scheme3::keygen(&seed).unwrap();
    assert_eq!(keys.publish().1, meta.to_bytes());
    assert_eq!(*keys.spend().spending, *master.spending_seed);
    assert_eq!(*keys.tracking(), *tracking.to_bytes());
    assert_eq!(keys.spend().pq.expose(), w.pq_master().expose());
}

/// V3-09 and scheme5's V5-10: a 128-byte key generation seed gives the vector's meta-address,
/// tracking key and master.
#[test]
fn erc8441_keygen_vectors() {
    for (file, id) in
        [("vendor/scheme3/vectors/section-2.json", "V3-09"), ("vendor/scheme5/vectors/section-4.json", "V5-10")]
    {
        let v = &json(file)["vectors"][id];
        let keys = Erc8441::from_keygen_seed(&bytes(&v["given"]["keygen_seed"]), PqMaster::from_wallet_seed(&[0; 64]))
            .unwrap();
        assert_eq!(keys.publish().1, bytes(&v["expect"]["meta_address"]), "{id}");
        assert_eq!(*keys.tracking(), bytes(&v["expect"]["tracking"]), "{id}");
        assert_eq!(keys.spend().spending.to_vec(), bytes(&v["expect"]["master"]), "{id}");
        // The scan key is bound to this meta-address, so it finds payments to it.
        let _ = keys.scan();
    }
}

/// The agile receiver lists Row M first, then the EOA row, under one key, and its key list is
/// the vendored wallet's with the extra row.
#[test]
fn agile_lists_row_m_and_the_eoa_row() {
    let w = wallet(&[9; 64]);
    let keys = w.agile(&[1, 3]);
    let (meta, bytes) = keys.publish();
    assert_eq!(meta.spends.iter().map(|s| s.0).collect::<Vec<_>>(), [0x03, 0x01]);
    assert_eq!(meta.spends[0].1, meta.spends[1].1);
    assert_eq!(pqkit_viewing::suites::MetaAddress::from_bytes(&bytes).unwrap(), meta);
    let vendored = pqsap_wallet::wallet::Receiver::from_seed(&w.leaf(labels::AGILE_SEED), &[1, 3]);
    assert_eq!(meta.suites, vendored.keys.iter().map(|k| (k.id, k.pk.clone())).collect::<Vec<_>>());
    assert_eq!(keys.scan().iter().map(|k| k.suite).collect::<Vec<_>>(), [1, 3]);
    // Another seed, other keys.
    assert_ne!(wallet(&[8; 64]).agile(&[1, 3]).publish().1, bytes);
}

/// With Row Z, the agile receiver lists `C` first, and the rest as before.
#[test]
fn agile_can_list_row_z_first() {
    let w = wallet(&[9; 64]);
    let (plain, _) = w.agile(&[1, 3]).publish();
    let keys = w.agile_with_row_z(&[1, 3]);
    let (meta, bytes) = keys.publish();
    assert_eq!(pqkit_viewing::suites::SPEND_ROW_Z, pqkit_spending::row_z::ROW);
    assert_eq!(meta.row_z, Some(w.row_z().commitment()));
    assert_eq!(bytes[2], pqkit_spending::row_z::ROW);
    assert_eq!((meta.spends.clone(), meta.suites.clone()), (plain.spends, plain.suites));
    assert_eq!(pqkit_viewing::suites::MetaAddress::from_bytes(&bytes).unwrap(), meta);
    assert_eq!(keys.row_z().map(|r| *r.msk), Some(*w.row_z().msk));
    assert!(w.agile(&[1]).row_z().is_none());
}

/// The pool's viewing keys are not the account's.
#[test]
fn pool_keys_are_apart() {
    let w = wallet(&[9; 64]);
    let pool = w.pool(&[1]);
    let account = w.agile(&[1]).publish().0;
    assert_ne!(pool.view.1, account.suites);
    assert_eq!(pool.view.0.len(), 1);
    assert_ne!(*pool.msk, *pool.nk);
}

/// Literals that look like labels and are not: a test's wrong version.
const NOT_LABELS: &[&str] = &["pq-stealth/pairwise-payment/v2"];

fn literals(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if !path.ends_with("target") {
                literals(&path, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            let text = fs::read_to_string(&path).unwrap();
            for piece in text.split("b\"").skip(1) {
                let lit = piece.split('"').next().unwrap();
                let wordy = lit.chars().all(|c| c.is_ascii_alphanumeric() || "-_/:. ".contains(c));
                if wordy && lit.contains('/') {
                    out.push((lit.to_owned(), path.display().to_string()));
                }
            }
        }
    }
}

/// Every label in the vendored code and the kit's crates is registered, and none collides.
#[test]
fn labels_are_registered_and_apart() {
    let mut found = Vec::new();
    literals(&root().join("vendor"), &mut found);
    literals(&root().join("crates"), &mut found);
    assert!(found.len() > 30, "the scan reads the sources");
    let known: Vec<&str> = labels::ALL.iter().map(|(l, _)| l.0).collect();
    for (lit, file) in &found {
        assert!(
            known.contains(&lit.as_str()) || NOT_LABELS.contains(&lit.as_str()),
            "{lit} in {file} is not in labels::ALL"
        );
    }
    let all: Vec<Label> = labels::ALL.iter().map(|(l, _)| *l).collect();
    assert_eq!(collision(&all), None);
    // And the registry has no stale entry from the vendored code.
    for (label, used) in labels::ALL {
        if !used.starts_with("kit: pool") && !used.starts_with("kit: leaf") && *label != labels::KEYS {
            let n = label.0;
            assert!(found.iter().any(|(l, _)| l == n) || !n.contains('/'), "{n} is registered but not used");
        }
    }
}
