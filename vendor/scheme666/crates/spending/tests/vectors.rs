//! The Rust code against `vectors/spending/vectors.json`, which `tools/gen_vectors.py`
//! generates from the specification's formulas without this crate.

use pqsa_spending::native::VerifierId;
use pqsa_spending::pq::{PqScheme, SlhDsaStandIn};
use pqsa_spending::row_m::{self, AccountKey, Bootstrap};
use pqsa_spending::row_z::{self, ClaimPublic};
use pqsa_spending::wallet::{PqMaster, ZkMaster};
use pqsa_spending::profile;
use serde_json::Value;

const VECTORS: &str = include_str!("../../../vectors/spending/vectors.json");

fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap_or_else(|| panic!("field {k}"))).unwrap()
}

fn h32(v: &Value, k: &str) -> [u8; 32] {
    h(v, k).try_into().unwrap()
}

#[test]
fn row_m_rows() {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    let rows = all["row_m"].as_array().unwrap();
    assert!(!rows.is_empty());
    for v in rows {
        let ss = h32(v, "ss");
        let sk = h32(v, "spending_sk");
        let pk = pqsa_ec::decode_point(&h(v, "spending_pk")).unwrap();
        assert_eq!(pqsa_ec::public_point(&sk).unwrap(), pk);
        assert_eq!(*profile::tweak(&ss).unwrap(), h32(v, "tweak"));
        assert_eq!(*profile::stealth_sk(&sk, &ss).unwrap(), h32(v, "stealth_sk"));
        let addr = profile::eoa_address(&pk, &ss).unwrap();
        assert_eq!(addr.to_vec(), h(v, "stealth_address"));
        assert_eq!(Bootstrap::from_profile(&sk, &ss).unwrap().address(), addr);
        let m = PqMaster::from_wallet_seed(&h(v, "wallet_seed"));
        assert_eq!(m.expose(), &h32(v, "pq_master"));
        assert_eq!(v["pq_label"].as_str().unwrap().as_bytes(), SlhDsaStandIn::LABEL);
        assert_eq!(*row_m::account_seed::<SlhDsaStandIn>(&m, &ss), h(v, "acct_seed"));
    }
}

#[test]
fn row_z_rows() {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    let rows = all["row_z"].as_array().unwrap();
    assert!(!rows.is_empty());
    for v in rows {
        let ss = h32(v, "ss");
        let msk = ZkMaster::from_wallet_seed(&h(v, "wallet_seed"));
        assert_eq!(msk.expose(), &h32(v, "msk"));
        let c = row_z::commitment(&msk);
        assert_eq!(c, h32(v, "spend_pk_c"));
        assert_eq!(row_z::acct_commit(&c, &ss), h32(v, "acct_commit"));
        assert_eq!(VerifierId::ZkClaim.id().to_vec(), h(v, "zk_claim_verifier_placeholder"));
        assert_eq!(row_z::address(&c, &ss).to_vec(), h(v, "address"));
        let public = ClaimPublic {
            acct_commit: h32(v, "acct_commit"),
            sighash: h(v, "claim_sighash"),
            new_pk: h(v, "claim_new_pk"),
        };
        assert_eq!(public.digest(), h32(v, "claim_public_digest"));
        assert!(row_z::relation_holds(&public, msk.expose(), &ss));
        assert!(!row_z::relation_holds(&public, &[0; 32], &ss));
        // EIP-8141's sizes (40-byte signing hash and key), the leanVM program's.
        let public40 = ClaimPublic {
            acct_commit: h32(v, "acct_commit"),
            sighash: h(v, "claim40_sighash"),
            new_pk: h(v, "claim40_new_pk"),
        };
        assert_eq!(public40.sighash.len(), 40);
        assert_eq!(public40.new_pk.len(), 40);
        assert_eq!(public40.digest(), h32(v, "claim40_public_digest"));
    }
}

/// **Golden, not independent**: the stand-in's public key for `row-m-0`'s account seed, as
/// this crate computes it. It pins the SLH-DSA dependency's keygen against silent change; no
/// second implementation in the tree has checked it.
#[test]
fn row_m_0_stand_in_public_key_golden() {
    let all: Value = serde_json::from_str(VECTORS).unwrap();
    let v = &all["row_m"][0];
    let m = PqMaster::from_wallet_seed(&h(v, "wallet_seed"));
    let k = AccountKey::<SlhDsaStandIn>::derive(&m, [0; 20], &h32(v, "ss"));
    // FIPS 205: pk = PK.seed ‖ PK.root, and PK.seed is the seed's last 16 bytes. This half is
    // independent of the crate; PK.root is the golden part.
    assert_eq!(k.pk[..16], h(v, "acct_seed")[32..]);
    assert_eq!(hex::encode(&k.pk), GOLDEN_PK);
}

const GOLDEN_PK: &str = "d2bb0f246daf95856f353340082e9d72bc456d99f93c2338d37fecc0d1f99fa2";
