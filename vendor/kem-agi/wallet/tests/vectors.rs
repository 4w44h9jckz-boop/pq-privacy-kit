#![cfg(not(feature = "candidate"))]
//! The conformance vectors in erc/assets/vectors, recomputed from their inputs:
//! keys from the keygen inputs, ciphertexts from the encapsulation randomness, every
//! derivation of section 3, each spending scheme's one-time address (section 2.3),
//! the wire mapping, the range check, meta-address decoding (versions 1 and 2), the
//! sender's choice of suite and spending scheme, and every row of section 7.1.
//! Section numbers are the draft's before `362d162`, as in the vectors' headers
//! (see src/bin/vectors.rs for the map to the current ones).

use chacha20poly1305::aead::{Aead as _, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{ProjectivePoint, Scalar};
use kem_ct::mlkem1024 as k1024;
use pqsap_wallet::suites::xwing as xw;
use pqsap_wallet::kem::{bind, digest};
use pqsap_wallet::sap::Derive;
use pqsap_wallet::spend::{address_of, frame_account_initcode, note_key, tweak_base, tweak_from_base, Kdf, FRAME_FACTORY};
use pqsap_wallet::suite::Note;
use pqsap_wallet::wallet::{commitment, parse_st, Entry, MetaAddress, Receiver, SuiteKeys, Wallet};
use serde_json::Value;
use sha3::{Digest, Keccak256};

fn load(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../erc/assets/vectors").join(name);
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn compressed(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_encoded_point(true).as_bytes().to_vec()
}

fn scalar(b: &[u8]) -> Scalar {
    Option::<Scalar>::from(Scalar::from_repr(k256::FieldBytes::clone_from_slice(b))).unwrap()
}

/// Rebuilds a suite's keys from the vector's keygen inputs; checks them; returns the
/// crate's secret key bytes for that suite.
fn rebuild_keys(id: u8, r: &Value) -> Vec<u8> {
    let view_pk = h(&r["view_pk"]);
    let k = &r["keygen_inputs"];
    let inner = match id {
        0x01 => {
            let seed: [u8; 32] = h(&k["seed"])[..].try_into().unwrap();
            assert_eq!(xw::keypair(&seed).to_vec(), view_pk);
            assert_eq!(h(&r["view_sk"]["seed"]), seed);
            seed.to_vec()
        }
        0x03 => {
            let dz = h(&k["d||z"]);
            let (ek, dk) = k1024::keygen_derand(dz[..32].try_into().unwrap(), dz[32..].try_into().unwrap());
            assert_eq!(ek.to_vec(), view_pk);
            assert_eq!(dk.to_vec(), h(&r["view_sk"]["mlkem1024_dk"]));
            dk.to_vec()
        }
        _ => unreachable!(),
    };
    [digest(&view_pk).to_vec(), inner].concat()
}

/// Recomputes the encapsulation from its randomness: (ct, ss_kem).
fn re_encaps(id: u8, view_pk: &[u8], e: &Value) -> (Vec<u8>, Vec<u8>) {
    let r = &e["randomness"];
    match id {
        0x01 => {
            let (ct, ss) = xw::encaps_derand(view_pk, h(&r["eseed"])[..].try_into().unwrap()).unwrap();
            (ct.to_vec(), ss.to_vec())
        }
        0x03 => {
            let (ct, ss) = k1024::encaps_derand(view_pk, h(&r["m"])[..].try_into().unwrap()).unwrap();
            (ct.to_vec(), ss.to_vec())
        }
        _ => unreachable!(),
    }
}

fn id_of(v: &Value) -> u8 {
    byte(&v["suite_id"])
}

fn byte(v: &Value) -> u8 {
    u8::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn bytes_list(v: &Value) -> Vec<u8> {
    v.as_array().unwrap().iter().map(byte).collect()
}

/// Spending scheme 0x02's address, from the vector's constants by the ERC's formula
/// (section 2.3), independently of the crate's `frame_account_address`.
fn account_address(c: &Value, signer: &[u8]) -> Vec<u8> {
    let initcode = [h(&c["ACCOUNT_INITCODE_PREFIX"]), vec![0u8; 12], signer.to_vec()].concat();
    let pre = [vec![0xff], h(&c["ACCOUNT_FACTORY"]), vec![0u8; 32], Keccak256::digest(&initcode).to_vec()].concat();
    Keccak256::digest(&pre)[12..].to_vec()
}

#[test]
fn spending_scheme_constants() {
    let c = &load("derivations.json")["spending_scheme_0x02"];
    assert_eq!(h(&c["ACCOUNT_FACTORY"]), FRAME_FACTORY.to_vec());
    let initcode = frame_account_initcode(&[0u8; 20]);
    assert_eq!(h(&c["ACCOUNT_INITCODE_PREFIX"]), initcode[..initcode.len() - 32].to_vec());
}

#[test]
fn derivations_and_wire() {
    for v in load("derivations.json")["vectors"].as_array().unwrap() {
        let id = id_of(v);
        let r = &v["receiver"];
        let view_pk = h(&r["view_pk"]);
        let crate_sk = rebuild_keys(id, r);
        let (ct, ss_kem) = re_encaps(id, &view_pk, &v["encapsulation"]);
        assert_eq!(ct, h(&v["encapsulation"]["ct"]));
        assert_eq!(ss_kem, h(&v["encapsulation"]["ss_kem"]));
        // Decapsulation by the suite gives the same ss_kem.
        assert_eq!(pqsap_wallet::suites::by_id(id).unwrap().kem_decaps(&crate_sk, &ct).unwrap(), ss_kem);
        let d = &v["derivation"];
        assert_eq!(digest(&view_pk).to_vec(), h(&d["sha3_256_view_pk"]));
        let ss = bind(id, &digest(&view_pk), &ct, &ss_kem);
        assert_eq!(ss.to_vec(), h(&d["ss"]));
        assert_eq!(tweak_base(&ss).to_vec(), h(&d["base"]));
        let hh = tweak_from_base(&tweak_base(&ss)).unwrap();
        assert_eq!(hh.to_bytes().to_vec(), h(&d["H"]));
        let tag = <Kdf as Derive<_, _>>::tag(&ss);
        assert_eq!(format!("{tag:02x}"), d["view_tag"].as_str().unwrap());
        assert_eq!(note_key(&ss).to_vec(), h(&d["note_key"]));
        let spend_sk = scalar(&h(&r["spending_sk"]));
        let spend_pk = ProjectivePoint::GENERATOR * spend_sk;
        assert_eq!(compressed(&spend_pk), h(&r["spending_pk"]));
        let stealth_pk = spend_pk + ProjectivePoint::GENERATOR * hh;
        assert_eq!(compressed(&stealth_pk), h(&d["stealth_pk"]));
        let stealth = address_of(&stealth_pk);
        assert_eq!(stealth.to_vec(), h(&d["stealth_address"]));
        assert_eq!((spend_sk + hh).to_bytes().to_vec(), h(&d["stealth_sk"]));
        let w = &v["wire"];
        let ad = [vec![id], ct.clone(), vec![tag], stealth.to_vec()].concat();
        assert_eq!(ad, h(&w["ad"]));
        let sealed = ChaCha20Poly1305::new(&note_key(&ss).into()).encrypt(&[0u8; 12].into(), Payload { msg: &h(&w["note"]), aad: &ad }).unwrap();
        assert_eq!(sealed, h(&w["sealed_note"]));
        assert_eq!([vec![id], ct].concat(), h(&w["ephemeralPubKey"]));
        assert_eq!([vec![tag], sealed].concat(), h(&w["metadata"]));
        assert_eq!(stealth.to_vec(), h(&w["stealthAddress"]));
        let by = &v["stealthAddress_by_spending_scheme"];
        assert_eq!(stealth.to_vec(), h(&by["0x01"]));
        assert_eq!(account_address(&load("derivations.json")["spending_scheme_0x02"], &stealth), h(&by["0x02"]));
    }
}

#[test]
fn range_check() {
    for c in load("range_check.json")["cases"].as_array().unwrap() {
        let got = tweak_from_base(&h(&c["base"]).try_into().unwrap()).map(|s| hex::encode(s.to_bytes())).unwrap_or_else(|| "fail".into());
        assert_eq!(got, c["H"].as_str().unwrap(), "{}", c["base_value"]);
    }
}

#[test]
fn meta_address_decoding() {
    for c in load("meta_address.json")["cases"].as_array().unwrap() {
        let d = MetaAddress::decode(&h(&c["meta"]));
        let want = &c["decoded"];
        match d {
            Ok(d) => {
                assert!(want["ok"].as_bool().unwrap(), "{}", c["case"]);
                let spends: Vec<Value> = d.meta.spends.iter().map(|(id, k)| serde_json::json!({ "spend_id": format!("0x{id:02x}"), "spend_pk": hex::encode(compressed(k)) })).collect();
                assert_eq!(serde_json::json!(spends), want["spending_schemes"], "{}", c["case"]);
                let skipped: Vec<String> = d.skipped_spends.iter().map(|id| format!("0x{id:02x}")).collect();
                assert_eq!(serde_json::json!(skipped), want["skipped_unknown_spending_schemes"]);
                let suites: Vec<String> = d.meta.suites.iter().map(|(id, _)| format!("0x{id:02x}")).collect();
                assert_eq!(serde_json::json!(suites), want["suites"]);
                let skipped: Vec<String> = d.skipped.iter().map(|id| format!("0x{id:02x}")).collect();
                assert_eq!(serde_json::json!(skipped), want["skipped_unknown"]);
            }
            Err(e) => {
                assert!(!want["ok"].as_bool().unwrap(), "{}", c["case"]);
                assert_eq!(format!("{e:?}"), want["error"].as_str().unwrap());
            }
        }
    }
}

#[test]
fn sender_choice() {
    for c in load("sender_choice.json")["cases"].as_array().unwrap() {
        let w = Wallet { deny: bytes_list(&c["deny"]).into_iter().collect(), deny_spend: bytes_list(&c["deny_spending_schemes"]).into_iter().collect(), ..Default::default() };
        let chosen = MetaAddress::from_bytes(&h(&c["meta"])).and_then(|m| {
            let (s, _) = w.choose(&m)?;
            let (sp, _) = w.choose_spend(&m)?;
            Some(serde_json::json!({ "suite": format!("0x{:02x}", s.id()), "spending_scheme": format!("0x{sp:02x}") }))
        });
        assert_eq!(chosen.unwrap_or(Value::Null), c["chosen"], "{}", c["case"]);
    }
}

#[test]
fn scan_rows() {
    let ders = load("derivations.json");
    let rows = load("scan_rows.json");
    let keys: Vec<SuiteKeys> = ders["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| ["0x01"].contains(&v["suite_id"].as_str().unwrap()))
        .map(|v| SuiteKeys { id: id_of(v), pk: h(&v["receiver"]["view_pk"]), sk: rebuild_keys(id_of(v), &v["receiver"]) })
        .collect();
    let wallet_of = |name: &str| {
        let rc = &rows["receivers"][name];
        assert_eq!(bytes_list(&rc["suites"]), keys.iter().map(|k| k.id).collect::<Vec<_>>());
        let spends: Vec<(u8, Scalar)> = rc["spending_schemes"].as_array().unwrap().iter().map(|x| (byte(&x["spend_id"]), scalar(&h(&x["spending_sk"])))).collect();
        let receiver = Receiver { spend_advertised: spends.iter().map(|x| x.0).collect(), spends, advertised: keys.iter().map(|k| k.id).collect(), keys: keys.clone() };
        Wallet { receiver: Some(receiver), ..Default::default() }
    };
    let mut checked = 0;
    for r in rows["rows"].as_array().unwrap() {
        let Some(a) = r.get("announcement") else { continue };
        let w = wallet_of(r["receiver"].as_str().unwrap());
        let stealth: [u8; 20] = h(&a["stealthAddress"]).try_into().unwrap();
        let got = w.scan(&stealth, &h(&a["ephemeralPubKey"]), &h(&a["metadata"]));
        let want = &r["expected"];
        match got {
            None => assert_eq!(want["result"], "skip", "{}", r["row"]),
            Some(p) => {
                assert_eq!(want["result"], "report", "{}", r["row"]);
                let note = match p.note { Note::Opened(_) => "opened", Note::Invalid => "invalid", Note::Absent => "absent" };
                assert_eq!(want["note"], note, "{}", r["row"]);
                assert_eq!(want["spending_scheme"], format!("0x{:02x}", p.spend), "{}", r["row"]);
                assert_eq!(hex::encode(p.stealth_sk.to_bytes()), want["stealth_sk"].as_str().unwrap());
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 16);
}

/// Section 4: every meta that decodes carries its version 3 commitment; section 4.1: a
/// sender that read the registered entries in order checks a delivered meta against the
/// current one, and picks a suite and spending scheme only from a meta that matches.
#[test]
fn commitments() {
    let mut n = 0;
    for c in load("meta_address.json")["cases"].as_array().unwrap() {
        if !c["commitment"].is_null() {
            assert_eq!(commitment(&h(&c["meta"])).to_vec(), h(&c["commitment"]), "{}", c["case"]);
            n += 1;
        }
    }
    assert!(n > 0);
    let registrant = [0x5au8; 20];
    for c in load("commitment.json")["cases"].as_array().unwrap() {
        let mut w = Wallet::default();
        let regs: Vec<Vec<u8>> = c["registered"].as_array().unwrap().iter().map(h).collect();
        for r in &regs {
            w.update_entry(&registrant, r);
        }
        let current = match Entry::decode(regs.last().unwrap()) {
            Ok(Entry::Commitment(_)) => "commitment".to_string(),
            Ok(Entry::Meta(_)) => "meta".to_string(),
            Err(e) => format!("error: {e:?}"),
        };
        assert_eq!(c["current_entry"], current.as_str(), "{}", c["case"]);
        let delivered = if c["delivered_text"].is_string() {
            let m = parse_st(c["delivered_text"].as_str().unwrap()).unwrap();
            assert_eq!(m, h(&c["delivered"]));
            Some(m)
        } else if c["delivered"].is_null() {
            None
        } else {
            Some(h(&c["delivered"]))
        };
        let delivery = delivered.as_ref().map(|m| format!("{:?}", w.deliver(&registrant, m)));
        assert_eq!(c["delivery"], serde_json::json!(delivery), "{}", c["case"]);
        let chosen = w.entry(&registrant).and_then(|m| {
            let (s, _) = w.choose(&m)?;
            let (sp, _) = w.choose_spend(&m)?;
            Some(serde_json::json!({ "suite": format!("0x{:02x}", s.id()), "spending_scheme": format!("0x{sp:02x}") }))
        });
        assert_eq!(chosen.unwrap_or(Value::Null), c["chosen"], "{}", c["case"]);
    }
}
