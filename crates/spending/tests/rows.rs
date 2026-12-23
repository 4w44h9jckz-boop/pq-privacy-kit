//! The rows against the vendored vectors and the vendored code, and their refusals.
use pqkit_interfaces::{
    Error, Family, Secret, TxDigest,
    spending::{Account, Spending},
};
use pqkit_spending::{Claimed, Eoa, LeanSphincs, PqStealth, Pqsap, Root, eip8141};
use pqsa_spending::{pq::PqScheme, wallet::PqMaster};
use serde_json::Value;
use zeroize::Zeroizing;

fn hex32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn secret(f: Family, b: [u8; 32]) -> Secret {
    Secret::new(f, Zeroizing::new(b))
}

/// scheme3's V3-16: the address and the key that a secret gives under ERC-8441.
#[test]
fn erc8441_vector() {
    let v: Value = serde_json::from_str(include_str!("../../../vendor/scheme666/vectors/section-2.json")).unwrap();
    let v = &v["vectors"]["V3-16"];
    let (g, e) = (&v["given"], &v["expect"]);
    let s = secret(PqStealth::FAMILY_OF, hex32(&g["ss"]));
    let key = pqsa_ec::decode_point(&hex::decode(g["spending_pk"].as_str().unwrap()).unwrap()).unwrap();
    let address = hex::decode(e["address"].as_str().unwrap()).unwrap();
    assert_eq!(Eoa::<PqStealth>::NEW.target(&key, &s, &()).unwrap(), address);
    assert_eq!(Claimed::<PqStealth>::NEW.target(&key, &s, &()).unwrap(), address);

    // The signature recovers to the account.
    let root = Zeroizing::new(hex32(&g["spending_sk"]));
    let tx = TxDigest([3; 40]);
    let [a] = &Eoa::<PqStealth>::NEW.spend(&root, &s, &tx).unwrap()[..] else { panic!() };
    assert_eq!(a.verifier, eip8141::SECP256K1_VERIFIER);
    assert_eq!(a.public[12..], address[..]);
    let rsv = [&a.data[1..], &a.data[..1]].concat();
    assert_eq!(pqsa_spending::native::ecdsa_recover(&tx.word(), &rsv).unwrap()[..], address[..]);
}

trait FamilyOf {
    const FAMILY_OF: Family;
}
impl<T: pqkit_spending::Tweak> FamilyOf for T {
    const FAMILY_OF: Family = T::FAMILY;
}

/// kem-agi's `stealth_sk`: the agile family's address is the vendored profile's.
#[test]
fn agile_family_matches_the_vendored_profile() {
    for i in 1u8..20 {
        let (ss, sk) = ([i; 32], [i.wrapping_mul(7) | 1; 32]);
        let key = pqsa_ec::public_point(&sk).unwrap();
        let want = pqsa_spending::profile::eoa_address(&key, &ss).map(|a| a.to_vec());
        let got = Eoa::<Pqsap>::NEW.target(&key, &secret(Pqsap::FAMILY_OF, ss), &());
        assert_eq!(got.ok(), want.ok());
    }
}

#[test]
fn a_secret_of_the_other_family_is_refused() {
    let key = pqsa_ec::public_point(&[1; 32]).unwrap();
    let s = secret(Pqsap::FAMILY_OF, [2; 32]);
    assert_eq!(Eoa::<PqStealth>::NEW.target(&key, &s, &()), Err(Error::WrongFamily));
    assert_eq!(
        Eoa::<PqStealth>::NEW.spend(&Zeroizing::new([1; 32]), &s, &TxDigest([0; 40])).err(),
        Some(Error::WrongFamily)
    );
}

/// Row M: the claim carries the classical key once and the new key's signature; later spends carry the
/// new key alone. The new key is the vendored derivation's, under leanSPHINCS's label.
#[test]
fn claimed_account() {
    let seed = [0x42; 32];
    let root = Root { spending: Zeroizing::new([5; 32]), pq: PqMaster::from_wallet_seed(&seed) };
    let row = Claimed::<PqStealth>::NEW;
    let s = secret(PqStealth::FAMILY_OF, [9; 32]);
    let address = row.target(&pqsa_ec::public_point(&root.spending).unwrap(), &s, &()).unwrap();

    let installs = row.installs(&root, &s).unwrap().unwrap();
    assert_eq!(installs[..20], eip8141::LEANSPHINCS_VERIFIER);
    assert_eq!(installs.len(), 20 + 40);
    let pk = installs[20..].to_vec();
    let vendored = pqsa_spending::row_m::account_seed::<LeanSphincs>(&root.pq, &[9; 32]);
    assert_eq!(LeanSphincs::public_key(&LeanSphincs::keygen(&vendored)), pk);

    let tx = TxDigest(core::array::from_fn(|i| i as u8));
    let both = row.claim(&root, &s, &tx).unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(both[0].public[12..], address[..]);
    assert_eq!((both[1].public.clone(), both[1].data.len()), (pk.clone(), 6772));
    assert!(LeanSphincs::verify(&pk, &tx.0, &both[1].data));
    assert!(!LeanSphincs::verify(&pk, &TxDigest([0; 40]).0, &both[1].data));

    let later = row.spend(&root, &s, &tx).unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].public, pk);

    // Another payment's account has another key; another seed has another key.
    let other = row.installs(&root, &secret(PqStealth::FAMILY_OF, [8; 32])).unwrap().unwrap();
    assert_ne!(other[20..], pk[..]);
    let thief = Root { pq: PqMaster::from_wallet_seed(&[0x43; 32]), ..root.clone() };
    assert_ne!(row.installs(&thief, &s).unwrap().unwrap()[20..], pk[..]);
    assert_eq!(eip8141::set_key_call(&installs)[0], 0x01);
}
