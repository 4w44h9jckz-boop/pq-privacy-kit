//! End to end on the simulated chain: pay, scan, claim, refuse ECDSA, sweep.
//!
//! The viewing layer is the real ERC-8441 (schemeId 3) crate, unchanged, so the first test
//! is also the migration case: an ERC-8441 stealth EOA claimed in place under Row M.

use pqsa_core::{ExportableSpendKey, SenderState, StealthScheme};
use pqsa_per_payment::SchemeId3;
use pqsa_spending::native::{self, Installer, KeyInstall, VerifierId};
use pqsa_spending::pq::{PqScheme, SlhDsaStandIn};
use pqsa_spending::row_m::{self, AccountKey, Bootstrap};
use pqsa_spending::row_z;
use pqsa_spending::sim::{Chain, EcdsaPolicy, KeyState, Refusal};
use pqsa_spending::wallet::{PqMaster, ZkMaster};
use pqsa_spending::{Error, profile};
use zeroize::Zeroizing;

type P = SlhDsaStandIn;
const CHAIN: u64 = 7_011_893;
const FEE: u128 = 1_000;
const ETHER: u128 = 1_000_000_000_000_000_000;

/// An ERC-8441 payment, matched: (stealth address, ss, stealth_sk).
fn erc8441_payment(i: u64) -> ([u8; 20], [u8; 32], Zeroizing<[u8; 32]>) {
    let seed: Vec<u8> = (0..SchemeId3::KEYGEN_SEED_BYTES as u32).map(|i| (i as u8).wrapping_mul(7).wrapping_add(3)).collect();
    let (meta, master, tracking) = SchemeId3::keygen(&seed).unwrap();
    let mut sender = SenderState::resume(&[0x5a; 32], i);
    let ann_seed = sender.draw_seed::<SchemeId3>().unwrap();
    let ann = SchemeId3::announce(&meta, &ann_seed).unwrap();
    let scanner = SchemeId3::bind(&tracking, &meta).unwrap();
    let m = SchemeId3::scan(&scanner, &ann).expect("scans");
    let sk = SchemeId3::spend_key(&master, &m).unwrap();
    let mut b = Zeroizing::new([0u8; 32]);
    b.copy_from_slice(SchemeId3::spend_key_bytes(&sk));
    (m.stealth_address, *m.shared_secret, b)
}

fn ecdsa_transfer(sk: &[u8; 32], from: [u8; 20], nonce: u64, to: [u8; 20]) -> native::Tx {
    let body = native::TxBody { chain_id: CHAIN, account: from, nonce, fee: FEE, call: native::Call::Transfer { to, value: 1, data: vec![] } };
    let h = body.sighash();
    native::Tx { body, proofs: vec![native::Proof { verifier: VerifierId::Secp256k1, public: vec![], data: native::ecdsa_sign(sk, &h).unwrap() }] }
}

#[test]
fn erc8441_stealth_eoa_claim_refuse_ecdsa_sweep() {
    let (addr, ss, stealth_sk) = erc8441_payment(0);
    let pq_master = PqMaster::from_wallet_seed(b"recipient wallet seed");
    let mut chain = Chain::<P>::new(CHAIN, EcdsaPolicy::CutoffExemptNeverSeen);
    chain.credit(addr, ETHER);

    let sk_copy = *stealth_sk;
    let boot = Bootstrap::new(addr, stealth_sk).unwrap();
    let key = AccountKey::<P>::derive(&pq_master, addr, &ss);
    let claim = row_m::claim(&boot, &key, CHAIN, Installer::SetKey, FEE).unwrap();
    chain.apply(&claim).unwrap();
    assert_eq!(chain.account(&addr).key, KeyState::Installed { verifier: VerifierId::LeanSphincs, pk: key.pk.clone() });

    // The old key no longer authorises anything.
    let main = [0x11; 20];
    assert_eq!(chain.apply(&ecdsa_transfer(&sk_copy, addr, 1, main)), Err(Error::Refused(Refusal::EcdsaDisabled)));

    // Sweep, later, separately, with the PQ key.
    let left = chain.account(&addr).balance;
    let sweep = row_m::spend(&key, CHAIN, 1, FEE, main, left - FEE, vec![]);
    chain.apply(&sweep).unwrap();
    assert_eq!(chain.account(&addr).balance, 0);
    assert_eq!(chain.account(&main).balance, ETHER - 2 * FEE);
}

#[test]
fn keystore_delegation_installer_works_the_same() {
    let (addr, ss, sk) = erc8441_payment(1);
    let pq_master = PqMaster::from_wallet_seed(b"recipient wallet seed");
    let mut chain = Chain::<P>::new(CHAIN, EcdsaPolicy::Allowed);
    chain.credit(addr, ETHER);
    let key = AccountKey::<P>::derive(&pq_master, addr, &ss);
    let boot = Bootstrap::new(addr, sk).unwrap();
    let inst = Installer::KeystoreDelegation { default_account: [0xde; 20] };
    chain.apply(&row_m::claim(&boot, &key, CHAIN, inst, FEE).unwrap()).unwrap();
}

#[test]
fn a_claim_is_the_canonical_migration_tx_with_nothing_added() {
    // An ordinary EOA migrating, built by the ecosystem's function.
    let ordinary_sk = [0x42; 32];
    let ordinary = pqsa_ec::address_of(&pqsa_ec::public_point(&ordinary_sk).unwrap());
    let other_key = <P as PqScheme>::keygen(&[9u8; 48]);
    let install = KeyInstall { installer: Installer::SetKey, verifier: VerifierId::LeanSphincs, pk: P::public_key(&other_key) };
    let ordinary_tx = native::migration_tx((CHAIN, ordinary, 0, FEE), &ordinary_sk, install, |h| P::sign(&other_key, h)).unwrap();

    let (addr, ss, sk) = erc8441_payment(2);
    let key = AccountKey::<P>::derive(&PqMaster::from_wallet_seed(b"w"), addr, &ss);
    let claim = row_m::claim(&Bootstrap::new(addr, sk).unwrap(), &key, CHAIN, Installer::SetKey, FEE).unwrap();

    assert_eq!(claim.shape(), ordinary_tx.shape());
    assert_eq!(claim.proof_bytes(), ordinary_tx.proof_bytes());
}

#[test]
fn strict_cutoff_stops_row_m_but_not_row_z() {
    let (addr, ss, sk) = erc8441_payment(3);
    let pq_master = PqMaster::from_wallet_seed(b"w");
    let mut chain = Chain::<P>::new(CHAIN, EcdsaPolicy::CutoffStrict);
    chain.credit(addr, ETHER);
    let key = AccountKey::<P>::derive(&pq_master, addr, &ss);
    let claim = row_m::claim(&Bootstrap::new(addr, sk).unwrap(), &key, CHAIN, Installer::SetKey, FEE).unwrap();
    assert_eq!(chain.apply(&claim), Err(Error::Refused(Refusal::EcdsaCutoff)));

    // Row Z under the same chain.
    let msk = ZkMaster::from_wallet_seed(b"w");
    let c = row_z::commitment(&msk); // published as spend_pk
    let z_addr = row_z::address(&c, &ss); // what the sender pays
    chain.credit(z_addr, ETHER);
    let zkey = AccountKey::<P>::derive(&pq_master, z_addr, &ss);
    let tx = row_z::claim(&msk, &ss, CHAIN, Installer::SetKey, FEE, zkey.pk.clone(), |h| zkey.sign(h));
    assert_eq!(tx.body.account, z_addr);
    chain.apply(&tx).unwrap();
    chain.apply(&row_m::spend(&zkey, CHAIN, 1, FEE, [0x22; 20], 5, vec![])).unwrap();
}

#[test]
fn the_exemption_covers_only_a_never_seen_key_installing() {
    let (addr, ss, sk) = erc8441_payment(4);
    let mut chain = Chain::<P>::new(CHAIN, EcdsaPolicy::CutoffExemptNeverSeen);
    chain.credit(addr, ETHER);
    // A plain ECDSA transfer is not an install: refused.
    assert_eq!(chain.apply(&ecdsa_transfer(&sk, addr, 0, [1; 20])), Err(Error::Refused(Refusal::EcdsaCutoff)));
    let key = AccountKey::<P>::derive(&PqMaster::from_wallet_seed(b"w"), addr, &ss);
    chain.apply(&row_m::claim(&Bootstrap::new(addr, sk).unwrap(), &key, CHAIN, Installer::SetKey, FEE).unwrap()).unwrap();
}

#[test]
fn row_z_claims_resist_outsiders_and_front_running() {
    let ss = [0x77; 32];
    let msk = ZkMaster::from_wallet_seed(b"recipient");
    let c = row_z::commitment(&msk);
    let addr = row_z::address(&c, &ss);
    let mut chain = Chain::<P>::new(CHAIN, EcdsaPolicy::CutoffStrict);
    chain.credit(addr, ETHER);
    let pq_master = PqMaster::from_wallet_seed(b"recipient");
    let key = AccountKey::<P>::derive(&pq_master, addr, &ss);

    // The sender knows C and ss, not msk: a guessed msk proves nothing.
    let wrong = ZkMaster::from_wallet_seed(b"sender");
    let attacker_key = <P as PqScheme>::keygen(&[3u8; 48]);
    let forged = row_z::claim(&wrong, &ss, CHAIN, Installer::SetKey, FEE, P::public_key(&attacker_key), |h| P::sign(&attacker_key, h));
    assert_ne!(forged.body.account, addr, "a wrong msk lands on another address");
    let mut redirected = forged.clone();
    redirected.body.account = addr;
    assert_eq!(chain.apply(&redirected), Err(Error::Refused(Refusal::BadClaim)));

    // Front-running: take the honest proof and swap in the attacker's key.
    let honest = row_z::claim(&msk, &ss, CHAIN, Installer::SetKey, FEE, key.pk.clone(), |h| key.sign(h));
    let mut stolen = honest.clone();
    if let native::Call::InstallKey(k) = &mut stolen.body.call {
        k.pk = P::public_key(&attacker_key);
    }
    let h = stolen.body.sighash();
    stolen.proofs[1] = native::Proof { verifier: VerifierId::LeanSphincs, public: P::public_key(&attacker_key), data: P::sign(&attacker_key, &h) };
    // The proof is bound to the sighash and new_pk, so the swap fails even first in line.
    assert_eq!(chain.apply(&stolen), Err(Error::Refused(Refusal::BadClaim)));
    chain.apply(&honest).unwrap();
    assert_eq!(chain.account(&addr).key, KeyState::Installed { verifier: VerifierId::LeanSphincs, pk: key.pk.clone() });
}

#[test]
fn pq_keys_are_per_account_and_independent_of_ec_keys() {
    let m = PqMaster::from_wallet_seed(b"w");
    let a = row_m::account_seed::<P>(&m, &[1; 32]);
    let b = row_m::account_seed::<P>(&m, &[2; 32]);
    assert_ne!(*a, *b);
    // Same ss, different spending keys: same PQ key. The PQ key depends on pq_master and ss
    // only, never on stealth_sk, which a quantum attacker recovers once the claim is public.
    let ss = [5; 32];
    let b1 = Bootstrap::from_profile(&[0x11; 32], &ss).unwrap();
    let b2 = Bootstrap::from_profile(&[0x12; 32], &ss).unwrap();
    assert_ne!(b1.address(), b2.address());
    let k1 = AccountKey::<P>::derive(&m, b1.address(), &ss);
    let k2 = AccountKey::<P>::derive(&m, b2.address(), &ss);
    assert_eq!(k1.pk, k2.pk);
}

#[test]
fn row_m_address_is_spend_id_0x01s() {
    let spending_sk = [0x31; 32];
    let spending_pk = pqsa_ec::public_point(&spending_sk).unwrap();
    let ss = [0x99; 32];
    let b = Bootstrap::from_profile(&spending_sk, &ss).unwrap();
    assert_eq!(b.address(), profile::eoa_address(&spending_pk, &ss).unwrap());
    assert!(matches!(Bootstrap::new([0; 20], Zeroizing::new([0x31; 32])), Err(Error::KeyMismatch)));
}

/// Proof bytes of a claim and a sweep **under the SLH-DSA-SHA2-128s stand-in**: ECDSA 65 B,
/// stand-in public key 32 B, stand-in signature 7,856 B. `docs/cost.md` quotes these;
/// leanSPHINCS's own sizes replace them when it exists.
#[test]
fn stand_in_proof_sizes() {
    let (addr, ss, sk) = erc8441_payment(5);
    let key = AccountKey::<P>::derive(&PqMaster::from_wallet_seed(b"w"), addr, &ss);
    let claim = row_m::claim(&Bootstrap::new(addr, sk).unwrap(), &key, CHAIN, Installer::SetKey, FEE).unwrap();
    assert_eq!(claim.proofs[0].data.len(), 65);
    assert_eq!(key.pk.len(), 32);
    assert_eq!(claim.proofs[1].data.len(), 7_856);
    assert_eq!(claim.proof_bytes(), 65 + 32 + 7_856);
    let sweep = row_m::spend(&key, CHAIN, 1, FEE, [0; 20], 1, vec![]);
    assert_eq!(sweep.proof_bytes(), 32 + 7_856);
}
