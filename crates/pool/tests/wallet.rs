//! The pool in a wallet: a note paid through the agile suites and found by scanning, the pool address,
//! and an approval as the authorization its leanPCS frame takes.
use pqkit_carrier::frame::{LEANPCS_PROOF, LEANPCS_VERIFIER, Slot};
use pqkit_interfaces::{
    Error, TxDigest,
    authority::Authority,
    keys::{KeyTree, Published},
    membership::HeldSet,
    pay::{self, Payment},
    proof::ProofSystem,
    spending::{Notes, Spending},
    viewing::Notification,
};
use pqkit_keys::Wallet;
use pqkit_pool::{
    note,
    prover::{Approvals, FRAME_BYTES},
    tree::Tree,
    wallet::{ETHER, OneSecret, PoolAddress, PoolKeys, PoolNote, Value},
};
use pqkit_viewing::suites::{self, Suites};
use pqkit_wallet::{Changes, OsRandom, Rules};
use zeroize::Zeroizing;

fn bob() -> PoolKeys {
    PoolKeys(Wallet::new(Zeroizing::new([0xb0; 64])).pool(&[0x01, 0x03]))
}

#[test]
fn a_note_is_paid_and_found() {
    let bob = bob();
    let (address, bytes) = bob.publish();
    assert_eq!(PoolAddress::from_bytes(&bytes), Ok(address.clone()));
    let to = Published { owner: b"bob".to_vec(), bytes, keys: address.view.clone() };
    let value = Value { token: ETHER, amount: 1_000 };
    let payment = Payment { viewing: &Suites, spending: &PoolNote, to: &to, key: &address.mpk, terms: &value };
    let rules = Rules::new(Changes::Accept);
    let (unsent, created) =
        pay::send_with(&payment, &mut (), &rules, &mut OsRandom, |_, s| PoolNote.created(&address.mpk, s, &value))
            .unwrap();
    assert_eq!(unsent.target(), note::note(&created.npk, &ETHER, 1_000));
    let n = unsent.release(|| Ok::<_, ()>(())).unwrap();
    // As the pool's event carries it: the note, and the envelope as one byte string.
    let envelope = suites::join(&n);
    assert_eq!(envelope.len(), suites::envelope_len(envelope[0], 48).unwrap());
    let n = Notification { target: n.target, parts: suites::split(&envelope).unwrap() };

    let found = pay::scan(&Suites, &PoolNote, &bob.scan(), &address.mpk, &mut (), &n).unwrap();
    assert_eq!(found.terms, value);
    let mut tree = Tree::new();
    let index = tree.append(n.target[..].try_into().unwrap()).unwrap();
    let spent = PoolNote.spent(found.candidate.as_ref(), &found.terms, tree.path(index).unwrap()).unwrap();
    assert_eq!(note::npk(&bob.prove().mpk(), &spent.random), created.npk);
    assert_eq!(PoolNote.nullifier(&bob.prove(), index), note::nullifier(&bob.prove().nk, index));

    // Carol does not find it.
    let carol = PoolKeys(Wallet::new(Zeroizing::new([0xc0; 64])).pool(&[0x01, 0x03]));
    let (carol_address, _) = carol.publish();
    assert!(pay::scan(&Suites, &PoolNote, &carol.scan(), &carol_address.mpk, &mut (), &n).is_none());
    // A secret of another family gives no note.
    let other = pqkit_interfaces::Secret::new(pqkit_interfaces::Family("other/v1"), Zeroizing::new([0; 32]));
    assert_eq!(PoolNote.target(&address.mpk, &other, &value), Err(Error::WrongFamily));
}

#[test]
fn the_pool_address_reads_back_only_whole() {
    let (address, bytes) = bob().publish();
    assert_eq!(address.view.len(), 2);
    for cut in [0, 31, 32, 33, bytes.len() - 1] {
        assert_eq!(PoolAddress::from_bytes(&bytes[..cut]), Err(Error::Malformed), "{cut}");
    }
    assert_eq!(PoolAddress::from_bytes(&[&bytes[..], &[0]].concat()), Err(Error::Malformed));
    assert_eq!(PoolAddress { mpk: [0; 32], view: vec![] }.to_bytes(), Err(Error::Malformed));
}

#[test]
fn an_approval_fits_its_leanpcs_slot() {
    let piop = [0x51; 20];
    let approvals = Approvals::new(piop);
    let bob = bob();
    let salt = [4; 32];
    let bound = [5; 32];
    let tx = TxDigest::from(bound);
    let one = OneSecret(&approvals);
    let a = one.approve(&bob.spend(), &salt, &tx).unwrap();
    let auth = one.commit(&one.value(&bob.spend()), &salt);
    assert_eq!(auth, note::auth(&salt, &bob.prove().authority));
    let slot = Slot::leanpcs(piop, &auth, &bound, 60_000);
    assert_eq!((a.verifier.as_slice(), &a.public), (&LEANPCS_VERIFIER[..], &slot.public()));
    // The claim leanPCS proves is the one the slot puts in its frame.
    assert_eq!(approvals.system().claim(&auth, &bound), [&[32, 64][..], &slot.public()].concat());
    assert!(a.data.len() > LEANPCS_PROOF as usize);
    // The frame's claim and the data make the proof again.
    let proof = [approvals.system().claim(&auth, &bound), a.data.clone()].concat();
    assert_eq!(proof.len() - (a.data.len() - LEANPCS_PROOF as usize), FRAME_BYTES);
    assert!(approvals.verify(&auth, &tx, &proof));
    assert!(!approvals.verify(&auth, &TxDigest::from([6; 32]), &proof));
    // Another secret has another authority, and so another `auth`.
    let other = Zeroizing::new([7; 32]);
    let b = one.approve(&other, &salt, &tx).unwrap();
    assert_ne!(b.public, a.public);
}
