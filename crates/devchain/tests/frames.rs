//! The frame rules the end-to-end runs rely on, each with the case it refuses.
use k256::ecdsa::SigningKey;
use lean_sphincs::LeanSphincsExpandedSecretKey;
use pqkit_devchain::{
    Chain, Frame, FrameTx, Invalid, Mode, blob,
    tx::{
        APPROVE_SCOPE_MASK, ATOMIC_BATCH_FLAG, Address, LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER, address_key, claim,
    },
};
use sha3::{Digest, Keccak256};

const ETH: u128 = 1_000_000_000_000_000_000;

struct Eoa(SigningKey);

impl Eoa {
    fn new(seed: u8) -> Self {
        Self(SigningKey::from_slice(&[seed; 32]).unwrap())
    }
    fn address(&self) -> Address {
        let p = self.0.verifying_key().to_encoded_point(false);
        Keccak256::digest(&p.as_bytes()[1..])[12..].try_into().unwrap()
    }
    /// A secp256k1 proof frame for the signature hash, with a placeholder proof.
    fn frame(&self) -> Frame {
        Frame::proof(SECP256K1_VERIFIER, 3_100, &claim(&address_key(&self.address()), &[0; 32]), &[0; 65])
    }
    fn proof(&self, h: &[u8]) -> Vec<u8> {
        let (sig, id) = self.0.sign_prehash_recoverable(h).unwrap();
        [&[id.to_byte()][..], &sig.to_bytes()].concat()
    }
}

fn lean(seed: u8) -> LeanSphincsExpandedSecretKey {
    LeanSphincsExpandedSecretKey::new(&[seed; 32])
}

fn lean_frame(sk: &LeanSphincsExpandedSecretKey) -> Frame {
    Frame::proof(LEANSPHINCS_VERIFIER, 23_600, &claim(&sk.public_key().to_bytes(), &[0; 40]), &[0; 6772])
}

fn tx(sender: Address, nonce: u64, frames: Vec<Frame>) -> FrameTx {
    FrameTx { chain_id: 7, nonce, sender, frames, max_fee: ETH / 100, max_priority_fee_per_gas: 0, blob_hashes: vec![] }
}

/// Fills the proofs: secp256k1 frames by `eoas`, leanSPHINCS frames by `leans`, in order.
fn sign(mut t: FrameTx, eoas: &[&Eoa], leans: &[&LeanSphincsExpandedSecretKey]) -> FrameTx {
    let h = t.sig_hash_40().unwrap();
    let (mut e, mut l) = (eoas.iter(), leans.iter());
    for f in t.frames.iter_mut().filter(|f| f.mode == Mode::Proof) {
        let end = 2 + f.data[0] as usize + f.data[1] as usize;
        let proof = match f.target {
            Some(SECP256K1_VERIFIER) => e.next().unwrap().proof(&h[..32]),
            Some(LEANSPHINCS_VERIFIER) => l.next().unwrap().sign(&h).to_bytes().to_vec(),
            _ => continue,
        };
        f.data.truncate(end);
        f.data.extend(proof);
    }
    assert_eq!(t.sig_hash_40().unwrap(), h, "the proofs do not change the hash");
    t
}

fn chain_with(eoas: &[&Eoa]) -> Chain {
    let mut c = Chain::new(7);
    for e in eoas {
        c.fund(e.address(), 10 * ETH);
    }
    c
}

#[test]
fn a_transfer_from_an_account_without_code() {
    let (alice, bob) = (Eoa::new(1), Eoa::new(2));
    let mut c = chain_with(&[&alice]);
    let t = sign(
        tx(
            alice.address(),
            0,
            vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK), Frame::send(bob.address(), ETH, 30_000, vec![])],
        ),
        &[&alice],
        &[],
    );
    let r = c.submit(&t).unwrap();
    assert_eq!(r.frames.iter().map(|f| f.status).collect::<Vec<_>>(), [1, 1, 1]);
    assert_eq!(c.balance(bob.address()), ETH);
    assert_eq!(c.balance(alice.address()), 9 * ETH - r.fee);
    assert_eq!(r.fee, u128::from(r.gas_used) * c.base_fee);
    assert_eq!(c.nonce(alice.address()), 1);
    assert_eq!(r.payer, alice.address());
    // The same transaction again: its nonce is spent.
    assert_eq!(c.submit(&t), Err(Invalid("nonce")));
}

#[test]
fn claims_that_do_not_hold() {
    let (alice, mallory, bob) = (Eoa::new(1), Eoa::new(3), Eoa::new(2));
    let mut c = chain_with(&[&alice, &mallory]);
    let frames =
        vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK), Frame::send(bob.address(), ETH, 30_000, vec![])];
    // Mallory signs Alice's claim.
    let t = sign(tx(alice.address(), 0, frames.clone()), &[&mallory], &[]);
    assert_eq!(c.submit(&t), Err(Invalid("a claim does not hold")));
    // Mallory proves her own key; Alice's is not proved.
    let mut f = frames.clone();
    f[0] = mallory.frame();
    let t = sign(tx(alice.address(), 0, f), &[&mallory], &[]);
    assert_eq!(c.submit(&t), Err(Invalid("a verify frame failed")));
    // No approval before the sender frame.
    let t = sign(
        tx(alice.address(), 0, vec![alice.frame(), Frame::send(bob.address(), ETH, 30_000, vec![])]),
        &[&alice],
        &[],
    );
    assert_eq!(c.submit(&t), Err(Invalid("no frame approved payment")));
    // A signature over another transaction.
    let other = sign(tx(alice.address(), 1, frames.clone()), &[&alice], &[]);
    let mut t = tx(alice.address(), 0, frames);
    t.frames[0] = other.frames[0].clone();
    assert_eq!(c.submit(&t), Err(Invalid("a claim does not hold")));
    assert_eq!((c.balance(bob.address()), c.nonce(alice.address())), (0, 0));
}

#[test]
fn set_key_turns_the_classical_key_off() {
    let (alice, bob) = (Eoa::new(1), Eoa::new(2));
    let sk = lean(9);
    let pk = sk.public_key().to_bytes();
    let mut c = chain_with(&[&alice]);
    let install = [&[0x01][..], &LEANSPHINCS_VERIFIER, &pk].concat();
    let set = |c: &Chain, leans: &[&LeanSphincsExpandedSecretKey]| {
        let mut frames = vec![alice.frame()];
        frames.extend(leans.iter().map(|k| lean_frame(k)));
        frames.extend([Frame::verify(APPROVE_SCOPE_MASK), Frame::send(alice.address(), 0, 80_000, install.clone())]);
        sign(tx(alice.address(), c.nonce(alice.address()), frames), &[&alice], leans)
    };
    // Without a proof by the new key, the operation reverts and the account stays as it was.
    let r = c.submit(&set(&c, &[])).unwrap();
    assert_eq!(r.frames[2].status, 0);
    assert!(c.code(alice.address()).is_empty());
    // With both proofs, the account is keyed.
    let r = c.submit(&set(&c, &[&sk])).unwrap();
    assert_eq!(r.frames[3].status, 1);
    assert_eq!(c.code(alice.address()), [&[0xef, 0x01, 0x01][..], &[0; 18], &[0x81, 0x41]].concat());
    assert_eq!(c.account_key(alice.address()), (LEANSPHINCS_VERIFIER, pk.to_vec()));
    // Now the classical key cannot move the funds.
    let n = c.nonce(alice.address());
    let spend = |f: Vec<Frame>| tx(alice.address(), n, f);
    let pay = Frame::send(bob.address(), ETH, 30_000, vec![]);
    let t = sign(spend(vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK), pay.clone()]), &[&alice], &[]);
    assert_eq!(c.submit(&t), Err(Invalid("a verify frame failed")));
    // The leanSPHINCS key can.
    let t = sign(spend(vec![lean_frame(&sk), Frame::verify(APPROVE_SCOPE_MASK), pay]), &[], &[&sk]);
    let r = c.submit(&t).unwrap();
    assert_eq!(c.balance(bob.address()), ETH);
    println!("a transfer under a leanSPHINCS key: {} gas, {} bytes", r.gas_used, t.encode().len());
}

/// Code that reverts unless `HASCLAIM(calldata[0..32], calldata[32..])` holds.
const CHECKER: &str = "36602090038060206000376000600035b4601857600080fd5b00";

#[test]
fn hasclaim_sees_the_transactions_claims() {
    let (alice, bob) = (Eoa::new(1), Eoa::new(2));
    let mut c = chain_with(&[&alice]);
    let checker = [0xcc; 20];
    c.install(checker, &hex::decode(CHECKER).unwrap());
    let ask = |verifier: Address, key: &Address| {
        let mut word = [0; 32];
        word[12..].copy_from_slice(&verifier);
        [&word[..], &claim(&address_key(key), &[0; 32])].concat()
    };
    let frames =
        |data: Vec<u8>| vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK), Frame::send(checker, 0, 30_000, data)];
    let n = |c: &Chain| c.nonce(alice.address());
    let r = c
        .submit(&sign(tx(alice.address(), n(&c), frames(ask(SECP256K1_VERIFIER, &alice.address()))), &[&alice], &[]))
        .unwrap();
    assert_eq!(r.frames[2].status, 1, "Alice's claim is there");
    let r = c
        .submit(&sign(tx(alice.address(), n(&c), frames(ask(SECP256K1_VERIFIER, &bob.address()))), &[&alice], &[]))
        .unwrap();
    assert_eq!(r.frames[2].status, 0, "Bob's is not");
    let r = c
        .submit(&sign(tx(alice.address(), n(&c), frames(ask(LEANSPHINCS_VERIFIER, &alice.address()))), &[&alice], &[]))
        .unwrap();
    assert_eq!(r.frames[2].status, 0, "nor Alice's key under another verifier");
}

#[test]
fn contract_verifiers_run_in_the_pure_context() {
    let alice = Eoa::new(1);
    let mut c = chain_with(&[&alice]);
    // Accepts iff the last byte of its input is 1.
    let accepts = [0xa1; 20];
    c.install(accepts, &hex::decode("36600190033560001a600114601057fe5b00").unwrap());
    // Reads its storage, which the pure context forbids.
    let reads = [0xa2; 20];
    c.install(reads, &hex::decode("60005450").unwrap());
    let with = |c: &Chain, verifier: Address, proof: u8| {
        let f = Frame::proof(verifier, 10_000, &claim(&[5; 32], &[6; 33]), &[proof]);
        sign(
            tx(alice.address(), c.nonce(alice.address()), vec![f, alice.frame(), Frame::verify(APPROVE_SCOPE_MASK)]),
            &[&alice],
            &[],
        )
    };
    assert!(c.submit(&with(&c, accepts, 1)).is_ok());
    assert_eq!(c.submit(&with(&c, accepts, 0)), Err(Invalid("a claim does not hold")));
    assert_eq!(c.submit(&with(&c, reads, 1)), Err(Invalid("a claim does not hold")));
    // An account without code is no verifier.
    assert_eq!(c.submit(&with(&c, [0xa3; 20], 1)), Err(Invalid("a claim does not hold")));
}

#[test]
fn an_atomic_batch_is_undone_together() {
    let (alice, bob) = (Eoa::new(1), Eoa::new(2));
    let mut c = chain_with(&[&alice]);
    let failing = [0xfd; 20];
    c.install(failing, &[0x60, 0x00, 0x80, 0xfd]);
    let mut first = Frame::send(bob.address(), ETH, 30_000, vec![]);
    first.flags = ATOMIC_BATCH_FLAG;
    let t = sign(
        tx(
            alice.address(),
            0,
            vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK), first, Frame::send(failing, 0, 30_000, vec![])],
        ),
        &[&alice],
        &[],
    );
    let r = c.submit(&t).unwrap();
    assert_eq!(r.frames.iter().map(|f| f.status).collect::<Vec<_>>(), [1, 1, 1, 0]);
    assert_eq!(c.balance(bob.address()), 0, "the first transfer was undone with the batch");
}

#[test]
fn fees_are_paid_up_front_and_refunded() {
    let (alice, bob) = (Eoa::new(1), Eoa::new(2));
    let mut c = chain_with(&[]);
    c.fund(alice.address(), ETH / 1_000_000);
    let frames = vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK), Frame::send(bob.address(), 1, 30_000, vec![])];
    let mut t = tx(alice.address(), 0, frames.clone());
    t.max_fee = 1_000;
    assert_eq!(c.submit(&sign(t, &[&alice], &[])), Err(Invalid("max fee below the base fees")));
    // Alice cannot cover the maximum cost.
    assert_eq!(c.submit(&sign(tx(alice.address(), 0, frames), &[&alice], &[])), Err(Invalid("a verify frame failed")));
}

#[test]
fn blobs_match_their_hashes_and_are_served_for_18_days() {
    let alice = Eoa::new(1);
    let mut c = chain_with(&[&alice]);
    let mut b = vec![0; blob::BLOB_BYTES];
    b[1..4].copy_from_slice(b"pq!");
    let h = blob::versioned_hash(&blob::commitment(&b).unwrap());
    let mut t = tx(alice.address(), 0, vec![alice.frame(), Frame::verify(APPROVE_SCOPE_MASK)]);
    t.blob_hashes = vec![h];
    let t = sign(t, &[&alice], &[]);
    let mut wrong = b.clone();
    wrong[1] = b'P';
    assert_eq!(c.clone().submit_with_blobs(&t, &[wrong]), Err(Invalid("blob does not match its versioned hash")));
    let r = c.submit_with_blobs(&t, &[b.clone()]).unwrap();
    assert!(r.fee > u128::from(r.gas_used) * c.base_fee, "blob gas is paid too");
    assert_eq!(c.blob(&h), Some(&b[..]));
    c.advance(blob::SERVED_BLOCKS - 1);
    assert!(c.blob(&h).is_some());
    c.advance(1);
    assert_eq!(c.blob(&h), None, "pruned");
}
