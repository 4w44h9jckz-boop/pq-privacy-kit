//! A leanPCS proof frame on the chain, with a real proof: the pool's approval, 2^18 rows.
use k256::ecdsa::SigningKey;
use pqkit_devchain::{
    Chain, Frame, FrameTx, Invalid, Mode,
    tx::{APPROVE_SCOPE_MASK, Address, LEANPCS_VERIFIER, SECP256K1_VERIFIER, address_key, claim},
};
use pqkit_interfaces::{TxDigest, proof::ProofSystem};
use pqkit_pool::{
    note,
    prover::{Approvals, FRAME_BYTES, proven, split},
};
use sha3::{Digest, Keccak256};
use std::sync::Arc;

const ETH: u128 = 1_000_000_000_000_000_000;
const PIOP: Address = [0x51; 20];
/// Code that reverts unless `HASCLAIM(calldata[0..32], calldata[32..])` holds.
const CHECKER: &str = "36602090038060206000376000600035b4601857600080fd5b00";

struct Eoa(SigningKey);

impl Eoa {
    fn address(&self) -> Address {
        let p = self.0.verifying_key().to_encoded_point(false);
        Keccak256::digest(&p.as_bytes()[1..])[12..].try_into().unwrap()
    }
}

fn word(a: Address) -> Vec<u8> {
    [&[0; 12][..], &a].concat()
}

/// Proof frames first: the leanPCS one, then the sender's signature; then approval and a call.
fn send(c: &mut Chain, eoa: &Eoa, lean: Frame, call: Frame, files: &[Vec<u8>]) -> Result<u8, Invalid> {
    let me = eoa.address();
    let sig = Frame::proof(SECP256K1_VERIFIER, 3_100, &claim(&address_key(&me), &[0; 32]), &[0; 65]);
    let mut t = FrameTx {
        chain_id: 7,
        nonce: c.nonce(me),
        sender: me,
        frames: vec![lean, sig, Frame::verify(APPROVE_SCOPE_MASK), call],
        max_fee: ETH / 100,
        max_priority_fee_per_gas: 0,
        blob_hashes: vec![],
    };
    let h = t.sig_hash_40().unwrap();
    let (s, id) = eoa.0.sign_prehash_recoverable(&h[..32]).unwrap();
    let f = &mut t.frames[1];
    f.data.truncate(2 + 32 + 32);
    f.data.extend([&[id.to_byte()][..], &s.to_bytes()].concat());
    assert_eq!(t.frames[0].mode, Mode::Proof);
    let r = c.submit_with(&t, &[], files)?;
    eprintln!("leanPCS frame: {} gas; transaction: {} gas", r.frames[0].gas, r.gas_used);
    Ok(r.frames[3].status)
}

#[test]
fn a_leanpcs_proof_frame_holds_only_with_its_statement_proven() {
    let (msk, salt) = ([3; 32], [4; 32]);
    let auth = note::auth(&salt, &note::authority(&msk));
    let bound = [5; 32];
    let mut tx = [0; 40];
    tx[..32].copy_from_slice(&bound);
    let approvals = Approvals::new(PIOP);
    let proof = approvals.prove(&auth, &(msk, salt), &TxDigest(tx)).unwrap();
    let (frame, file) = split(&proof).unwrap();
    assert_eq!(frame.len(), FRAME_BYTES);

    let eoa = Eoa(SigningKey::from_slice(&[9; 32]).unwrap());
    let mut c = Chain::new(7);
    c.fund(eoa.address(), 10 * ETH);
    let checker = [0xcc; 20];
    c.install(checker, &hex::decode(CHECKER).unwrap());
    c.install(PIOP, &approvals.system().piop_code());
    let lean = |data: &[u8]| Frame::proof(LEANPCS_VERIFIER, 400_000, &data[..98], &data[98..]);
    let ask = |verifier: Address| Frame::send(checker, 0, 50_000, [&word(verifier)[..], &frame[..98]].concat());

    // No leanPCS verifier on the chain yet.
    assert_eq!(
        send(&mut c, &eoa, lean(frame), ask(LEANPCS_VERIFIER), &[file.to_vec()]),
        Err(Invalid("no leanPCS verifier on this chain"))
    );
    c.set_pcs(Arc::new(|f: &[u8]| proven(f)));

    assert_eq!(send(&mut c, &eoa, lean(frame), ask(LEANPCS_VERIFIER), &[]), Err(Invalid("a statement is not proven")));
    let mut bad = file.to_vec();
    bad[100] ^= 1;
    assert_eq!(
        send(&mut c, &eoa, lean(frame), ask(LEANPCS_VERIFIER), &[bad]),
        Err(Invalid("a statement is not proven"))
    );

    assert_eq!(
        send(&mut c, &eoa, lean(frame), ask(LEANPCS_VERIFIER), &[file.to_vec()]),
        Ok(1),
        "HASCLAIM sees the claim"
    );

    // A transcript the PIOP rejects: the frame does not hold, and the transaction is invalid.
    let mut wrong = frame.to_vec();
    wrong[200] ^= 1;
    assert_eq!(
        send(&mut c, &eoa, lean(&wrong), ask(LEANPCS_VERIFIER), &[file.to_vec()]),
        Err(Invalid("a claim does not hold"))
    );
    // Another bound in the claim: the PIOP's transcript absorbs it, so the frame does not hold.
    let mut other = frame.to_vec();
    other[97] ^= 1;
    assert_eq!(
        send(&mut c, &eoa, lean(&other), ask(LEANPCS_VERIFIER), &[file.to_vec()]),
        Err(Invalid("a claim does not hold"))
    );

    // The PIOP named as the proof frame's verifier, given exactly its input (claim and transcript): it
    // returns the statement, so its claim holds with nothing proven. It holds under the PIOP's address,
    // so a contract that asks for LEANPCS_VERIFIER does not see it.
    let echo = Frame::proof(PIOP, 400_000, &frame[..98], &frame[138..]);
    assert_eq!(send(&mut c, &eoa, echo.clone(), ask(LEANPCS_VERIFIER), &[]), Ok(0));
    assert_eq!(send(&mut c, &eoa, echo, ask(PIOP), &[]), Ok(1), "the echo's claim is the PIOP's own");
}
