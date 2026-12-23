//! What the chain's tests share: accounts, frames and their proofs.
#![allow(dead_code)]
use k256::ecdsa::SigningKey;
use lean_sphincs::LeanSphincsExpandedSecretKey;
use pqkit_devchain::{
    Chain, Frame, FrameTx, Mode,
    tx::{Address, LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER, address_key, claim},
};
use sha3::{Digest, Keccak256};

pub const ETH: u128 = 1_000_000_000_000_000_000;

pub struct Eoa(pub SigningKey);

impl Eoa {
    pub fn new(seed: u8) -> Self {
        Self(SigningKey::from_slice(&[seed; 32]).unwrap())
    }
    pub fn address(&self) -> Address {
        let p = self.0.verifying_key().to_encoded_point(false);
        Keccak256::digest(&p.as_bytes()[1..])[12..].try_into().unwrap()
    }
    /// A secp256k1 proof frame for the signature hash, with a placeholder proof.
    pub fn frame(&self) -> Frame {
        Frame::proof(SECP256K1_VERIFIER, 3_100, &claim(&address_key(&self.address()), &[0; 32]), &[0; 65])
    }
    pub fn proof(&self, h: &[u8]) -> Vec<u8> {
        let (sig, id) = self.0.sign_prehash_recoverable(h).unwrap();
        [&[id.to_byte()][..], &sig.to_bytes()].concat()
    }
}

pub fn lean(seed: u8) -> LeanSphincsExpandedSecretKey {
    LeanSphincsExpandedSecretKey::new(&[seed; 32])
}

pub fn lean_frame(sk: &LeanSphincsExpandedSecretKey) -> Frame {
    Frame::proof(LEANSPHINCS_VERIFIER, 23_600, &claim(&sk.public_key().to_bytes(), &[0; 40]), &[0; 6772])
}

pub fn tx(sender: Address, nonce: u64, frames: Vec<Frame>) -> FrameTx {
    FrameTx { chain_id: 7, nonce, sender, frames, max_fee: ETH / 100, max_priority_fee_per_gas: 0, blob_hashes: vec![] }
}

/// Fills the proofs: secp256k1 frames by `eoas`, leanSPHINCS frames by `leans`, in order.
pub fn sign(mut t: FrameTx, eoas: &[&Eoa], leans: &[&LeanSphincsExpandedSecretKey]) -> FrameTx {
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

pub fn chain_with(eoas: &[&Eoa]) -> Chain {
    let mut c = Chain::new(7);
    for e in eoas {
        c.fund(e.address(), 10 * ETH);
    }
    c
}
