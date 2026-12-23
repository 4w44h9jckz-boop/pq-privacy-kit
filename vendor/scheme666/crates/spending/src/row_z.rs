//! Row Z (`spend_id 0xf4`, experimental): zero-knowledge claim.
//!
//! **Experimental.** The address form and the statement are specified; the proof system, the
//! claim verifier are open (phase 7). The hash is keccak256, which leanVM / leanPCS (the
//! EIP-8288 route, Q-X) prove natively and the EVM computes natively.
//!
//! Labels are 32-byte words, the ASCII text zero-padded (Solidity's `bytes32("...")`), so every
//! field of the three messages starts on a 16-byte boundary: a leanVM `KECCAK` reads its message
//! as 16-byte cells, and a field off that grid would need bit decomposition to shift
//! (`leanvm/`).
//!
//! ```text
//! spend_pk     = C = keccak256(label("pqsap/spend/zk-c/v1") ‖ msk)                  32 B
//! acct_commit  = keccak256(label("pqsap/spend/zk-acct/v1") ‖ C ‖ ss)
//! address      = keccak256(0x50 ‖ ZK_CLAIM_VERIFIER ‖ acct_commit)[12:]             (26508 form)
//! claim_digest = keccak256(label("pqsap/spend/zk-claim/v1") ‖ acct_commit
//!                          ‖ u64be(len sighash) ‖ u64be(len pq_pk) ‖ sighash ‖ pq_pk)
//! ```
//!
//! **Claim statement.** Public: `acct_commit`, the claim's sighash, the new key `pq_pk`.
//! Private: `msk`, `ss`. Relation:
//! `acct_commit = keccak256(label("pqsap/spend/zk-acct/v1") ‖ keccak256(label("pqsap/spend/zk-c/v1") ‖ msk) ‖ ss)`.
//! Sighash and `pq_pk` enter as public inputs only, so a proof for one key cannot install
//! another. The sender and a delegated scanner know `C` and `ss` but not `msk`, so they cannot
//! claim; the proof reveals neither `C` nor `ss`, so claims do not link.
//!
//! No proof is produced here. [`InsecureClearProof`] carries the witness **in the clear** so the
//! simulated chain can check the relation; it reveals `msk` and must never leave a test. The
//! leanVM program for the relation is in `leanvm/`.

use crate::native::{Call, Installer, KeyInstall, Proof, Tx, TxBody, VerifierId, codeless_address};
use crate::profile::keccak;
use crate::wallet::ZkMaster;
use crate::{Address, Bytes32};

/// A label as a 32-byte word: the ASCII text, zero-padded.
const fn label32(text: &[u8]) -> [u8; 32] {
    assert!(text.len() <= 32);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < text.len() {
        out[i] = text[i];
        i += 1;
    }
    out
}

const DS_C: [u8; 32] = label32(b"pqsap/spend/zk-c/v1");
const DS_ACCT: [u8; 32] = label32(b"pqsap/spend/zk-acct/v1");
const DS_CLAIM: [u8; 32] = label32(b"pqsap/spend/zk-claim/v1");

/// `C = keccak256(label("pqsap/spend/zk-c/v1") ‖ msk)`, the receiver's `spend_pk` for this row.
#[must_use]
pub fn commitment(msk: &ZkMaster) -> Bytes32 {
    keccak(&[&DS_C, &msk.0])
}

/// `acct_commit = keccak256(label("pqsap/spend/zk-acct/v1") ‖ C ‖ ss)`.
#[must_use]
pub fn acct_commit(c: &Bytes32, ss: &Bytes32) -> Bytes32 {
    keccak(&[&DS_ACCT, c, ss])
}

/// The one-time address a sender pays: from public `C` and `ss`, nothing else.
#[must_use]
pub fn address(c: &Bytes32, ss: &Bytes32) -> Address {
    codeless_address(VerifierId::ZkClaim, &acct_commit(c, ss))
}

/// The claim's public inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPublic {
    /// The account's commitment, revealed by the claim (26508: the first transaction reveals
    /// the key behind a codeless address).
    pub acct_commit: Bytes32,
    /// The claim transaction's sighash (32 bytes here; EIP-8141's is 40).
    pub sighash: Vec<u8>,
    /// The key the claim installs.
    pub new_pk: Vec<u8>,
}

impl ClaimPublic {
    /// One 32-byte digest of the public inputs, for a proof system that takes a single public
    /// input (leanVM's is one 32-byte digest):
    /// `keccak256(label("pqsap/spend/zk-claim/v1") ‖ acct_commit ‖ u64be(len sighash) ‖ u64be(len new_pk) ‖ sighash ‖ new_pk)`.
    #[must_use]
    pub fn digest(&self) -> Bytes32 {
        let sighash_len = (self.sighash.len() as u64).to_be_bytes();
        let pk_len = (self.new_pk.len() as u64).to_be_bytes();
        keccak(&[&DS_CLAIM, &self.acct_commit, &sighash_len, &pk_len, &self.sighash, &self.new_pk])
    }
}

/// The relation, checked in the clear: what the circuit will prove.
#[must_use]
pub fn relation_holds(public: &ClaimPublic, msk: &Bytes32, ss: &Bytes32) -> bool {
    let c = keccak(&[&DS_C, msk]);
    acct_commit(&c, ss) == public.acct_commit
}

/// Stand-in for a proof: the witness `msk ‖ ss` in the clear, followed by
/// [`ClaimPublic::digest`] so that, like a real proof, it is valid for one set of public
/// inputs only. **Reveals `msk`.** For the simulated chain only.
pub struct InsecureClearProof;

impl InsecureClearProof {
    /// Encode the witness and the public inputs it is for.
    #[must_use]
    pub fn prove(public: &ClaimPublic, msk: &ZkMaster, ss: &Bytes32) -> Vec<u8> {
        [msk.0.as_slice(), ss.as_slice(), public.digest().as_slice()].concat()
    }

    /// Check the public-input binding and the relation.
    #[must_use]
    pub fn verify(public: &ClaimPublic, proof: &[u8]) -> bool {
        if proof.len() != 96 || proof[64..] != public.digest() {
            return false;
        }
        let mut msk = [0u8; 32];
        let mut ss = [0u8; 32];
        msk.copy_from_slice(&proof[..32]);
        ss.copy_from_slice(&proof[32..64]);
        relation_holds(public, &msk, &ss)
    }
}

/// The Row Z claim: a ZK proof that the claimer knows `msk` behind the account, plus a proof
/// of possession of the new key, installing it. Nonce 0, fee from the account.
pub fn claim(
    msk: &ZkMaster,
    ss: &Bytes32,
    chain_id: u64,
    installer: Installer,
    fee: u128,
    new_pk: Vec<u8>,
    pq_sign: impl FnOnce(&Bytes32) -> Vec<u8>,
) -> Tx {
    let c = commitment(msk);
    let commit = acct_commit(&c, ss);
    let account = codeless_address(VerifierId::ZkClaim, &commit);
    let install = KeyInstall { installer, verifier: VerifierId::LeanSphincs, pk: new_pk.clone() };
    let body = TxBody { chain_id, account, nonce: 0, fee, call: Call::InstallKey(install) };
    let h = body.sighash();
    let proofs = vec![
        Proof {
            verifier: VerifierId::ZkClaim,
            public: commit.to_vec(),
            data: InsecureClearProof::prove(&ClaimPublic { acct_commit: commit, sighash: h.to_vec(), new_pk: new_pk.clone() }, msk, ss),
        },
        Proof { verifier: VerifierId::LeanSphincs, public: new_pk, data: pq_sign(&h) },
    ];
    Tx { body, proofs }
}
