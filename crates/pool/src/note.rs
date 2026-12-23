//! The pool's values, as the contract and the wallet compute them (`spec/pool.md`).
//!
//! Every field is 32 bytes. An amount is a 128-bit integer, big-endian, after 16 zero bytes; a leaf's index
//! is big-endian too. A token is its address after 12 zero bytes.
use pqkit_interfaces::Bytes32;
use sha3::{Digest, Keccak256};

/// The authority of one secret: `A = keccak256(label ‖ msk)`.
pub const SPEND: &[u8] = b"pqkit/pool/spend/v1";
/// The receiver's master public key.
pub const MPK: &[u8] = b"pqkit/pool/mpk/v1";
/// A note's public key.
pub const NPK: &[u8] = b"pqkit/pool/npk/v1";
/// A note.
pub const NOTE: &[u8] = b"pqkit/pool/note/v1";
/// A nullifier.
pub const NULL: &[u8] = b"pqkit/pool/null/v1";

/// A label as a word: its ASCII bytes, then zeros.
///
/// # Panics
///
/// If the text is longer than 32 bytes.
#[must_use]
pub fn label(text: &[u8]) -> Bytes32 {
    let mut out = [0; 32];
    out[..text.len()].copy_from_slice(text);
    out
}

/// Keccak-256 of the parts, one after the other.
#[must_use]
pub fn keccak(parts: &[&[u8]]) -> Bytes32 {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// An amount as a word.
#[must_use]
pub fn amount_word(amount: u128) -> Bytes32 {
    let mut out = [0; 32];
    out[16..].copy_from_slice(&amount.to_be_bytes());
    out
}

/// A leaf's index as a word.
#[must_use]
pub fn index_word(index: u64) -> Bytes32 {
    let mut out = [0; 32];
    out[24..].copy_from_slice(&index.to_be_bytes());
    out
}

/// An address as a word: 12 zero bytes, then the address. A token is named this way, and so is the
/// recipient of a withdrawal in place of a note's public key.
#[must_use]
pub fn address_word(address: &[u8; 20]) -> Bytes32 {
    let mut out = [0; 32];
    out[12..].copy_from_slice(address);
    out
}

/// The authority of one secret.
#[must_use]
pub fn authority(msk: &Bytes32) -> Bytes32 {
    keccak(&[&label(SPEND), msk])
}

/// The master public key a receiver publishes. It hides the authority.
#[must_use]
pub fn mpk(authority: &Bytes32, nk: &Bytes32) -> Bytes32 {
    keccak(&[&label(MPK), authority, nk])
}

/// A note's public key.
#[must_use]
pub fn npk(mpk: &Bytes32, random: &Bytes32) -> Bytes32 {
    keccak(&[&label(NPK), mpk, random])
}

/// A note: the leaf that goes into the tree.
#[must_use]
pub fn note(npk: &Bytes32, token: &Bytes32, amount: u128) -> Bytes32 {
    keccak(&[&label(NOTE), npk, token, &amount_word(amount)])
}

/// The nullifier of the leaf at `index`.
#[must_use]
pub fn nullifier(nk: &Bytes32, index: u64) -> Bytes32 {
    keccak(&[&label(NULL), nk, &index_word(index)])
}

/// The salted authority both proofs show. The salt is fresh for every spend.
#[must_use]
pub fn auth(salt: &Bytes32, authority: &Bytes32) -> Bytes32 {
    keccak(&[salt, authority])
}

/// The transfer's digest: what the pool's proof shows and the contract recomputes. The last word is
/// where the circuit puts the difference between inputs and outputs, so the contract hashes zeros.
#[must_use]
pub fn digest(auth: &Bytes32, roots: &[Bytes32], nullifiers: &[Bytes32], outputs: &[Bytes32]) -> Bytes32 {
    let mut parts: Vec<&[u8]> = vec![auth];
    parts.extend(roots.iter().map(|r| &r[..]));
    parts.extend(nullifiers.iter().map(|n| &n[..]));
    parts.extend(outputs.iter().map(|o| &o[..]));
    parts.push(&[0; 32]);
    keccak(&parts)
}
