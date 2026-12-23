//! Wallet-side secrets the spending rows add, all from the wallet seed by a hash-only path.
//!
//! **Why a separate root.** Row M's per-account PQ key must not be derived from `stealth_sk`
//! or `spending_sk`. Once a claim is on chain, `stealth_pk` is public and a quantum attacker
//! recovers `stealth_sk`; whoever breaks the KEM, or runs the recipient's delegated scanner,
//! knows `ss`. A key derived from those two would be theirs. [`PqMaster`] depends on the seed
//! only through HKDF-SHA-256, never on an elliptic-curve key, and is never handed to a
//! scanner.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Bytes32;

const DS_PQ_MASTER: &[u8] = b"pqsap/spend/pq-master/v1";
const DS_ZK_MSK: &[u8] = b"pqsap/spend/zk-msk/v1";

/// Root of every per-account post-quantum key (Row M). Never delegated.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PqMaster(pub(crate) Bytes32);

/// Row Z's master secret `msk`. Never delegated; the claim proof keeps it private.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZkMaster(pub(crate) Bytes32);

fn hkdf32(salt: &[u8], wallet_seed: &[u8]) -> Zeroizing<Bytes32> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), wallet_seed)
        .expand(&[], out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA-256 length");
    out
}

impl PqMaster {
    /// `HKDF-SHA-256(salt = "pqsap/spend/pq-master/v1", ikm = wallet_seed, info = "", L = 32)`.
    #[must_use]
    pub fn from_wallet_seed(wallet_seed: &[u8]) -> Self {
        Self(*hkdf32(DS_PQ_MASTER, wallet_seed))
    }

    /// The raw bytes, for test vectors.
    #[must_use]
    pub fn expose(&self) -> &Bytes32 {
        &self.0
    }
}

impl ZkMaster {
    /// `HKDF-SHA-256(salt = "pqsap/spend/zk-msk/v1", ikm = wallet_seed, info = "", L = 32)`.
    #[must_use]
    pub fn from_wallet_seed(wallet_seed: &[u8]) -> Self {
        Self(*hkdf32(DS_ZK_MSK, wallet_seed))
    }

    /// The raw bytes, for test vectors.
    #[must_use]
    pub fn expose(&self) -> &Bytes32 {
        &self.0
    }
}
