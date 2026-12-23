//! What a wallet adds to the modules: randomness from the operating system, a guard, and signers for
//! ordinary accounts.
use pqkit_interfaces::{
    Error, Random, TxDigest,
    carrier::Authorization,
    guard::{Component, Guard, Refusal},
};
use pqkit_spending::{LeanSphincs, eip8141};
use pqsa_spending::pq::PqScheme;
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// The operating system's randomness.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

impl Random for OsRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(out).map_err(|_| Error::Random)
    }
}

/// What the guard does when a receiver's key list changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Changes {
    /// Pays the new list. Right while the signature that authorizes changes cannot be forged.
    Accept,
    /// Pauses payments to that receiver until the change is authenticated some other way.
    Pause,
}

/// A wallet's rules: deny lists, retired rows, and the key lists it trusted last.
#[derive(Debug, Clone)]
pub struct Rules {
    /// Suites never to pay under, by id.
    pub denied_suites: Vec<Vec<u8>>,
    /// Spending rows never to pay.
    pub denied_rows: Vec<u8>,
    /// Spending rows no longer used for new payments.
    pub retired_rows: Vec<u8>,
    /// What a changed key list gets.
    pub changes: Changes,
    trusted: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Rules {
    /// No denials, and changes accepted.
    #[must_use]
    pub fn new(changes: Changes) -> Self {
        Self { denied_suites: vec![], denied_rows: vec![], retired_rows: vec![], changes, trusted: BTreeMap::new() }
    }

    /// Remembers `published` as `owner`'s trusted key list.
    pub fn trust(&mut self, owner: &[u8], published: &[u8]) {
        self.trusted.insert(owner.to_vec(), published.to_vec());
    }
}

impl Guard for Rules {
    fn check(&self, c: Component<'_>) -> Result<(), Refusal> {
        match c {
            Component::Suite(id) if self.denied_suites.iter().any(|d| d == id) => Err(Refusal::Denied),
            Component::Row(r) if self.denied_rows.contains(&r) => Err(Refusal::Denied),
            Component::Row(r) if self.retired_rows.contains(&r) => Err(Refusal::Retired),
            Component::KeyList { owner, published } => match self.trusted.get(owner) {
                Some(t) if t != published && self.changes == Changes::Pause => Err(Refusal::Paused),
                _ => Ok(()),
            },
            _ => Ok(()),
        }
    }
}

/// The signer of an ordinary account: one whose key the default code checks, without a stealth
/// derivation.
pub enum Signer {
    /// The classical key of an account without code.
    Secp256k1(Zeroizing<[u8; 32]>),
    /// A keyed account's leanSPHINCS key.
    LeanSphincs(Box<<LeanSphincs as PqScheme>::SigningKey>),
}

impl Signer {
    /// The account without code whose key is `sk`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] if `sk` is not a valid scalar.
    pub fn address(sk: &[u8; 32]) -> Result<[u8; 20], Error> {
        let key = k256::ecdsa::SigningKey::from_slice(sk).map_err(|_| Error::WrongKey)?;
        let p = key.verifying_key().to_encoded_point(false);
        Ok(Keccak256::digest(&p.as_bytes()[1..])[12..].try_into().expect("20 bytes"))
    }

    /// A leanSPHINCS key from its 32-byte seed.
    #[must_use]
    pub fn lean_sphincs(seed: &[u8; 32]) -> Self {
        Self::LeanSphincs(Box::new(LeanSphincs::keygen(seed)))
    }

    /// The verifier and the key, as a claim holds them.
    ///
    /// # Errors
    ///
    /// As [`Self::address`].
    pub fn key(&self) -> Result<([u8; 20], Vec<u8>), Error> {
        Ok(match self {
            Self::Secp256k1(sk) => (eip8141::SECP256K1_VERIFIER, eip8141::address_key(&Self::address(sk)?).to_vec()),
            Self::LeanSphincs(sk) => (eip8141::LEANSPHINCS_VERIFIER, LeanSphincs::public_key(sk)),
        })
    }

    /// Authorizes `tx`.
    ///
    /// # Errors
    ///
    /// As [`Self::address`].
    pub fn authorize(&self, tx: &TxDigest) -> Result<Authorization, Error> {
        let (verifier, public) = self.key()?;
        let data = match self {
            Self::Secp256k1(sk) => {
                let key = k256::ecdsa::SigningKey::from_slice(sk.as_ref()).map_err(|_| Error::WrongKey)?;
                let (sig, id) = key.sign_prehash_recoverable(&tx.word()).map_err(|_| Error::WrongKey)?;
                [&[id.to_byte()][..], &sig.to_bytes()].concat()
            }
            Self::LeanSphincs(sk) => LeanSphincs::sign(sk, &tx.0),
        };
        Ok(Authorization { verifier: verifier.to_vec(), public, tx: *tx, data })
    }
}
