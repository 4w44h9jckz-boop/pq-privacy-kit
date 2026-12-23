//! The interfaces between the modules of a privacy protocol.
//!
//! A module takes values and returns values. None of them reads a chain, stores a key or opens a
//! connection. No module names a protocol: which modules a protocol uses is stated in its profile
//! (`profiles/`), and `tests/flows.rs` runs four kinds of protocol through these traits alone.
//!
//! `spec/interfaces.md` explains each choice and lists what the traits do not decide.
//!
//! | module | question |
//! |---|---|
//! | [`viewing`] | how does a receiver learn that a payment is theirs? |
//! | [`spending`] | what does a sender pay, so that only the receiver can move it? |
//! | [`authority`] | who may spend, and how is that shown without linking accounts? |
//! | [`membership`] | is this note in the set, and unspent? |
//! | [`proof`] | which statement is proved, by which system? |
//! | [`carrier`] | how do signatures and proofs reach the chain? |
//! | [`keys`] | who holds which key? |
//! | [`retrieval`] | how is a public row read without saying which? |
//! | [`guard`] | what does a wallet refuse? |
//!
//! [`pay`] joins viewing and spending into the two operations a wallet calls.
#![no_std]
extern crate alloc;

pub mod authority;
pub mod carrier;
pub mod guard;
pub mod keys;
pub mod membership;
pub mod pay;
pub mod proof;
pub mod retrieval;
pub mod spending;
pub mod viewing;

use zeroize::Zeroizing;

/// 32 bytes: a hash, a key or a commitment.
pub type Bytes32 = [u8; 32];

/// The family of derivations that a delivered secret belongs to, such as `pqsap/v1`.
///
/// The same 32 bytes give different targets under different families, so a [`Secret`] carries its
/// family and a [`spending::Spending`] row states the one it accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Family(pub &'static str);

/// The secret that one payment delivers. Erased when dropped, and neither printable nor clonable.
pub struct Secret {
    family: Family,
    bytes: Zeroizing<Bytes32>,
}

impl Secret {
    /// Wraps the 32 bytes that a viewing module derived under `family`.
    #[must_use]
    pub fn new(family: Family, bytes: Zeroizing<Bytes32>) -> Self {
        Self { family, bytes }
    }

    /// The family it was derived under.
    #[must_use]
    pub fn family(&self) -> Family {
        self.family
    }

    /// The bytes, if the caller works under the same family.
    ///
    /// # Errors
    ///
    /// [`Error::WrongFamily`] otherwise.
    pub fn expose(&self, family: Family) -> Result<&Bytes32, Error> {
        if self.family == family { Ok(&self.bytes) } else { Err(Error::WrongFamily) }
    }
}

/// The hash that an authorization or a proof is bound to: 40 bytes, as EIP-8141 defines a
/// transaction's signature hash. Its hash-based verifier signs all 40.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxDigest(pub [u8; 40]);

impl TxDigest {
    /// The first 32 bytes, for verifiers whose messages are one word. EIP-8141 cuts its hash the same
    /// way.
    #[must_use]
    pub fn word(&self) -> Bytes32 {
        let mut out = [0; 32];
        out.copy_from_slice(&self.0[..32]);
        out
    }
}

/// A 32-byte digest, with 8 zero bytes after it, where a protocol binds its proofs to a hash of its own.
impl From<Bytes32> for TxDigest {
    fn from(word: Bytes32) -> Self {
        let mut out = [0; 40];
        out[..32].copy_from_slice(&word);
        Self(out)
    }
}

/// A source of fresh randomness, given by the caller. It must be cryptographically secure.
pub trait Random {
    /// Fills `out`.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] if the source fails.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error>;
}

/// Why an operation did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The secret is from another derivation family.
    WrongFamily,
    /// This secret gives no valid target. [`pay::send`] draws another one.
    Redraw,
    /// No key of the receiver is usable: unknown to this sender, or refused by the guard.
    NoUsableKey,
    /// The guard refused.
    Refused(guard::Refusal),
    /// The sender has to wait, for example until earlier payments on a channel are final.
    Wait,
    /// Bytes that do not decode.
    Malformed,
    /// A key that does not belong to the target.
    WrongKey,
    /// The witness does not satisfy the statement.
    Unsatisfied,
    /// The randomness source failed.
    Random,
}
