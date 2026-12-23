//! Which statement is proved, and by which system.
//!
//! A proof system that is not zero knowledge can be sound and still reveal who is paying. The
//! compiler refuses it where privacy depends on it:
//!
//! ```compile_fail,E0277
//! use pqkit_interfaces::{proof::*, Error, TxDigest};
//! struct S;
//! impl Statement for S {
//!     type Public = ();
//!     type Witness = ();
//!     fn holds(_: &(), _: &()) -> bool { true }
//! }
//! struct SoundOnly;
//! impl ProofSystem<S> for SoundOnly {
//!     const NAME: &'static str = "sound only";
//!     fn prove(&self, _: &(), _: &(), _: &TxDigest) -> Result<Vec<u8>, Error> { Ok(vec![]) }
//!     fn verify(&self, _: &(), _: &TxDigest, _: &[u8]) -> bool { true }
//! }
//! // `SoundOnly` does not implement `ZeroKnowledge`.
//! prove_private::<S, _>(&SoundOnly, &(), &(), &TxDigest([0; 32]));
//! ```
use crate::{Error, TxDigest};
use alloc::vec::Vec;

/// A relation between public values and a witness.
pub trait Statement {
    /// What the verifier sees.
    type Public;
    /// What only the prover knows.
    type Witness;
    /// The relation as plain code: the reference that a circuit is tested against.
    fn holds(public: &Self::Public, witness: &Self::Witness) -> bool;
}

/// A proof system for one statement. Every proof is bound to a transaction.
pub trait ProofSystem<S: Statement> {
    /// The system and its version, as the profile and the guard name it.
    const NAME: &'static str;

    /// Proves the statement for `tx`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsatisfied`] if the witness does not satisfy it.
    fn prove(&self, public: &S::Public, witness: &S::Witness, tx: &TxDigest) -> Result<Vec<u8>, Error>;

    /// Whether `proof` is valid for exactly these public values and this transaction.
    fn verify(&self, public: &S::Public, tx: &TxDigest, proof: &[u8]) -> bool;
}

/// States that a system's proofs reveal nothing about the witness. Implement it only with a
/// reference to the proof or the argument for it, next to the `impl`.
pub trait ZeroKnowledge {}

/// Proves a statement whose witness has to stay private.
///
/// # Errors
///
/// As [`ProofSystem::prove`].
pub fn prove_private<S: Statement, P: ProofSystem<S> + ZeroKnowledge>(
    system: &P,
    public: &S::Public,
    witness: &S::Witness,
    tx: &TxDigest,
) -> Result<Vec<u8>, Error> {
    system.prove(public, witness, tx)
}
