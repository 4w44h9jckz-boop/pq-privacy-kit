//! How signatures and proofs reach the chain: in calldata, in a frame of the transaction, or as a
//! dependency that the block aggregates.
use crate::{Error, TxDigest};
use alloc::vec::Vec;

/// A signature or a proof, ready for any carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    /// Who checks it: a protocol verifier or a contract, as the profile encodes it.
    pub verifier: Vec<u8>,
    /// The public key or the public values it is checked against.
    pub public: Vec<u8>,
    /// The transaction it is valid for.
    pub tx: TxDigest,
    /// The signature or the proof.
    pub data: Vec<u8>,
}

/// One way onto the chain. Moving an [`Authorization`] to another carrier of the same chain must
/// not change it, so the digest may not depend on the authorizations.
pub trait Carrier {
    /// The transaction before anything authorizes it.
    type Call;

    /// What every authorization of `call` is bound to.
    fn digest(&self, call: &Self::Call) -> TxDigest;

    /// The bytes to submit.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if an authorization is for another transaction or cannot travel here.
    fn package(&self, call: &Self::Call, authorizations: &[Authorization]) -> Result<Vec<u8>, Error>;
}
