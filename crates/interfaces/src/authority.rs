//! Who may spend, shown without linking one account to another.
//!
//! An account or a note holds `commit(authority, salt)`. The authority is an opaque 32-byte value:
//! today a hash of one secret, later the location of a policy with several keys. Whoever builds the
//! account's or the note's proof needs the authority's public value and the salt, never the holder's
//! secret, so approving and proving can happen on two devices.
use crate::{Bytes32, Error, TxDigest, carrier::Authorization};

/// One kind of authority.
pub trait Authority {
    /// The secret side: a key, or what satisfies a policy.
    type Holder;

    /// The authority's public value. It is private in the sense that showing it links accounts.
    fn value(&self, holder: &Self::Holder) -> Bytes32;

    /// The salted commitment. For an account the salt comes from the payment's secret. For a note
    /// it is drawn fresh for every spend, since a repeated commitment links the spends.
    fn commit(&self, authority: &Bytes32, salt: &Bytes32) -> Bytes32;

    /// Shows, for `commit(value(holder), salt)`, that the authority approves `tx`. The
    /// authorization must reveal neither the authority nor the salt.
    ///
    /// # Errors
    ///
    /// [`Error::Unsatisfied`] if the holder cannot satisfy the authority.
    fn approve(&self, holder: &Self::Holder, salt: &Bytes32, tx: &TxDigest) -> Result<Authorization, Error>;
}
