//! What a sender pays, so that only the receiver can move it: an account or a note.
use crate::{Bytes32, Error, Family, Secret, TxDigest, carrier::Authorization, membership::Path, viewing::Note};
use alloc::vec::Vec;

/// One row of a profile's spending table: how a secret and a public key give a target.
///
/// Everything here uses public keys and the delivered secret, so a sender and a scanner compute the
/// same target and neither can spend from it.
pub trait Spending {
    /// The family of secrets this row accepts.
    const FAMILY: Family;
    /// The row's id in the profile.
    const ROW: u8;
    /// The receiver's public key for this row.
    type Key;
    /// What the target also commits to. Nothing for an account; token and amount for a note.
    type Terms;

    /// The target: an address or a note's commitment, as the chain shows it.
    ///
    /// # Errors
    ///
    /// [`Error::Redraw`] if this secret gives no valid target, [`Error::WrongFamily`].
    fn target(&self, key: &Self::Key, s: &Secret, terms: &Self::Terms) -> Result<Vec<u8>, Error>;

    /// The value the sealed note is bound to. `shown` is the target as the chain shows it.
    ///
    /// It takes no terms, because a scanner of notes learns the terms from the sealed note.
    ///
    /// # Errors
    ///
    /// As [`Self::target`].
    fn bind(&self, key: &Self::Key, s: &Secret, shown: &[u8]) -> Result<Vec<u8>, Error>;

    /// The terms as the bytes of a note. Empty if the row needs no note.
    fn write_terms(&self, terms: &Self::Terms) -> Vec<u8>;

    /// The terms from a received note. [`None`] if this row cannot do without them.
    fn read_terms(&self, note: &Note) -> Option<Self::Terms>;
}

/// A target that is an ordinary account.
pub trait Account: Spending {
    /// The key that moves the funds. A scanner never holds it.
    type Root;

    /// What the account's first transaction installs, or [`None`] if the account can spend at once:
    /// the verifier, then the public key, as the chain stores them.
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] if `root` does not control the target of `s`.
    fn installs(&self, root: &Self::Root, s: &Secret) -> Result<Option<Vec<u8>>, Error>;

    /// Authorizes that first transaction. One entry per check the chain makes.
    ///
    /// # Errors
    ///
    /// As [`Self::installs`].
    fn claim(&self, root: &Self::Root, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error>;

    /// Authorizes any later transaction.
    ///
    /// # Errors
    ///
    /// As [`Self::installs`].
    fn spend(&self, root: &Self::Root, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error>;
}

/// A target that is a note in a set. Who may spend it is the [`crate::authority`]'s question.
pub trait Notes: Spending {
    /// The key that sees which notes are spent and can prove about them, but cannot approve.
    type Prover;

    /// What the sender's proof needs to show about a note it creates.
    type Created;
    /// What the owner's proof needs to show about a note it spends.
    type Spent;

    /// The sender's opening of a new note. The sender has the secret only while it makes the payment
    /// ([`crate::pay::send_with`]).
    ///
    /// # Errors
    ///
    /// As [`Spending::target`].
    fn created(&self, key: &Self::Key, s: &Secret, terms: &Self::Terms) -> Result<Self::Created, Error>;

    /// The owner's opening of a note at `path`.
    ///
    /// # Errors
    ///
    /// As [`Spending::target`].
    fn spent(&self, s: &Secret, terms: &Self::Terms, path: Path) -> Result<Self::Spent, Error>;

    /// The value published when the note at `index` is spent. One note has one nullifier.
    fn nullifier(&self, prover: &Self::Prover, index: u64) -> Bytes32;
}
