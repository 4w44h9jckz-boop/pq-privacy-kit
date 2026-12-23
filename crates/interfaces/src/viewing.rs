//! How a receiver learns that a payment is theirs.
//!
//! Sending has two steps, because what is paid depends on the secret and what is sent depends on
//! what is paid: [`Viewing::begin`] draws the secret, the spending row turns it into a target, and
//! [`Viewing::finish`] seals the note to that target. [`crate::pay::send`] runs them in order.
//!
//! Scanning never decides that a payment matches. [`Viewing::candidates`] returns secrets that may
//! belong to the receiver, and only the comparison of targets in [`crate::pay::scan`] decides.
use crate::{Error, Random, Secret, guard::Guard};
use alloc::vec::Vec;

/// What a payment puts where the receiver can find it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// What was paid, as the chain shows it: an address, or a note's commitment.
    pub target: Vec<u8>,
    /// The byte strings it carries, in the order in which the delivery profile's `notification` lists
    /// them. An announcement of a payment to an account carries two: the ciphertext, then the metadata.
    pub parts: Vec<Vec<u8>>,
}

/// The note that came with a payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// The sender sent none.
    Absent,
    /// Decrypted, and bound to this payment.
    Opened(Vec<u8>),
    /// Present, but it does not open. The payment may still be real.
    Invalid,
}

/// One way of delivering a secret: a key encapsulation per payment, or a channel.
pub trait Viewing {
    /// A receiver's decoded and checked public keys.
    type Receiver;
    /// What a sender keeps between payments: nothing, or a channel's next counter.
    type SendState;
    /// A payment between [`Self::begin`] and [`Self::finish`].
    type Draft;
    /// The key that finds payments. It must not be able to spend.
    type ScanKey;
    /// What a receiver keeps between notifications: nothing, or a channel's window.
    type ScanState;
    /// A secret that may be the receiver's, and where it was found.
    type Candidate: AsRef<Secret>;

    /// Picks a key that `guard` allows and draws the payment's secret.
    ///
    /// It moves `state` past the secret it used, also when the caller then drops the draft, so no
    /// secret is used twice.
    ///
    /// # Errors
    ///
    /// [`Error::NoUsableKey`], [`Error::Wait`] or [`Error::Random`].
    fn begin(
        &self,
        to: &Self::Receiver,
        state: &mut Self::SendState,
        guard: &dyn Guard,
        random: &mut dyn Random,
    ) -> Result<(Self::Draft, Secret), Error>;

    /// Writes the notification for `target`, with `note` sealed to `bind`. An empty `note` sends
    /// none.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the profile cannot carry this note.
    fn finish(&self, draft: Self::Draft, target: &[u8], bind: &[u8], note: &[u8]) -> Result<Notification, Error>;

    /// The secrets under which `n` may be the receiver's. A malformed notification gives none.
    fn candidates(&self, key: &Self::ScanKey, state: &Self::ScanState, n: &Notification) -> Vec<Self::Candidate>;

    /// Opens the note of `n` under a candidate.
    fn open(&self, c: &Self::Candidate, n: &Notification, bind: &[u8]) -> Note;

    /// Records that `c` matched, so that a channel's window moves. Called once per match.
    fn confirm(&self, state: &mut Self::ScanState, c: &Self::Candidate);
}

/// A viewing module whose payments also open a channel `C`.
///
/// The channel's key does not come from the payment's [`Secret`]. It comes from the same exchange
/// under another label, so that knowing one gives nothing about the other.
pub trait Opens<C: Viewing>: Viewing {
    /// The sender's side of the channel. The draft gives it once: two copies would repeat counters.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if it was already taken.
    fn sender_side(&self, draft: &mut Self::Draft) -> Result<C::SendState, Error>;

    /// Opens the receiver's side for a confirmed match. `false` if that channel is already open.
    fn admit(&self, c: &Self::Candidate, channels: &mut C::ScanState) -> bool;
}
