//! What a wallet refuses: broken suites, retired spending rows, changed key lists.
//!
//! The guard is asked before anything is sent or signed. Its lists, canaries and thresholds are the
//! wallet's; this module only fixes when it is asked and about what.
use crate::Bytes32;

/// What the guard is asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component<'a> {
    /// A key encapsulation suite, by its id under the delivery profile.
    Suite(&'a [u8]),
    /// A spending row, by its id.
    Row(u8),
    /// A proof system and version, by name.
    ProofSystem(&'a str),
    /// The keys a receiver publishes now. A guard that remembers the last trusted list refuses a
    /// change it cannot authenticate once the signature that authorizes changes can be forged.
    KeyList {
        /// Who published it.
        owner: &'a [u8],
        /// The bytes as read.
        published: &'a [u8],
    },
    /// The profile the payment runs under, by its id.
    Profile(&'a Bytes32),
}

/// Why the guard refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The component is on the wallet's deny list.
    Denied,
    /// The component is no longer used for new payments.
    Retired,
    /// Payments to this receiver are paused until its key list can be authenticated.
    Paused,
}

/// The wallet's rules.
pub trait Guard {
    /// `Ok` if the wallet may use `c` now.
    ///
    /// # Errors
    ///
    /// The reason it may not.
    fn check(&self, c: Component<'_>) -> Result<(), Refusal>;
}
