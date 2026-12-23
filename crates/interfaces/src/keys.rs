//! Who holds which key.
//!
//! The capabilities are separate types, so code that asks for a scan key cannot be handed a
//! spending key, and a service that proves cannot approve.
use crate::{guard::Component, Bytes32};
use alloc::vec::Vec;

/// A receiver's keys as published, with the bytes that were read, so that the guard can compare them
/// with the last trusted ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published<K> {
    /// Who published them: a registrant, or the address the receiver handed over.
    pub owner: Vec<u8>,
    /// The bytes as read.
    pub bytes: Vec<u8>,
    /// The decoded keys.
    pub keys: K,
}

impl<K> Published<K> {
    /// The question a sender asks its guard before it pays.
    #[must_use]
    pub fn component(&self) -> Component<'_> {
        Component::KeyList { owner: &self.owner, published: &self.bytes }
    }
}

/// One wallet's keys for one profile, all derived from one root.
pub trait KeyTree {
    /// Finds payments. May be given to a scanning service.
    type Scan;
    /// Sees which notes are spent and proves about them. `()` where nothing is proved. May be given
    /// to a proving service.
    type Prove;
    /// Spends. Never leaves the owner.
    type Spend;
    /// What senders need.
    type Public;

    /// The scan capability.
    fn scan(&self) -> Self::Scan;
    /// The proving capability.
    fn prove(&self) -> Self::Prove;
    /// The spending capability.
    fn spend(&self) -> Self::Spend;
    /// The public keys, and the bytes to publish for them.
    fn publish(&self) -> (Self::Public, Vec<u8>);
}

/// A label under which a key tree derives. No two may be equal or prefixes of each other, across all
/// modules that share a root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label(pub &'static str);

/// The first pair of labels that collide, if any.
#[must_use]
pub fn collision(labels: &[Label]) -> Option<(Label, Label)> {
    labels.iter().enumerate().find_map(|(i, a)| {
        let hit = labels[i + 1..].iter().find(|b| a.0.starts_with(b.0) || b.0.starts_with(a.0));
        hit.map(|b| (*a, *b))
    })
}

/// A profile's id: the hash of its canonical form.
pub type ProfileId = Bytes32;
