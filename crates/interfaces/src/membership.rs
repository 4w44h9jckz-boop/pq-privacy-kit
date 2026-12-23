//! Whether a note is in the set, and unspent.
use crate::Bytes32;
use alloc::vec::Vec;

/// Where a leaf sits and what it takes to recompute the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    /// The leaf's index.
    pub index: u64,
    /// The siblings from the leaf's level up, `arity - 1` per level, in order.
    pub siblings: Vec<Vec<Bytes32>>,
}

/// An append-only set with a root. Several may be in use at once: the notes, and a list of
/// approved deposits.
pub trait Set {
    /// The root of `leaf` under `path`. The contract, the prover and the circuit must agree on it.
    fn root_of(&self, leaf: &Bytes32, path: &Path) -> Bytes32;
}

/// A set whose leaves the caller holds, as an indexer does.
pub trait HeldSet: Set {
    /// Appends a leaf and returns its index, or [`None`] if the set is full.
    fn append(&mut self, leaf: Bytes32) -> Option<u64>;
    /// The current root.
    fn root(&self) -> Bytes32;
    /// The path of the leaf at `index`.
    fn path(&self, index: u64) -> Option<Path>;
}

/// The chain's side: which roots it accepts and which notes are spent.
pub trait Ledger {
    /// Whether `root` is or recently was a root of the set called `set`.
    fn knows_root(&self, set: &str, root: &Bytes32) -> bool;
    /// Marks a nullifier as used. `false` if it already was, or appears twice in one call.
    fn spend(&mut self, nullifiers: &[Bytes32]) -> bool;
}
