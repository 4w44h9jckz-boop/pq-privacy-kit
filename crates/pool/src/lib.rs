//! The pool shaped like Railgun: its note, its tree, its two statements, and their circuits and proofs on
//! leanPCS (`spec/pool.md`).
//!
//! A spend takes two proofs bound to the same transaction. The pool's proof ([`statement::Transfer`])
//! shows the notes, the balance and that every input belongs to the authority behind `auth`. The
//! authority's proof ([`statement::Approves`]) shows that the authority approved. The device that proves
//! a transfer needs the authority's value and the nullifying key, never the secret that approves.
//!
//! leanPCS is unreviewed, and so is this crate. Nothing here is fit for real funds.
pub mod circuit;
pub mod contract;
pub mod note;
pub mod prover;
pub mod statement;
pub mod tree;
pub mod wallet;

pub use pqkit_interfaces::Bytes32;

/// Children of a node of the notes' tree.
pub const ARITY: usize = 4;
/// Levels of the notes' tree.
pub const LEVELS: usize = 10;
/// Leaves of the notes' tree: `4^10`.
pub const LEAVES: u64 = 1 << (2 * LEVELS);
