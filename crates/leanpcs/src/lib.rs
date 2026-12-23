//! Statements as circuits of leanPCS's one gate ([`circuit`]), and their proofs as leanPCS proof frames
//! ([`prover`]): what the pool's two statements and Row Z's claim share.
//!
//! A circuit's public values are two words: `y`, what the statement is about, and `bound`, the 32 bytes
//! that tie the proof to its use. A proof frame's claim is `32 ‖ 64 ‖ piop ‖ 12 zero bytes ‖ y ‖ bound`.
//!
//! leanPCS is unreviewed, and so is this crate. Nothing here is fit for real funds.
pub mod circuit;
pub mod prover;
