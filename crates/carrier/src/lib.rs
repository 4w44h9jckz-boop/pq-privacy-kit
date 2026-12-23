//! Carriers: how authorizations reach a chain.
//!
//! [`frame`] is EIP-8141's frame transaction, as its draft of 2026-12-23 describes it. Its encoding is
//! written here apart from the local chain's, so that the end-to-end runs compare two readings of the
//! draft.
pub mod frame;
mod rlp;
