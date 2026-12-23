//! The spending layer of post-quantum stealth addresses: the rows of
//! `spec/ERC-SSSS-pq-spending.md`.
//!
//! **First draft.** Everything here is a prototype for the specification and the vectors.
//! Nothing is reviewed, nothing is constant-time, and nothing runs against a real chain:
//! [`native`] models Hegota frame transactions abstractly and [`sim`] stands in for a
//! devnet.
//!
//! The viewing layer is not here. Every row takes the payment secret `ss` from whatever KEM
//! layer produced it (ERC-8441, the agile KEM suites profile, scheme5), so the spending layer
//! is viewing agnostic.
//!
//! | module | row | `spend_id` | status |
//! |---|---|---|---|
//! | [`row_m`] | M: classical bootstrap, migrate on first claim | `0x03` (proposed) | default, near term |
//! | [`row_z`] | Z: zero-knowledge claim | `0xf4` (experimental range) | long-term target; no circuit yet |
//!
//! [`pq`] holds the post-quantum signature the accounts move to. leanSPHINCS has no published
//! Rust implementation, so [`pq::SlhDsaStandIn`] (SLH-DSA-SHA2-128s, FIPS 205) stands in for
//! it: same shape, different parameters and sizes. Every figure that depends on the scheme
//! is marked as the stand-in's.

#![forbid(unsafe_code)]

pub mod native;
pub mod pq;
pub mod profile;
pub mod row_m;
pub mod row_z;
pub mod sim;
pub mod wallet;

/// Row M's `spend_id`: proposed as the next row of the agile-suites profile's table
/// (its Section 10.2). Not assigned.
pub const SPEND_ID_ROW_M: u8 = 0x03;

/// Row Z's `spend_id`, in the profile's experimental range `0xf0..=0xfe` until a circuit and
/// a verifier exist.
pub const SPEND_ID_ROW_Z: u8 = 0xf4;

/// Errors of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Wrong length or encoding.
    Malformed,
    /// A secp256k1 value is not a valid scalar or point, or a derived tweak is out of range.
    InvalidKey,
    /// The bootstrap key does not control the stealth address it is claimed for.
    KeyMismatch,
    /// A signature or a claim statement does not verify.
    BadSignature,
    /// The simulated chain refused the transaction; the reason names the rule.
    Refused(sim::Refusal),
}

impl From<pqsa_core::Error> for Error {
    fn from(e: pqsa_core::Error) -> Self {
        match e {
            pqsa_core::Error::NoValidScalar => Error::InvalidKey,
            _ => Error::Malformed,
        }
    }
}

/// 32 bytes.
pub type Bytes32 = [u8; 32];
/// An Ethereum address.
pub type Address = [u8; 20];
