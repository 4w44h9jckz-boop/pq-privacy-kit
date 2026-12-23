//! How a payment's secret reaches its receiver, over the vendored code.
//!
//! | module | what travels | secrets |
//! |---|---|---|
//! | [`hybrid`] | ERC-8441's `schemeId` 3: ECDH and ML-KEM-1024 per payment | `pq-stealth/v1` |
//! | [`channel`] | `schemeId` 5: a view tag, on a channel that a hybrid payment opened | `pq-stealth/v1` |
//! | [`blob`] | the same as [`hybrid`], with the ciphertext in an EIP-4844 blob | `pq-stealth/v1` |
//! | [`suites`] | an envelope under one of the receiver's KEM suites | `pqsap/v1` |
//!
//! Each implements [`pqkit_interfaces::viewing::Viewing`]. The cryptography is the vendored crates';
//! this crate only cuts their calls where the interface needs a cut. The tests check that the pieces
//! give the vendored results byte for byte.
//!
//! [`announcer`] writes and reads the ERC-5564 events that carry all three for accounts.

pub mod announcer;
pub mod blob;
pub mod channel;
pub mod hybrid;
pub mod registry;
pub mod suites;

use pqkit_interfaces::{Family, viewing::Notification};

/// The derivations that ERC-8441 and the pairwise channel share: SHA-256 under `pq-stealth/` labels.
pub const PQ_STEALTH: Family = Family("pq-stealth/v1");

/// The derivations of the agile suites: SHA3-256 under `pqsap/` labels.
pub const PQSAP: Family = Family("pqsap/v1");

/// An ERC-5564 announcement's address, `ephemeralPubKey` and `metadata`.
fn fields(n: &Notification) -> Option<(&[u8; 20], &[u8], &[u8])> {
    let [eph, metadata] = &n.parts[..] else { return None };
    Some((n.target.as_slice().try_into().ok()?, eph, metadata))
}

#[cfg(test)]
pub(crate) mod test {
    use pqkit_interfaces::{
        Error, Random,
        guard::{Component, Guard, Refusal},
    };

    /// Gives the bytes it was made with, once.
    pub struct Fixed(pub Vec<u8>);
    impl Random for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
            if self.0.len() < out.len() {
                return Err(Error::Random);
            }
            out.copy_from_slice(&self.0[..out.len()]);
            self.0.drain(..out.len());
            Ok(())
        }
    }

    /// Refuses the suites it lists.
    pub struct Deny(pub Vec<Vec<u8>>);
    impl Guard for Deny {
        fn check(&self, c: Component<'_>) -> Result<(), Refusal> {
            match c {
                Component::Suite(id) if self.0.iter().any(|d| d == id) => Err(Refusal::Denied),
                _ => Ok(()),
            }
        }
    }
}
