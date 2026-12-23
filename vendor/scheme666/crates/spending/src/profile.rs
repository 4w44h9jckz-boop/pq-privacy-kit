//! The agile-suites profile's stealth keys (its Section 10.4), which Row M's address is.
//!
//! Copied as a formula, not as code: the profile's reference implementation lives in
//! `kem-agi-4-privacy`. ERC-8441 derives its tweak differently (SHA-256 under its own
//! label); a claim does not care which, because [`crate::row_m::Bootstrap`] takes
//! `stealth_sk` from whichever viewing layer matched the payment.

use crate::{Address, Bytes32, Error};
use pqsa_ec::CompressedPoint;
use sha3::{Digest, Keccak256, Sha3_256};
use zeroize::Zeroizing;

const DS_TWEAK: &[u8] = b"pqsap/tweak/v1";

/// `H(ss)`: `SHA3-256("pqsap/tweak/v1" ‖ ss)` if it is a valid scalar, else an error. No
/// reduction mod `n` and no retry, as the profile requires.
///
/// # Errors
///
/// [`Error::InvalidKey`] if the digest is 0 or at least `n`.
pub fn tweak(ss: &Bytes32) -> Result<Zeroizing<Bytes32>, Error> {
    let mut h = Sha3_256::new();
    h.update(DS_TWEAK);
    h.update(ss);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    pqsa_ec::validate_scalar(&out)?;
    Ok(out)
}

/// `stealth_pk = spending_pk + H(ss)·G`.
///
/// # Errors
///
/// [`Error::InvalidKey`] if the tweak is out of range or the sum is the identity.
pub fn stealth_pk(spending_pk: &CompressedPoint, ss: &Bytes32) -> Result<CompressedPoint, Error> {
    let t = tweak(ss)?;
    Ok(pqsa_ec::add_points(spending_pk, &pqsa_ec::public_point(&t)?)?)
}

/// `stealth_sk = spending_sk + H(ss) mod n`.
///
/// # Errors
///
/// [`Error::InvalidKey`] if either scalar is invalid or the sum is 0.
pub fn stealth_sk(spending_sk: &Bytes32, ss: &Bytes32) -> Result<Zeroizing<Bytes32>, Error> {
    let t = tweak(ss)?;
    Ok(pqsa_ec::add_scalars(spending_sk, &t)?)
}

/// `spend_id 0x01`'s one-time address, `address(stealth_pk)`.
///
/// # Errors
///
/// As [`stealth_pk`].
pub fn eoa_address(spending_pk: &CompressedPoint, ss: &Bytes32) -> Result<Address, Error> {
    Ok(pqsa_ec::address_of(&stealth_pk(spending_pk, ss)?))
}

/// `keccak256(parts…)`.
pub(crate) fn keccak(parts: &[&[u8]]) -> Bytes32 {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

