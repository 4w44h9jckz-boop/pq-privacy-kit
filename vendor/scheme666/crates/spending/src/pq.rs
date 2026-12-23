//! The post-quantum signature a stealth account moves to.
//!
//! The target is the protocol's hash-based verifier (leanSPHINCS in the Hegota proposals).
//! [`PqScheme`] is what the rows need from it: a deterministic keygen from a seed of fixed
//! length, a public key, signing and verification. [`SlhDsaStandIn`] implements it with
//! SLH-DSA-SHA2-128s until a leanSPHINCS implementation is available.

use slh_dsa::{Sha2_128s, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// A stateless post-quantum signature scheme that a protocol verifier accepts.
pub trait PqScheme {
    /// Name bound into the per-account key derivation, so the same `ss` gives unrelated keys
    /// under two schemes. ASCII, at most 255 bytes.
    const LABEL: &'static [u8];
    /// Length of the keygen seed the derivation produces.
    const SEED_BYTES: usize;
    /// Signing key.
    type SigningKey;

    /// Deterministic keygen.
    ///
    /// # Panics
    ///
    /// If `seed` is not [`Self::SEED_BYTES`] long; callers derive it at that length.
    fn keygen(seed: &[u8]) -> Self::SigningKey;
    /// Public key bytes, as the account's keystore record holds them.
    fn public_key(sk: &Self::SigningKey) -> Vec<u8>;
    /// Sign `msg`.
    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8>;
    /// Verify `sig` on `msg` under `pk`.
    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

/// SLH-DSA-SHA2-128s (FIPS 205), standing in for leanSPHINCS.
///
/// Seed layout: `sk_seed(16) ‖ sk_prf(16) ‖ pk_seed(16)`, FIPS 205's `slh_keygen_internal`.
/// Public key 32 bytes, signature 7,856 bytes (leanSPHINCS is quoted at about 6.7 kB).
/// Signing is deterministic (FIPS 205's `opt_rand = pk_seed`), with an empty context.
pub struct SlhDsaStandIn;

/// FIPS 205 security parameter `n` for the 128-bit sets.
const N: usize = 16;

impl PqScheme for SlhDsaStandIn {
    const LABEL: &'static [u8] = b"SLH-DSA-SHA2-128s (stand-in for leanSPHINCS)";
    const SEED_BYTES: usize = 3 * N;
    type SigningKey = SigningKey<Sha2_128s>;

    fn keygen(seed: &[u8]) -> Self::SigningKey {
        assert_eq!(seed.len(), Self::SEED_BYTES, "seed length");
        let seed = Zeroizing::new(seed.to_vec());
        SigningKey::<Sha2_128s>::slh_keygen_internal(&seed[..N], &seed[N..2 * N], &seed[2 * N..])
    }

    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        let vk: &VerifyingKey<Sha2_128s> = sk.as_ref();
        vk.to_vec()
    }

    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
        sk.try_sign_with_context(msg, &[], None)
            .expect("empty context")
            .to_vec()
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let Ok(vk) = VerifyingKey::<Sha2_128s>::try_from(pk) else {
            return false;
        };
        let Ok(sig) = slh_dsa::Signature::<Sha2_128s>::try_from(sig) else {
            return false;
        };
        vk.try_verify_with_context(msg, &[], &sig).is_ok()
    }
}
