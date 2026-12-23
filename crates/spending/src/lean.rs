use crate::{Protocol, eip8141::LEANSPHINCS_VERIFIER};
use lean_sphincs::{
    LeanSphincsExpandedSecretKey, LeanSphincsPublicKey, LeanSphincsSignature, MESSAGE_LEN, PUB_KEY_SIZE,
    SECRET_KEY_LEN, SIG_SIZE,
};
use pqsa_spending::pq::PqScheme;

/// leanSPHINCS, the hash-based scheme that EIP-8141's draft verifies natively, by the implementation
/// in leanPCS. Public key 40 bytes, message 40 bytes, signature 6,772 bytes.
///
/// It takes the place of the vendored SLH-DSA stand-in, under a label of its own, so accounts of the two
/// schemes have unrelated keys. A key takes at most 130,687 signatures.
#[derive(Debug, Clone, Copy, Default)]
pub struct LeanSphincs;

impl PqScheme for LeanSphincs {
    const LABEL: &'static [u8] = b"pqkit/row-m/leanSPHINCS/v1";
    const SEED_BYTES: usize = SECRET_KEY_LEN;
    type SigningKey = LeanSphincsExpandedSecretKey;

    fn keygen(seed: &[u8]) -> Self::SigningKey {
        LeanSphincsExpandedSecretKey::new(seed.try_into().expect("SEED_BYTES long"))
    }

    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        sk.public_key().to_bytes().to_vec()
    }

    /// # Panics
    ///
    /// If `msg` is not 40 bytes.
    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
        let msg: &[u8; MESSAGE_LEN] = msg.try_into().expect("a 40-byte hash");
        sk.sign(msg).to_bytes().to_vec()
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let (Ok(pk), Ok(msg), Ok(sig)) = (
            <&[u8; PUB_KEY_SIZE]>::try_from(pk),
            <&[u8; MESSAGE_LEN]>::try_from(msg),
            <&[u8; SIG_SIZE]>::try_from(sig),
        ) else {
            return false;
        };
        lean_sphincs::verify(&LeanSphincsPublicKey::from_bytes(pk), msg, &LeanSphincsSignature::from_bytes(sig))
    }
}

impl Protocol for LeanSphincs {
    const VERIFIER: [u8; 20] = LEANSPHINCS_VERIFIER;
}
