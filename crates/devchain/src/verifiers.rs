//! The draft's two protocol verifiers, evaluated natively ("Protocol Verifiers").
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use sha3::{Digest, Keccak256};

/// `secp256k1_verifier(input)`.
#[must_use]
pub fn secp256k1(input: &[u8]) -> bool {
    if input.len() != 131 || input[..2] != [32, 32] {
        return false;
    }
    let (key, msg, v) = (&input[2..34], &input[34..66], input[66]);
    let Ok(sig) = Signature::from_slice(&input[67..131]) else { return false };
    // Low s only, as EIP-2.
    if v > 1 || sig.normalize_s().is_some() {
        return false;
    }
    let Some(id) = RecoveryId::from_byte(v) else { return false };
    let Ok(pk) = VerifyingKey::recover_from_prehash(msg, &sig, id) else { return false };
    let point = pk.to_encoded_point(false);
    let address = &Keccak256::digest(&point.as_bytes()[1..])[12..];
    key[..12] == [0; 12] && key[12..] == *address
}

/// `leansphincs_verifier(input)`, by the implementation in leanPCS rather than the draft's pinned
/// specification, which this chain does not run.
#[must_use]
pub fn leansphincs(input: &[u8]) -> bool {
    use lean_sphincs::{LeanSphincsPublicKey, LeanSphincsSignature};
    if input.len() != 6854 || input[..2] != [40, 40] {
        return false;
    }
    let pk = LeanSphincsPublicKey::from_bytes(input[2..42].try_into().unwrap());
    let sig = LeanSphincsSignature::from_bytes(input[82..].try_into().unwrap());
    lean_sphincs::verify(&pk, input[42..82].try_into().unwrap(), &sig)
}
