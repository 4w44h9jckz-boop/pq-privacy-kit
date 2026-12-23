//! What accounts need of EIP-8141, as drafted on 2026-12-23.
use pqkit_interfaces::Bytes32;

/// The protocol's secp256k1 verifier. Key: the left-padded address. Message: 32 bytes. Proof:
/// `v ‖ r ‖ s` with `v` 0 or 1 and low `s`.
pub const SECP256K1_VERIFIER: [u8; 20] = short_address(0x81a1);

/// The protocol's leanSPHINCS verifier. Key and message: 40 bytes each. Proof: 6,772 bytes.
pub const LEANSPHINCS_VERIFIER: [u8; 20] = short_address(0x81a3);

/// The leanPCS verifier, as the kit's chain places it (the draft's `LEANPCS_SCHEME`, `0x12`). Key: a PIOP
/// contract's address and 12 bytes. Message: the statement's two public words.
pub const LEANPCS_VERIFIER: [u8; 20] = short_address(0x12);

/// The selector of the default code's set-key operation.
pub const SET_KEY: u8 = 0x01;

const fn short_address(n: u16) -> [u8; 20] {
    let mut a = [0; 20];
    [a[18], a[19]] = n.to_be_bytes();
    a
}

/// An address as a claim's key.
#[must_use]
pub fn address_key(address: &[u8; 20]) -> Bytes32 {
    let mut key = [0; 32];
    key[12..].copy_from_slice(address);
    key
}

/// The call an account makes to itself to install `verifier ‖ key`.
#[must_use]
pub fn set_key_call(installs: &[u8]) -> Vec<u8> {
    [&[SET_KEY][..], installs].concat()
}
