//! EIP-4844 blobs: their commitments and versioned hashes, with Ethereum's trusted setup.

/// A blob's size.
pub const BLOB_BYTES: usize = 131_072;
/// How long a blob is served, in blocks: 4,096 epochs of 32 slots, about 18 days.
pub const SERVED_BLOCKS: u64 = 4_096 * 32;

/// The KZG commitment of `blob`. [`None`] if it is not a blob: wrong size, or a field element
/// out of range.
#[must_use]
pub fn commitment(blob: &[u8]) -> Option<[u8; 48]> {
    let blob = c_kzg::Blob::from_bytes(blob).ok()?;
    let c = c_kzg::ethereum_kzg_settings(0).blob_to_kzg_commitment(&blob).ok()?;
    Some(*c.to_bytes().as_ref())
}

/// `0x01 ‖ SHA-256(commitment)[1..]`.
#[must_use]
pub fn versioned_hash(commitment: &[u8; 48]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h: [u8; 32] = Sha256::digest(commitment).into();
    h[0] = 0x01;
    h
}
