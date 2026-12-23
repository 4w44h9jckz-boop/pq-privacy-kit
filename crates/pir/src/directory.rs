//! Receivers' published keys, by registrant and scheme, as a registry holds them.
//!
//! The row's key is `u64be(scheme_id) ‖ registrant`, its value the entry's bytes as the registry
//! stores them, so a sender checks what it got as it would check what it read from the chain, and the
//! guard compares it with the entry it trusted before.
use pqkit_interfaces::keys::Published;

/// The key of a registrant's entry under `scheme_id`.
#[must_use]
pub fn key(scheme_id: u64, registrant: &[u8; 20]) -> Vec<u8> {
    [&scheme_id.to_be_bytes()[..], registrant].concat()
}

/// An entry as the guard and the viewing module take it. `decode` is the viewing module's decoder.
#[must_use]
pub fn published<K>(
    registrant: &[u8; 20],
    entry: Vec<u8>,
    decode: impl FnOnce(&[u8]) -> Option<K>,
) -> Option<Published<K>> {
    let keys = decode(&entry)?;
    Some(Published { owner: registrant.to_vec(), bytes: entry, keys })
}
