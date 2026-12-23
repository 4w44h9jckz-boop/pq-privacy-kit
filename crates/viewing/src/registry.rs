//! ERC-6538's registry: the call that publishes a receiver's keys, the log that shows it, and the read.
use pqkit_interfaces::Bytes32;
use sha3::{Digest, Keccak256};

/// The registry's address on every chain that has it.
pub const REGISTRY: [u8; 20] = [
    0x65, 0x38, 0xe6, 0xbf, 0x4b, 0x0e, 0xbd, 0x30, 0xa8, 0xea, 0x09, 0x30, 0x27, 0xac, 0x24, 0x22, 0xce, 0x5d, 0x65,
    0x38,
];

fn word(n: u64) -> Bytes32 {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn selector(signature: &[u8]) -> [u8; 4] {
    Keccak256::digest(signature)[..4].try_into().expect("4 bytes")
}

fn padded(b: &[u8]) -> Vec<u8> {
    let mut v = [&word(b.len() as u64)[..], b].concat();
    v.resize(32 + b.len().next_multiple_of(32), 0);
    v
}

/// `registerKeys(uint256 schemeId, bytes stealthMetaAddress)`.
#[must_use]
pub fn register(scheme_id: u64, entry: &[u8]) -> Vec<u8> {
    [&selector(b"registerKeys(uint256,bytes)")[..], &word(scheme_id), &word(64), &padded(entry)].concat()
}

/// `stealthMetaAddressOf(address registrant, uint256 schemeId)`.
#[must_use]
pub fn entry_of(registrant: &[u8; 20], scheme_id: u64) -> Vec<u8> {
    let mut who = [0; 32];
    who[12..].copy_from_slice(registrant);
    [&selector(b"stealthMetaAddressOf(address,uint256)")[..], &who, &word(scheme_id)].concat()
}

/// Topic 0 of `StealthMetaAddressSet(address indexed registrant, uint256 indexed schemeId, bytes
/// stealthMetaAddress)`.
#[must_use]
pub fn topic() -> Bytes32 {
    Keccak256::digest(b"StealthMetaAddressSet(address,uint256,bytes)").into()
}

/// One ABI-encoded `bytes`, as a log's data or a call's return.
#[must_use]
pub fn bytes(data: &[u8]) -> Option<Vec<u8>> {
    let number = |at: usize| {
        let w = data.get(at..at.checked_add(32)?)?;
        (w[..24] == [0; 24]).then(|| u64::from_be_bytes(w[24..].try_into().expect("8 bytes")) as usize)
    };
    let at = number(0)?;
    let start = at.checked_add(32)?;
    data.get(start..start.checked_add(number(at)?)?).map(<[u8]>::to_vec)
}

/// A registration from a log: the registrant, the scheme and the entry.
#[must_use]
pub fn read(topics: &[Bytes32], data: &[u8]) -> Option<([u8; 20], u64, Vec<u8>)> {
    let [t0, who, scheme] = topics else { return None };
    if *t0 != topic() || who[..12] != [0; 12] || scheme[..24] != [0; 24] {
        return None;
    }
    let scheme_id = u64::from_be_bytes(scheme[24..].try_into().expect("8 bytes"));
    Some((who[12..].try_into().expect("20 bytes"), scheme_id, bytes(data)?))
}
