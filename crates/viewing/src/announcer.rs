//! ERC-5564 announcements: the call that makes one, and the log that shows it.
use pqkit_interfaces::{Bytes32, viewing::Notification};
use sha3::{Digest, Keccak256};

/// The announcer's address on every chain that has it.
pub const ANNOUNCER: [u8; 20] = [
    0x55, 0x64, 0x9e, 0x01, 0xb5, 0xdf, 0x19, 0x8d, 0x18, 0xd9, 0x5b, 0x5c, 0xc5, 0x05, 0x16, 0x30, 0xcf, 0xd4, 0x55,
    0x64,
];

fn keccak(b: &[u8]) -> Bytes32 {
    Keccak256::digest(b).into()
}

fn word(n: u64) -> Bytes32 {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn address_word(a: &[u8]) -> Bytes32 {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

/// `offset ‖ … ‖ length ‖ bytes` of two dynamic arguments whose heads start at byte `head`.
fn two_bytes(head: u64, a: &[u8], b: &[u8]) -> Vec<u8> {
    let padded = |x: &[u8]| {
        let mut v = [&word(x.len() as u64)[..], x].concat();
        v.resize(32 + x.len().next_multiple_of(32), 0);
        v
    };
    let (a, b) = (padded(a), padded(b));
    [&word(head)[..], &word(head + a.len() as u64), &a, &b].concat()
}

/// `announce(uint256 schemeId, address stealthAddress, bytes ephemeralPubKey, bytes metadata)`.
/// [`None`] if `n` is not a payment to an account in two parts.
#[must_use]
pub fn call(scheme_id: u64, n: &Notification) -> Option<Vec<u8>> {
    let (address, eph, metadata) = crate::fields(n)?;
    let selector = &keccak(b"announce(uint256,address,bytes,bytes)")[..4];
    Some([selector, &word(scheme_id), &address_word(address), &two_bytes(128, eph, metadata)].concat())
}

/// Topic 0 of `Announcement(uint256 indexed schemeId, address indexed stealthAddress, address indexed
/// caller, bytes ephemeralPubKey, bytes metadata)`.
#[must_use]
pub fn topic() -> Bytes32 {
    keccak(b"Announcement(uint256,address,address,bytes,bytes)")
}

/// Reads an announcement under `scheme_id` from a log's topics and data. [`None`] if the log is
/// something else or its encoding is broken.
#[must_use]
pub fn read(scheme_id: u64, topics: &[Bytes32], data: &[u8]) -> Option<Notification> {
    let [t0, scheme, address, _] = topics else { return None };
    if *t0 != topic() || *scheme != word(scheme_id) || address[..12] != [0; 12] {
        return None;
    }
    let number = |at: usize| {
        let w = data.get(at..at.checked_add(32)?)?;
        (w[..24] == [0; 24]).then(|| u64::from_be_bytes(w[24..].try_into().unwrap()) as usize)
    };
    let bytes = |i: usize| {
        let at = number(32 * i)?;
        let start = at.checked_add(32)?;
        data.get(start..start.checked_add(number(at)?)?).map(<[u8]>::to_vec)
    };
    Some(Notification { target: address[12..].to_vec(), parts: vec![bytes(0)?, bytes(1)?] })
}

/// For tests elsewhere in the crate.
#[cfg(test)]
pub(crate) fn tests_keccak(b: &[u8]) -> Bytes32 {
    keccak(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_and_log() {
        let n = Notification { target: vec![0xab; 20], parts: vec![vec![1; 33], vec![7]] };
        let c = call(5, &n).unwrap();
        assert_eq!(c.len(), 4 + 4 * 32 + (32 + 64) + (32 + 32));
        // The event's data has the two dynamic arguments alone.
        let data = two_bytes(64, &n.parts[0], &n.parts[1]);
        let topics = [topic(), word(5), address_word(&n.target), [0; 32]];
        assert_eq!(read(5, &topics, &data), Some(n.clone()));
        assert_eq!(read(3, &topics, &data), None);
        assert_eq!(read(5, &topics[..3], &data), None);
        for cut in 0..data.len() {
            let r = read(5, &topics, &data[..cut]);
            assert!(r.is_none() || r.as_ref() == Some(&n), "a cut in the final padding changes nothing");
        }
        let mut huge = data.clone();
        huge[..32].fill(0xff);
        assert_eq!(read(5, &topics, &huge), None);
        assert_eq!(call(5, &Notification { target: vec![1; 32], parts: vec![vec![], vec![]] }), None);
    }
}
