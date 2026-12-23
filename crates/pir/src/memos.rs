//! Payments to accounts, by address.
//!
//! A channel's receiver knows which addresses the channel pays next: those of the counters in its
//! window. Instead of reading every announcement, it looks those addresses up, and the server does not
//! learn which ones it asked for. The row's key is the address, its value `u64be(block) ‖ ephemeral
//! part ‖ metadata`, from which the wallet rebuilds the notification and scans it as usual.
use pqkit_interfaces::viewing::Notification;

/// The row of an announcement seen in `block`. [`None`] if `n` is not a payment to an account.
#[must_use]
pub fn row(block: u64, n: &Notification) -> Option<(Vec<u8>, Vec<u8>)> {
    let [eph, metadata] = &n.parts[..] else { return None };
    let len = u16::try_from(eph.len()).ok()?;
    (n.target.len() == 20)
        .then(|| (n.target.clone(), [&block.to_be_bytes()[..], &len.to_be_bytes(), eph, metadata].concat()))
}

/// The announcement and its block, from a row's value.
#[must_use]
pub fn notification(address: &[u8], value: &[u8]) -> Option<(u64, Notification)> {
    let block = u64::from_be_bytes(value.get(..8)?.try_into().ok()?);
    let len = usize::from(u16::from_be_bytes(value.get(8..10)?.try_into().ok()?));
    let eph = value.get(10..10 + len)?.to_vec();
    let metadata = value[10 + len..].to_vec();
    Some((block, Notification { target: address.to_vec(), parts: vec![eph, metadata] }))
}
