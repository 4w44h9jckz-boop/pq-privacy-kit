//! ERC-8441 payments with the ciphertext in an EIP-4844 blob.
//!
//! The blob form changes where 1,568 of an announcement's bytes travel and nothing else: the secret, the
//! address, the view tag and the channel a payment opens are those of [`crate::hybrid`]. So it is not a
//! viewing module of its own. A sender makes calldata-form notifications with [`crate::hybrid::Hybrid`]
//! and [`pack`]s up to 80 of them into one blob. A scanner [`unpack`]s a blob-form announcement with
//! the blob it read and scans the result as any other, or [`Held`] keeps it while the blob is missing.
//!
//! A blob is pruned after about 18 days. A payment whose blob a scanner never read is found once anyone
//! delivers `epk ‖ ct` again, which is why a sender keeps it.
//!
//! The versioned hash needs a KZG commitment, so [`pack`] takes the function that computes one.
use crate::fields;
use pqkit_interfaces::{Bytes32, Error, viewing::Notification};
use pqsa_channel::{
    blob::{self, Announcement, BYTES_PER_BLOB, CTS_PER_BLOB, FIELD_ELEMENTS_PER_CT},
    scheme3::Opening,
};

/// A blob.
pub type Blob = Vec<u8>;

fn opening(n: &Notification) -> Option<Opening> {
    let (address, eph, metadata) = fields(n)?;
    Opening::from_bytes(address, eph, metadata)
}

fn notification(fields: ([u8; 20], Vec<u8>, Vec<u8>)) -> Notification {
    Notification { target: fields.0.to_vec(), parts: vec![fields.1, fields.2] }
}

/// Puts the ciphertexts of `calldata`, which are ERC-8441 notifications in the calldata form, side by
/// side in one blob, and returns the blob and the notifications in the blob form, in the same order.
///
/// `commit` gives a blob's KZG commitment. The blob has to travel in the same block as the
/// announcements, and the sender keeps the calldata form in case it is pruned before it is read.
///
/// # Errors
///
/// [`Error::Malformed`] for more than 80 notifications or one that is not in the calldata form.
pub fn pack(
    calldata: &[Notification],
    commit: impl FnOnce(&[u8]) -> [u8; 48],
) -> Result<(Blob, Vec<Notification>), Error> {
    if calldata.len() > CTS_PER_BLOB {
        return Err(Error::Malformed);
    }
    let openings = calldata.iter().map(|n| opening(n).ok_or(Error::Malformed)).collect::<Result<Vec<_>, _>>()?;
    let mut data = vec![0; BYTES_PER_BLOB];
    let index = |i: usize| (i * FIELD_ELEMENTS_PER_CT) as u16;
    for (i, o) in openings.iter().enumerate() {
        blob::place(&mut data, index(i), o.ct()).map_err(|_| Error::Malformed)?;
    }
    let hash = blob::versioned_hash(&commit(&data));
    let named = openings.iter().enumerate().map(|(i, o)| {
        let a = Announcement::of(o, hash, index(i)).map_err(|_| Error::Malformed)?;
        Ok(notification(a.to_bytes()))
    });
    Ok((data, named.collect::<Result<_, Error>>()?))
}

/// A blob-form announcement as it was read, and the blob it names.
#[must_use]
pub fn named(n: &Notification) -> Option<(Announcement, Bytes32)> {
    let (address, eph, metadata) = fields(n)?;
    let a = Announcement::from_bytes(address, eph, metadata)?;
    let hash = a.versioned_hash;
    Some((a, hash))
}

/// The calldata form of a blob-form notification, with the ciphertext read from `blob`. The caller
/// supplies a blob that a consensus client served for the block, or one it checked against the hash.
#[must_use]
pub fn unpack(n: &Notification, blob: &[u8]) -> Option<Notification> {
    let (a, _) = named(n)?;
    Some(notification(a.opening_in(blob)?.to_bytes()))
}

/// Blob-form announcements whose blob the scanner could not read, with the block each came in. They are
/// public data, so holding them reveals nothing; nothing is reported for them until their ciphertext
/// arrives.
#[derive(Debug, Clone, Default)]
pub struct Held(Vec<(u64, Announcement)>);

impl Held {
    /// Holds a blob-form announcement from `block`. `false` if it is none, or already held.
    pub fn hold(&mut self, block: u64, n: &Notification) -> bool {
        let Some((a, _)) = named(n) else { return false };
        if self.0.iter().any(|(_, h)| *h == a) {
            return false;
        }
        self.0.push((block, a));
        true
    }

    /// The held announcements that name the blob `hash`, in the calldata form, with their blocks. They
    /// are no longer held: the blob decides them.
    pub fn with_blob(&mut self, hash: &Bytes32, blob: &[u8]) -> Vec<(u64, Notification)> {
        let (named, kept) = core::mem::take(&mut self.0).into_iter().partition(|(_, a)| a.versioned_hash == *hash);
        self.0 = kept;
        let named: Vec<(u64, Announcement)> = named;
        named.into_iter().filter_map(|(b, a)| Some((b, notification(a.opening_in(blob)?.to_bytes())))).collect()
    }

    /// `epk ‖ ct` that someone delivered, as the calldata form of each held announcement with the same
    /// `epk`. Nothing leaves the list: call [`Self::found`] once a scan matches one, since data from
    /// anyone may be wrong.
    #[must_use]
    pub fn with_delivered(&self, epk_ct: &[u8]) -> Vec<(u64, Notification)> {
        let Some((epk, ct)) = epk_ct.split_at_checked(33) else { return vec![] };
        self.0
            .iter()
            .filter(|(_, a)| a.epk.as_bytes()[..] == *epk)
            .filter_map(|(b, a)| Some((*b, notification(a.with_ct(ct)?.to_bytes()))))
            .collect()
    }

    /// Drops every held copy of the payment `n` (same point, address and tag) and returns the earliest
    /// block among them, from which the payment's channel is scanned.
    pub fn found(&mut self, n: &Notification) -> Option<u64> {
        let o = opening(n)?;
        let mut first = None;
        self.0.retain(|(b, a)| {
            let copy = a.epk == o.epk && a.stealth_address == o.stealth_address && a.view_tag == o.view_tag;
            if copy {
                first = Some(first.map_or(*b, |f: u64| f.min(*b)));
            }
            !copy
        });
        first
    }

    /// How many are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether none is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        hybrid::Hybrid,
        test::{Deny, Fixed},
    };
    use pqkit_interfaces::viewing::Viewing;
    use pqsa_channel::scheme3::{self, MetaAddress, Scanner};

    fn keys() -> (MetaAddress, Scanner) {
        let seed: Vec<u8> = (0u8..128).map(|i| i.wrapping_mul(5).wrapping_add(1)).collect();
        let (meta, _, tracking) = scheme3::keygen(&seed).unwrap();
        let scanner = scheme3::bind(&tracking, &meta).unwrap();
        (meta, scanner)
    }

    fn payments(meta: &MetaAddress, k: u8) -> Vec<Notification> {
        (0..k)
            .map(|i| {
                let (o, _) = scheme3::open(meta, &[i + 1; 64]).unwrap();
                notification(o.to_bytes())
            })
            .collect()
    }

    fn commit(blob: &[u8]) -> [u8; 48] {
        let mut c = [0; 48];
        c[..32].copy_from_slice(&crate::announcer::tests_keccak(blob));
        c
    }

    #[test]
    fn packed_payments_scan_as_the_calldata_form() {
        let (meta, scanner) = keys();
        let calldata = payments(&meta, 3);
        let (blob, named_forms) = pack(&calldata, commit).unwrap();
        assert_eq!(blob.len(), BYTES_PER_BLOB);
        for (c, b) in calldata.iter().zip(&named_forms) {
            assert_eq!((b.target.clone(), b.parts[1].clone()), (c.target.clone(), c.parts[1].clone()));
            assert_eq!(b.parts[0].len(), blob::EPHEMERAL_PUB_KEY_BYTES);
            assert_eq!(unpack(b, &blob).as_ref(), Some(c));
            assert_eq!(Hybrid.candidates(&scanner, &(), &unpack(b, &blob).unwrap()).len(), 1);
            // The blob form alone is not a calldata-form payment.
            assert!(Hybrid.candidates(&scanner, &(), b).is_empty());
        }
        // A sender's own notification packs too.
        let (d, _) = Hybrid.begin(&meta, &mut (), &Deny(vec![]), &mut Fixed(vec![4; 64])).unwrap();
        let n = Hybrid.finish(d, &[0; 20], &[], &[]).unwrap();
        assert!(pack(&[n], commit).is_ok());
        assert_eq!(pack(&payments(&meta, 81), commit).err(), Some(Error::Malformed));
        let mut bad = calldata[0].clone();
        bad.parts[0].pop();
        assert_eq!(pack(&[bad], commit).err(), Some(Error::Malformed));
    }

    #[test]
    fn held_until_the_ciphertext_arrives() {
        let (meta, scanner) = keys();
        let calldata = payments(&meta, 2);
        let (blob, named_forms) = pack(&calldata, commit).unwrap();
        let mut held = Held::default();
        assert!(held.hold(100, &named_forms[0]) && held.hold(101, &named_forms[1]));
        assert!(!held.hold(102, &named_forms[0]), "a replay keeps its first block");
        assert!(!held.hold(102, &calldata[0]), "only the blob form is held");

        // Someone delivers epk ‖ ct for the first payment, with a wrong one first.
        let epk_ct = &calldata[0].parts[0];
        let mut wrong = epk_ct.clone();
        wrong[100] ^= 1;
        for (_, n) in held.with_delivered(&wrong) {
            assert!(Hybrid.candidates(&scanner, &(), &n).is_empty());
        }
        assert_eq!(held.len(), 2, "wrong data changes nothing");
        let got = held.with_delivered(epk_ct);
        assert_eq!(got.len(), 1);
        assert_eq!(Hybrid.candidates(&scanner, &(), &got[0].1).len(), 1);
        assert_eq!(held.found(&got[0].1), Some(100));
        assert_eq!(held.len(), 1);

        // The second one waits for an archive's blob.
        let (_, hash) = named(&named_forms[1]).unwrap();
        let got = held.with_blob(&hash, &blob);
        assert_eq!((got.len(), got[0].0), (2 - 1, 101));
        assert_eq!(got[0].1, calldata[1]);
        assert!(held.is_empty());
    }
}
