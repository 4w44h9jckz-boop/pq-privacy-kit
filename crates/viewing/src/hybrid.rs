//! ERC-8441 (`schemeId` 3): each payment carries an ephemeral secp256k1 point and an ML-KEM-1024
//! ciphertext, and may open a [`crate::channel`].
use crate::{
    PQ_STEALTH,
    channel::{Channel, Sender},
    fields,
};
use pqkit_interfaces::{
    Bytes32, Error, Random, Secret,
    guard::{Component, Guard},
    viewing::{Note, Notification, Opens, Viewing},
};
use pqsa_channel::{
    sap::{ScannerChannels, SenderChannel, view_tag_of},
    scheme3::{self, MetaAddress, Opening, Scanner},
};
use pqsa_ec::CompressedPoint;
use pqsa_kem::MlKem1024;
use zeroize::Zeroizing;

/// ERC-5564's `schemeId`.
pub const SCHEME_ID: u64 = scheme3::SCHEME_ID;

/// How the guard names the only suite this module has.
pub const SUITE: &[u8] = b"ERC-8441: secp256k1 + ML-KEM-1024";

/// How often a new ephemeral key is drawn. One draw fails with probability about 2^-128.
const DRAWS: usize = 8;

/// Delivers by ERC-8441.
#[derive(Debug, Clone, Copy, Default)]
pub struct Hybrid;

/// A payment between its secret and its announcement.
pub struct Draft {
    epk: CompressedPoint,
    ct: Vec<u8>,
    tag: [u8; 1],
    /// The channel's key and whom it pays, until someone takes them.
    channel: Option<(Zeroizing<Bytes32>, CompressedPoint)>,
}

/// A secret that decapsulates to an announcement's address.
pub struct Candidate {
    secret: Secret,
    channel: Zeroizing<Bytes32>,
    spending: CompressedPoint,
}

impl AsRef<Secret> for Candidate {
    fn as_ref(&self) -> &Secret {
        &self.secret
    }
}

/// Reads a 1,634-byte ERC-8441 meta-address, as a registry holds it.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<MetaAddress> {
    MetaAddress::from_bytes(bytes)
}

/// The spending key every payment to `meta` derives from, the channel's included.
#[must_use]
pub fn spending(meta: &MetaAddress) -> CompressedPoint {
    meta.spending
}

impl Viewing for Hybrid {
    type Receiver = MetaAddress;
    type SendState = ();
    type Draft = Draft;
    type ScanKey = Scanner;
    type ScanState = ();
    type Candidate = Candidate;

    fn begin(
        &self,
        to: &MetaAddress,
        (): &mut (),
        guard: &dyn Guard,
        random: &mut dyn Random,
    ) -> Result<(Draft, Secret), Error> {
        guard.check(Component::Suite(SUITE)).map_err(|_| Error::NoUsableKey)?;
        let mut esk = Zeroizing::new([0; 32]);
        let mut epk = Err(Error::Random);
        for _ in 0..DRAWS {
            random.fill(esk.as_mut())?;
            if let Ok(p) = pqsa_ec::public_point(&esk) {
                epk = Ok(p);
                break;
            }
        }
        let epk = epk?;
        let mut m = Zeroizing::new([0; 32]);
        random.fill(m.as_mut())?;

        let ss_ec = pqsa_ec::ecdh(&esk, &to.viewing_ec).map_err(|_| Error::NoUsableKey)?;
        let (ct, ss_pq) = MlKem1024::encapsulate(to.ek(), m.as_ref()).map_err(|_| Error::NoUsableKey)?;
        let combine = |f: Combine| f(&ss_ec, &ss_pq, &epk, &ct, &to.viewing_ec, to.ek()).map_err(|_| Error::Malformed);
        let ss = combine(scheme3::payment_secret)?;
        let key = combine(scheme3::channel_key)?;
        let tag = view_tag_of(&ss);
        Ok((Draft { epk, ct, tag, channel: Some((key, to.spending)) }, Secret::new(PQ_STEALTH, ss)))
    }

    fn finish(&self, d: Draft, target: &[u8], _: &[u8], note: &[u8]) -> Result<Notification, Error> {
        // ERC-8441 leaves what follows the view tag to the token, so it has no sealed note.
        if !note.is_empty() {
            return Err(Error::Malformed);
        }
        let address = target.try_into().map_err(|_| Error::Malformed)?;
        let opening = Opening::new(d.epk, d.ct, d.tag, address).map_err(|_| Error::Malformed)?;
        let (_, eph, metadata) = opening.to_bytes();
        Ok(Notification { target: target.to_vec(), parts: vec![eph, metadata] })
    }

    fn candidates(&self, key: &Scanner, (): &(), n: &Notification) -> Vec<Candidate> {
        let found = fields(n)
            .and_then(|(address, eph, metadata)| Opening::from_bytes(address, eph, metadata))
            .and_then(|opening| scheme3::authenticate(key, &opening))
            .and_then(|m| {
                let secret = Secret::new(PQ_STEALTH, m.shared_secret);
                Some(Candidate { secret, channel: m.channel_key?, spending: key.spending() })
            });
        found.into_iter().collect()
    }

    fn open(&self, _: &Candidate, _: &Notification, _: &[u8]) -> Note {
        Note::Absent
    }

    fn confirm(&self, (): &mut (), _: &Candidate) {}
}

type Combine = fn(
    &Bytes32,
    &Bytes32,
    &CompressedPoint,
    &[u8],
    &CompressedPoint,
    &[u8],
) -> Result<Zeroizing<Bytes32>, pqsa_core::Error>;

impl Opens<Channel> for Hybrid {
    fn sender_side(&self, draft: &mut Draft) -> Result<Sender, Error> {
        let (key, spending) = draft.channel.take().ok_or(Error::Malformed)?;
        Ok(Sender::new(SenderChannel::new(key, spending)))
    }

    fn admit(&self, c: &Candidate, channels: &mut ScannerChannels) -> bool {
        channels.open(&c.channel, c.spending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::{Deny, Fixed};
    use pqsa_channel::sap::offset_of;

    fn keys() -> (MetaAddress, Scanner) {
        let seed: Vec<u8> = (0u8..128).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect();
        let (meta, _, tracking) = scheme3::keygen(&seed).unwrap();
        let scanner = scheme3::bind(&tracking, &meta).unwrap();
        (meta, scanner)
    }

    /// The module's announcement and channel for randomness `seed`.
    fn ours(meta: &MetaAddress, seed: &[u8]) -> (Notification, Sender) {
        let (mut draft, s) = Hybrid.begin(meta, &mut (), &Deny(vec![]), &mut Fixed(seed.to_vec())).unwrap();
        let offset = offset_of(s.expose(PQ_STEALTH).unwrap()).unwrap();
        let point = pqsa_ec::add_points(&meta.spending, &pqsa_ec::public_point(&offset).unwrap()).unwrap();
        let side = Hybrid.sender_side(&mut draft).unwrap();
        assert!(Hybrid.sender_side(&mut draft).is_err(), "a second copy would repeat every counter");
        (Hybrid.finish(draft, &pqsa_ec::address_of(&point), &[], &[]).unwrap(), side)
    }

    #[test]
    fn announces_what_the_vendored_sender_announces() {
        let (meta, scanner) = keys();
        for i in 1u8..6 {
            let seed = [i; 64];
            let (opening, channel) = scheme3::open(&meta, &seed).unwrap();
            let (address, eph, metadata) = opening.to_bytes();
            let (n, side) = ours(&meta, &seed);
            assert_eq!(n, Notification { target: address.to_vec(), parts: vec![eph, metadata] });
            assert_eq!(side.record()[..], channel.to_bytes()[..], "the same channel");
            assert_eq!(Hybrid.candidates(&scanner, &(), &n).len(), 1);
        }
    }

    #[test]
    fn malformed_announcements_give_nothing() {
        let (meta, scanner) = keys();
        let (n, _) = ours(&meta, &[9; 64]);
        let changed = |f: &dyn Fn(&mut Notification)| {
            let mut c = n.clone();
            f(&mut c);
            Hybrid.candidates(&scanner, &(), &c).len()
        };
        assert_eq!(changed(&|_| {}), 1);
        assert_eq!(changed(&|c| c.target[0] ^= 1), 0);
        assert_eq!(changed(&|c| c.target.push(0)), 0);
        assert_eq!(changed(&|c| c.parts[0][40] ^= 1), 0);
        assert_eq!(changed(&|c| c.parts[0].truncate(1600)), 0);
        assert_eq!(changed(&|c| c.parts[1].clear()), 0);
        assert_eq!(changed(&|c| c.parts[1][0] ^= 1), 0);
        assert_eq!(changed(&|c| c.parts.truncate(1)), 0);
        assert_eq!(changed(&|c| c.parts.push(vec![])), 0);
    }

    #[test]
    fn refusals() {
        let (meta, _) = keys();
        let begin = |deny, random| Hybrid.begin(&meta, &mut (), &Deny(deny), &mut Fixed(random)).err();
        assert_eq!(begin(vec![], vec![1; 64]), None);
        assert_eq!(begin(vec![SUITE.to_vec()], vec![1; 64]), Some(Error::NoUsableKey));
        assert_eq!(begin(vec![], vec![1; 40]), Some(Error::Random));
        // Zero is no scalar: the module draws again.
        assert_eq!(begin(vec![], [vec![0; 32], vec![1; 64]].concat()), None);
        let (draft, _) = Hybrid.begin(&meta, &mut (), &Deny(vec![]), &mut Fixed(vec![1; 64])).unwrap();
        assert_eq!(Hybrid.finish(draft, &[1; 20], &[], b"note").err(), Some(Error::Malformed));
    }
}
