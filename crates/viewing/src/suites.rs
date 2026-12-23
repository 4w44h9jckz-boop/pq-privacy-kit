//! The agile KEM suites: the receiver lists viewing keys for several suites, the sender takes the
//! first one its guard allows, and the envelope `suite_id ‖ kem_ct ‖ view_tag ‖ sealed_note` names it.
//!
//! The same envelope travels in an ERC-5564 announcement for an account and in the pool's own event
//! for a note. Here it is always two byte strings, `suite_id ‖ kem_ct` and `view_tag ‖ sealed_note`,
//! and [`join`] and [`split`] change between the two forms.
use crate::PQSAP;
use pqkit_interfaces::{
    Bytes32, Error, Random, Secret,
    guard::{Component, Guard},
    viewing::{Note, Notification, Viewing},
};
use pqsa_ec::CompressedPoint;
use pqsap_wallet::{
    kem,
    sap::{Aead, Derive},
    spend::{self, Kdf, NoteAead, note_key},
    suites::by_id,
    wallet,
};
use zeroize::Zeroizing;

/// ERC-5564's `schemeId` for this envelope. Experimental and unassigned.
pub const SCHEME_ID: u64 = wallet::SCHEME_ID;

/// Row M's id in the spending list: the same address as `0x01`, claimed with a post-quantum key. The
/// vendored decoder does not know it, because its table is not extended yet.
pub const SPEND_CLAIMED: u8 = 0x03;

/// Row Z's id in the spending list (scheme666's `SPEND_ID_ROW_Z`). Its key is the 32-byte commitment `C`,
/// not a point. The vendored decoder skips it, as it skips any row it does not know.
pub const SPEND_ROW_Z: u8 = 0xf4;

/// The bytes of a sealed note beyond its plaintext.
pub const SEAL_BYTES: usize = 16;

/// Delivers by one of the receiver's suites, in the receiver's order.
#[derive(Debug, Clone, Copy, Default)]
pub struct Suites;

/// One viewing key of a list: the suite's id and the public key.
pub type ViewKey = (u8, Vec<u8>);

/// A viewing key pair for one suite.
#[derive(Clone)]
pub struct ScanKey {
    /// The suite.
    pub suite: u8,
    /// The secret key as the suite encodes it.
    pub secret: Zeroizing<Vec<u8>>,
}

/// A payment between its secret and its envelope.
pub struct Draft {
    /// `suite_id ‖ kem_ct`.
    head: Vec<u8>,
    ss: Zeroizing<Bytes32>,
}

/// A secret whose view tag matches.
pub struct Candidate(Secret);

impl AsRef<Secret> for Candidate {
    fn as_ref(&self) -> &Secret {
        &self.0
    }
}

/// What the sealed note is authenticated with: `suite_id ‖ kem_ct ‖ view_tag ‖ bind`.
fn associated(head: &[u8], tag: u8, bind: &[u8]) -> Vec<u8> {
    [head, &[tag], bind].concat()
}

fn tag(ss: &Bytes32) -> u8 {
    <Kdf as Derive<_, _>>::tag(ss)
}

impl Viewing for Suites {
    type Receiver = Vec<ViewKey>;
    type SendState = ();
    type Draft = Draft;
    type ScanKey = Vec<ScanKey>;
    type ScanState = ();
    type Candidate = Candidate;

    fn begin(
        &self,
        to: &Vec<ViewKey>,
        (): &mut (),
        guard: &dyn Guard,
        random: &mut dyn Random,
    ) -> Result<(Draft, Secret), Error> {
        let usable = to.iter().find_map(|(id, pk)| {
            let suite = by_id(*id).filter(|s| s.pk_valid(pk))?;
            guard.check(Component::Suite(&[*id])).ok().map(|()| (suite, pk))
        });
        let (suite, pk) = usable.ok_or(Error::NoUsableKey)?;
        let mut coins = Zeroizing::new([0; 32]);
        random.fill(coins.as_mut())?;
        let (raw, ct) = suite.kem_encaps(pk, &coins).ok_or(Error::NoUsableKey)?;
        let ss = kem::bind(suite.id(), &kem::digest(pk), &ct, &Zeroizing::new(raw));
        let draft = Draft { head: [&[suite.id()][..], &ct].concat(), ss: Zeroizing::new(ss) };
        Ok((draft, Secret::new(PQSAP, Zeroizing::new(ss))))
    }

    fn finish(&self, d: Draft, target: &[u8], bind: &[u8], note: &[u8]) -> Result<Notification, Error> {
        let tag = tag(&d.ss);
        let mut tail = vec![tag];
        if !note.is_empty() {
            tail.extend(NoteAead::enc(&note_key(&d.ss), &associated(&d.head, tag, bind), &note.to_vec()));
        }
        Ok(Notification { target: target.to_vec(), parts: vec![d.head, tail] })
    }

    fn candidates(&self, keys: &Vec<ScanKey>, (): &(), n: &Notification) -> Vec<Candidate> {
        let [head, tail] = &n.parts[..] else { return vec![] };
        let (Some((id, ct)), Some(seen)) = (head.split_first(), tail.first()) else { return vec![] };
        let Some(suite) = by_id(*id).filter(|s| s.ct_len() == ct.len()) else { return vec![] };
        keys.iter()
            .filter(|k| k.suite == *id)
            .filter_map(|k| suite.decaps_only(&k.secret, ct).map(Zeroizing::new))
            .filter(|ss| tag(ss) == *seen)
            .map(|ss| Candidate(Secret::new(PQSAP, ss)))
            .collect()
    }

    fn open(&self, c: &Candidate, n: &Notification, bind: &[u8]) -> Note {
        let ([head, tail], Ok(ss)) = (&n.parts[..], c.0.expose(PQSAP)) else { return Note::Invalid };
        let Some((tag, sealed)) = tail.split_first() else { return Note::Invalid };
        if sealed.is_empty() {
            return Note::Absent;
        }
        NoteAead::dec(&note_key(ss), &associated(head, *tag, bind), &sealed.to_vec())
            .map_or(Note::Invalid, Note::Opened)
    }

    fn confirm(&self, (): &mut (), _: &Candidate) {}
}

/// The envelope as one byte string.
#[must_use]
pub fn join(n: &Notification) -> Vec<u8> {
    n.parts.concat()
}

/// The two parts of an envelope. [`None`] for a suite this build does not know, since only the suite
/// says where the ciphertext ends.
#[must_use]
pub fn split(envelope: &[u8]) -> Option<Vec<Vec<u8>>> {
    let head = 1 + by_id(*envelope.first()?)?.ct_len();
    (envelope.len() > head).then(|| vec![envelope[..head].to_vec(), envelope[head..].to_vec()])
}

/// The length of an envelope under suite `id` whose note has `note` bytes.
#[must_use]
pub fn envelope_len(id: u8, note: usize) -> Option<usize> {
    Some(1 + by_id(id)?.ct_len() + 1 + if note == 0 { 0 } else { note + SEAL_BYTES })
}

/// What a receiver publishes for accounts: spending keys and viewing keys, each most preferred first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaAddress {
    /// Row Z's commitment `C`, listed before every other row when there is one.
    pub row_z: Option<Bytes32>,
    /// Spending rows with their secp256k1 keys.
    pub spends: Vec<(u8, CompressedPoint)>,
    /// Suites with their viewing keys.
    pub suites: Vec<ViewKey>,
}

impl MetaAddress {
    /// The entry's bytes, by the vendored encoder: version 1 for spending row `0x01` alone, else
    /// version 2. Row Z's entry, `0xf4 ‖ 0x0020 ‖ C`, goes first in the spending list.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if a list is empty or has more than 255 entries.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let fits = |n: usize| (1..=255).contains(&n);
        if !fits(self.spends.len() + usize::from(self.row_z.is_some())) || !fits(self.suites.len()) {
            return Err(Error::Malformed);
        }
        let point = |p: &CompressedPoint| {
            k256::PublicKey::from_sec1_bytes(p.as_bytes()).map(|k| k.to_projective()).map_err(|_| Error::Malformed)
        };
        let spends = self.spends.iter().map(|(id, p)| Ok((*id, point(p)?))).collect::<Result<_, Error>>()?;
        let mut v = wallet::MetaAddress { spends, suites: self.suites.clone() }.to_bytes();
        if let Some(c) = &self.row_z {
            if v[0] == wallet::META_V1 {
                // Version 2 for the one entry: its id and length before the key.
                let len = (spend::SPEND_PK_LEN as u16).to_be_bytes();
                v.splice(0..1, [wallet::META_V2, 1, spend::SPEND_EOA, len[0], len[1]]);
            }
            v[1] += 1;
            v.splice(2..2, [&[SPEND_ROW_Z, 0, 32][..], c].concat());
        }
        Ok(v)
    }

    /// Reads an entry. The vendored decoder applies its rules to the whole entry, and then this one
    /// reads the spending list again for [`SPEND_CLAIMED`] and [`SPEND_ROW_Z`], which the vendored one
    /// skips.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] as the vendored decoder refuses, for a `0x03` key that is not a point, or a
    /// Row Z key that is not 32 bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let suites = wallet::MetaAddress::decode(b).map_err(|_| Error::Malformed)?.meta.suites;
        let point = |b: &[u8]| pqsa_ec::decode_point(b).map_err(|_| Error::Malformed);
        let mut row_z = None;
        let spends = if b[0] == wallet::META_V1 {
            vec![(spend::SPEND_EOA, point(&b[1..34])?)]
        } else {
            let (mut out, mut rest) = (vec![], &b[2..]);
            for _ in 0..b[1] {
                // The vendored decoder has already walked these lengths.
                let (id, len) = (rest[0], usize::from(u16::from_be_bytes([rest[1], rest[2]])));
                let (key, after) = rest[3..].split_at(len);
                if spend::SPEND_SCHEMES.contains(&id) || id == SPEND_CLAIMED {
                    out.push((id, point(key)?));
                } else if id == SPEND_ROW_Z {
                    row_z = Some(key.try_into().map_err(|_| Error::Malformed)?);
                }
                rest = after;
            }
            out
        };
        Ok(Self { row_z, spends, suites })
    }

    /// The key for spending row `row`, if it is listed.
    #[must_use]
    pub fn spending(&self, row: u8) -> Option<CompressedPoint> {
        self.spends.iter().find(|(id, _)| *id == row).map(|(_, k)| *k)
    }
}

/// The 31-byte registry entry that commits to `meta`, which then travels off chain.
#[must_use]
pub fn commitment(meta: &[u8]) -> [u8; wallet::COMMITMENT_LEN] {
    wallet::commitment(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test::{Deny, Fixed};
    use pqkit_interfaces::Family;
    use pqsap_wallet::{suite::Envelope, wallet::Receiver};
    use spend::SPEND_EOA;

    const SEED: [u8; 32] = [9; 32];

    fn receiver() -> (Receiver, Vec<ViewKey>, Vec<ScanKey>) {
        let r = Receiver::from_seed(&SEED, &[0x01, 0x03]);
        let pks = r.keys.iter().map(|k| (k.id, k.pk.clone())).collect();
        let sks = r.keys.iter().map(|k| ScanKey { suite: k.id, secret: Zeroizing::new(k.sk.clone()) }).collect();
        (r, pks, sks)
    }

    #[test]
    fn seals_what_the_vendored_wallet_seals() {
        let (r, pks, sks) = receiver();
        for (i, (id, pk)) in pks.iter().enumerate() {
            let coins = [i as u8 + 1; 32];
            // The vendored sender binds the note to the stealth address, which is the target here.
            let (address, env) = by_id(*id).unwrap().send(pk, &r.spend_pub(), b"a note", &coins).unwrap();
            let one = vec![(*id, pk.clone())];
            let (d, s) = Suites.begin(&one, &mut (), &Deny(vec![]), &mut Fixed(coins.to_vec())).unwrap();
            let n = Suites.finish(d, &address, &address, b"a note").unwrap();
            assert_eq!(join(&n), env.to_bytes());
            assert_eq!(n.parts, vec![env.ephemeral_pub_key(), env.metadata()]);
            assert_eq!(split(&join(&n)).unwrap(), n.parts);
            assert_eq!(envelope_len(*id, 6), Some(join(&n).len()));

            let found = Suites.candidates(&sks, &(), &n);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].as_ref().expose(PQSAP), s.expose(PQSAP));
            assert_eq!(Suites.open(&found[0], &n, &address), Note::Opened(b"a note".to_vec()));
            assert_eq!(Suites.open(&found[0], &n, &[0; 20]), Note::Invalid, "bound to the address");
            // And the vendored wallet reads what this module wrote.
            let read = Envelope::from_announcement(pqsap_wallet::suites::SUITES, &n.parts[0], &n.parts[1]).unwrap();
            let got = by_id(*id).unwrap().scan(&r.keys[i].sk, &r.spend_pub(), &address, &read).unwrap();
            assert_eq!(got.note.bytes(), b"a note");
        }
    }

    #[test]
    fn takes_the_first_suite_that_is_allowed_and_known() {
        let (_, pks, _) = receiver();
        let begin = |keys: &Vec<ViewKey>, deny: Vec<Vec<u8>>| {
            Suites.begin(keys, &mut (), &Deny(deny), &mut Fixed(vec![1; 32])).map(|(d, _)| d.head[0])
        };
        assert_eq!(begin(&pks, vec![]), Ok(0x01));
        assert_eq!(begin(&pks, vec![vec![0x01]]), Ok(0x03));
        assert_eq!(begin(&pks, vec![vec![0x01], vec![0x03]]), Err(Error::NoUsableKey));
        let unknown = [vec![(0x77, vec![1; 9])], pks.clone()].concat();
        assert_eq!(begin(&unknown, vec![]), Ok(0x01));
        let short = [vec![(0x03, vec![1; 9])], pks].concat();
        assert_eq!(begin(&short, vec![]), Ok(0x01));
    }

    #[test]
    fn an_empty_note_is_absent_and_a_broken_one_is_reported() {
        let (_, pks, sks) = receiver();
        let make = |note: &[u8]| {
            let (d, _) = Suites.begin(&pks, &mut (), &Deny(vec![]), &mut Fixed(vec![1; 32])).unwrap();
            Suites.finish(d, &[1; 20], &[1; 20], note).unwrap()
        };
        let open = |n: &Notification| Suites.open(&Suites.candidates(&sks, &(), n)[0], n, &[1; 20]);
        let mut n = make(b"");
        assert_eq!((n.parts[1].len(), open(&n)), (1, Note::Absent));
        n.parts[1].push(0);
        assert_eq!(open(&n), Note::Invalid);
        n = make(b"x");
        *n.parts[1].last_mut().unwrap() ^= 1;
        assert_eq!(open(&n), Note::Invalid);
        // An altered ciphertext gives another secret, and the tag then differs in 255 of 256 cases.
        n.parts[1].clear();
        assert!(Suites.candidates(&sks, &(), &n).is_empty());
        n.parts[0].pop();
        assert!(Suites.candidates(&sks, &(), &n).is_empty());
        assert!(split(&[0x01; 50]).is_none() && split(&[]).is_none() && split(&[0x77; 5000]).is_none());
    }

    #[test]
    fn meta_addresses() {
        let (r, suites, _) = receiver();
        let key = pqsa_ec::decode_point(&r.meta_address().to_bytes()[1..34]).unwrap();
        // One spending key under 0x01 is version 1, byte for byte the vendored entry.
        let v1 = MetaAddress { row_z: None, spends: vec![(SPEND_EOA, key)], suites: suites.clone() };
        assert_eq!(v1.to_bytes().unwrap(), r.meta_address().to_bytes());
        // Both rows. A decoder without 0x03 still finds 0x01.
        let both =
            MetaAddress { row_z: None, spends: vec![(SPEND_CLAIMED, key), (SPEND_EOA, key)], suites: suites.clone() };
        let bytes = both.to_bytes().unwrap();
        for (meta, bytes) in [(&v1, v1.to_bytes().unwrap()), (&both, bytes.clone())] {
            assert_eq!(MetaAddress::from_bytes(&bytes).unwrap(), *meta);
            assert_eq!(wallet::MetaAddress::from_bytes(&bytes).unwrap(), r.meta_address());
            for cut in [0, 1, 2, 20, bytes.len() - 1] {
                assert!(MetaAddress::from_bytes(&bytes[..cut]).is_err());
            }
        }
        assert_eq!((both.spending(3), both.spending(1), both.spending(2)), (Some(key), Some(key), None));
        let mut bad = bytes;
        bad[5] = 0x07; // the 0x03 key is no point
        assert!(MetaAddress::from_bytes(&bad).is_err());
        assert_eq!(MetaAddress { row_z: None, spends: vec![], suites: vec![] }.to_bytes(), Err(Error::Malformed));
        assert_eq!(commitment(&v1.to_bytes().unwrap()), r.commitment());

        // Row Z goes first. The vendored decoder skips it and reads the rest as before.
        for spends in [vec![], vec![(SPEND_EOA, key)], vec![(SPEND_CLAIMED, key), (SPEND_EOA, key)]] {
            let z = MetaAddress { row_z: Some([0xc7; 32]), spends: spends.clone(), suites: suites.clone() };
            let bytes = z.to_bytes().unwrap();
            assert_eq!(&bytes[..5], &[wallet::META_V2, 1 + spends.len() as u8, SPEND_ROW_Z, 0, 32]);
            assert_eq!(MetaAddress::from_bytes(&bytes).unwrap(), z);
            let vendored = wallet::MetaAddress::decode(&bytes).unwrap();
            assert_eq!(vendored.skipped_spends.first(), Some(&SPEND_ROW_Z));
            if spends.len() == 1 {
                assert_eq!(vendored.meta, r.meta_address(), "the one 0x01 entry, now in version 2");
            }
            let mut short = bytes.clone();
            short[4] = 31; // a 31-byte Row Z key
            short.remove(5);
            assert!(MetaAddress::from_bytes(&short).is_err());
        }
    }

    /// The two families never give the same secret, and rows ask for theirs.
    #[test]
    fn family() {
        let (_, pks, _) = receiver();
        let (_, s) = Suites.begin(&pks, &mut (), &Deny(vec![]), &mut Fixed(vec![1; 32])).unwrap();
        assert_eq!(s.expose(Family("pq-stealth/v1")), Err(Error::WrongFamily));
    }
}
