//! Wallet state over the suite registry, following erc/erc-agile-kem-suites.md: a
//! receiver's keys and its registry entry (a meta address listing spending schemes
//! and suites, each in preference order, sections 4 and 10.5), the sender's choice and
//! its cached entries (sections 5 and 10.5), scanning (sections 7 and 10.7), and deny
//! lists, canaries and flagged implementations (sections 8 and 9). Nothing here names a
//! suite. Section numbers are the draft's from `362d162`, where it split into a core
//! (sections 1 to 9) and an ERC-5564 profile (section 10).

use crate::spend::{one_time_address, scalar_from_seed, Address, RESERVED_SPEND, SPEND_EOA, SPEND_PK_LEN, SPEND_SCHEMES};
use crate::suite::{spend_pub, DynSuite, Envelope, Note};
use crate::suites::{by_id, SUITES};
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar};
use std::collections::{BTreeMap, BTreeSet};

/// The ERC-5564 / ERC-6538 scheme id this demonstration uses for agile
/// envelopes. Experimental and unassigned.
pub const SCHEME_ID: u64 = 0x5051_4147; // "PQAG"

/// The registry entry's format versions (ERC section 10.5): version 1 lists one
/// spending key, for spending scheme `0x01`; version 2 lists spending schemes;
/// version 3 is a commitment to a version 1 or 2 meta-address delivered off chain
/// (section 4.1).
pub const META_V1: u8 = 0x01;
pub const META_V2: u8 = 0x02;
pub const META_V3: u8 = 0x03;

/// A version 3 entry's length: the version byte and 30 bytes of hash, so that
/// ERC-6538's `bytes` entry fits one storage slot with its length.
pub const COMMITMENT_LEN: usize = 31;

/// The commitment's domain label (ERC section 10.5).
pub const COMMITMENT_LABEL: &[u8] = b"pqsap/meta/v1";

/// `0x03 || SHA3-256("pqsap/meta/v1" || meta)[0..30]`: the version 3 commitment to the
/// encoded meta-address `meta` (ERC section 10.5).
pub fn commitment(meta: &[u8]) -> [u8; COMMITMENT_LEN] {
    use sha3::{Digest, Sha3_256};
    let h = Sha3_256::new().chain_update(COMMITMENT_LABEL).chain_update(meta).finalize();
    let mut c = [0u8; COMMITMENT_LEN];
    c[0] = META_V3;
    c[1..].copy_from_slice(&h[..COMMITMENT_LEN - 1]);
    c
}

/// Parses a meta-address delivered off chain in ERC-5564's text form,
/// `st:<shortName>:0x<meta hex>` (ERC sections 4.1 and 10.5).
pub fn parse_st(text: &str) -> Option<Vec<u8>> {
    let rest = text.trim().strip_prefix("st:")?;
    let (short, hex) = rest.split_once(':')?;
    if short.is_empty() || short.contains(':') {
        return None;
    }
    hex::decode(hex.strip_prefix("0x")?).ok()
}

/// The text form of `meta` for the chain `short_name`.
pub fn to_st(short_name: &str, meta: &[u8]) -> String {
    format!("st:{short_name}:0x{}", hex::encode(meta))
}

/// Suite ids no meta-address may list (ERC section 2).
pub const RESERVED_SUITES: [u8; 2] = [0x00, 0xff];

/// The id the ERC holds for its candidate suite (section 2.1, at `0bccfa2`). It is not
/// assigned, so a decoder that does not implement the candidate skips it as an unknown
/// suite. This wallet implements it only with the `candidate` feature, for experiments
/// on local chains; a default build skips it.
pub const CANDIDATE_SUITE: u8 = 0x02;

/// Whether a meta-address may not list `id`: only `0x00` and `0xff` (section 2).
pub fn reserved_suite(id: u8) -> bool {
    RESERVED_SUITES.contains(&id)
}

/// A registry entry: the spending schemes with their keys, and the viewing keys,
/// each list in preference order.
#[derive(Clone, Debug, PartialEq)]
pub struct MetaAddress {
    /// `(spend_id, spend_pk)`. A version 1 entry is `[(0x01, spending_pk)]`.
    pub spends: Vec<(u8, ProjectivePoint)>,
    pub suites: Vec<(u8, Vec<u8>)>,
}

/// Why a meta-address does not decode (ERC sections 4 and 10.5, and the errors of
/// sections 7.1 and 10.7).
#[derive(Clone, Debug, PartialEq)]
pub enum MetaError {
    /// An empty entry: the receiver is not registered (or left the scheme).
    Empty,
    Version(u8),
    Truncated,
    /// A spending key that is not a valid compressed point.
    SpendKey,
    /// Version 2 with `spend_count` 0.
    NoSpendEntries,
    ReservedSpend(u8),
    DuplicateSpend(u8),
    /// A spending scheme this decoder knows, with a `spend_pk` of another length.
    SpendKeyLength { spend: u8, got: usize, want: usize },
    NoEntries,
    Reserved(u8),
    Duplicate(u8),
    /// A suite this decoder knows, with a `view_pk` of another length.
    KeyLength { suite: u8, got: usize, want: usize },
    Trailing(usize),
    /// A `meta` that is itself version 3: a commitment is not a meta-address.
    IsCommitment,
    /// A version 3 entry of a length other than 31 bytes.
    CommitmentLength(usize),
}

/// A registry entry under `SCHEME_ID`: a meta-address, or a version 3 commitment to one.
#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    Meta(Decoded),
    Commitment([u8; COMMITMENT_LEN]),
}

impl Entry {
    /// Decodes a registry entry (ERC section 10.5): a version 3 value must be 31 bytes;
    /// anything else decodes as a meta-address.
    pub fn decode(b: &[u8]) -> Result<Entry, MetaError> {
        match b.first() {
            Some(&META_V3) => b.try_into().map(Entry::Commitment).map_err(|_| MetaError::CommitmentLength(b.len())),
            _ => MetaAddress::decode(b).map(Entry::Meta),
        }
    }
}

/// Why a sender does not use a meta-address delivered off chain (ERC section 4.1).
#[derive(Clone, Debug, PartialEq)]
pub enum DeliveryError {
    /// The sender holds no entry for the receiver, or payments to it are paused.
    NoTrustedEntry,
    /// The trusted entry is a meta-address, not a commitment.
    NotACommitment,
    /// The trusted entry does not decode, such as a version 3 value of the wrong length.
    Entry(MetaError),
    /// The delivered `meta`'s commitment differs from the registered one.
    Mismatch,
    /// The delivered `meta` matches but does not decode.
    Decode(MetaError),
}

/// A decoded meta-address, and the suite ids and spending scheme ids it skipped
/// because this decoder does not know them.
#[derive(Clone, Debug, PartialEq)]
pub struct Decoded {
    pub meta: MetaAddress,
    pub skipped: Vec<u8>,
    pub skipped_spends: Vec<u8>,
}

fn compressed(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_encoded_point(true).as_bytes().to_vec()
}

/// A compressed secp256k1 point, or `MetaError::SpendKey`.
fn spend_point(b: &[u8]) -> Result<ProjectivePoint, MetaError> {
    if b.len() != SPEND_PK_LEN || (b[0] != 0x02 && b[0] != 0x03) {
        return Err(MetaError::SpendKey);
    }
    let ep = EncodedPoint::from_bytes(b).map_err(|_| MetaError::SpendKey)?;
    Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&ep)).map(Into::into).ok_or(MetaError::SpendKey)
}

/// `id (1) || u16be(len) || bytes`, or `Truncated`.
fn take_entry<'a>(rest: &mut &'a [u8]) -> Result<(u8, &'a [u8]), MetaError> {
    if rest.len() < 3 {
        return Err(MetaError::Truncated);
    }
    let id = rest[0];
    let len = u16::from_be_bytes([rest[1], rest[2]]) as usize;
    if rest.len() < 3 + len {
        return Err(MetaError::Truncated);
    }
    let body = &rest[3..3 + len];
    *rest = &rest[3 + len..];
    Ok((id, body))
}

impl MetaAddress {
    /// A version 1 entry: one spending key, for spending scheme `0x01`.
    pub fn v1(spend: ProjectivePoint, suites: Vec<(u8, Vec<u8>)>) -> Self {
        Self { spends: vec![(SPEND_EOA, spend)], suites }
    }

    /// Version 1 when the entry lists spending scheme `0x01` alone, which is what
    /// version 1 means, and version 2 otherwise:
    /// `0x01 || spending_pk (33) || n (1) || n x (id (1) || len (2) || view_pk)` or
    /// `0x02 || m (1) || m x (spend_id (1) || len (2) || spend_pk) || n (1) || ...`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = match self.spends.as_slice() {
            [(SPEND_EOA, k)] => [vec![META_V1], compressed(k)].concat(),
            spends => {
                let mut v = vec![META_V2, spends.len() as u8];
                for (id, k) in spends {
                    v.push(*id);
                    v.extend_from_slice(&(SPEND_PK_LEN as u16).to_be_bytes());
                    v.extend_from_slice(&compressed(k));
                }
                v
            }
        };
        v.push(self.suites.len() as u8);
        for (id, pk) in &self.suites {
            v.push(*id);
            v.extend_from_slice(&(pk.len() as u16).to_be_bytes());
            v.extend_from_slice(pk);
        }
        v
    }

    /// Decodes as ERC sections 4 and 10.5 require: the version; for version 1 a valid
    /// compressed spending key; for version 2 at least one spending entry, distinct
    /// and unreserved `spend_id`s, and for every known scheme a `spend_pk` of the
    /// table's length that is a valid point; then at least one KEM entry, distinct and
    /// unreserved suite ids, the table's `view_pk` length for every known suite, and
    /// no trailing bytes. An entry whose suite or spending scheme this decoder does
    /// not know is skipped, not an error.
    pub fn decode(b: &[u8]) -> Result<Decoded, MetaError> {
        let (&version, mut rest) = b.split_first().ok_or(MetaError::Empty)?;
        let (mut spends, mut skipped_spends) = (Vec::new(), Vec::new());
        match version {
            META_V1 => {
                if rest.len() < SPEND_PK_LEN + 1 {
                    return Err(MetaError::Truncated);
                }
                spends.push((SPEND_EOA, spend_point(&rest[..SPEND_PK_LEN])?));
                rest = &rest[SPEND_PK_LEN..];
            }
            META_V2 => {
                let (&m, r) = rest.split_first().ok_or(MetaError::Truncated)?;
                rest = r;
                if m == 0 {
                    return Err(MetaError::NoSpendEntries);
                }
                let mut seen = BTreeSet::new();
                for _ in 0..m {
                    let (id, pk) = take_entry(&mut rest)?;
                    if RESERVED_SPEND.contains(&id) {
                        return Err(MetaError::ReservedSpend(id));
                    }
                    if !seen.insert(id) {
                        return Err(MetaError::DuplicateSpend(id));
                    }
                    if SPEND_SCHEMES.contains(&id) {
                        if pk.len() != SPEND_PK_LEN {
                            return Err(MetaError::SpendKeyLength { spend: id, got: pk.len(), want: SPEND_PK_LEN });
                        }
                        spends.push((id, spend_point(pk)?));
                    } else {
                        skipped_spends.push(id);
                    }
                }
            }
            META_V3 => return Err(MetaError::IsCommitment),
            v => return Err(MetaError::Version(v)),
        }
        let (&count, r) = rest.split_first().ok_or(MetaError::Truncated)?;
        rest = r;
        if count == 0 {
            return Err(MetaError::NoEntries);
        }
        let (mut suites, mut skipped, mut seen) = (Vec::new(), Vec::new(), BTreeSet::new());
        for _ in 0..count {
            let (id, pk) = take_entry(&mut rest)?;
            if reserved_suite(id) {
                return Err(MetaError::Reserved(id));
            }
            if !seen.insert(id) {
                return Err(MetaError::Duplicate(id));
            }
            match by_id(id) {
                Some(s) if pk.len() != s.pk_len() => return Err(MetaError::KeyLength { suite: id, got: pk.len(), want: s.pk_len() }),
                Some(_) => suites.push((id, pk.to_vec())),
                None => skipped.push(id),
            }
        }
        if !rest.is_empty() {
            return Err(MetaError::Trailing(rest.len()));
        }
        Ok(Decoded { meta: MetaAddress { spends, suites }, skipped, skipped_spends })
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        Self::decode(b).ok().map(|d| d.meta)
    }
}

/// A viewing key pair for one suite.
#[derive(Clone)]
pub struct SuiteKeys {
    pub id: u8,
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
}

/// A receiver: every spending key and viewing key it has listed (kept for scanning
/// old payments; for a suite with several viewing keys, the first is the newest and
/// the one advertised), and the spending schemes and suites it lists now, in order.
#[derive(Clone)]
pub struct Receiver {
    /// `(spend_id, spending_sk)` for every spending scheme it has listed (section 10.7).
    pub spends: Vec<(u8, Scalar)>,
    /// The spending schemes it lists, in order.
    pub spend_advertised: Vec<u8>,
    pub keys: Vec<SuiteKeys>,
    pub advertised: Vec<u8>,
}

impl Receiver {
    /// Keys from a seed, one viewing key pair per listed suite, each from its own
    /// pseudorandom output, independent of the spending key (ERC sections 4 and 10.5). It lists
    /// spending scheme `0x01` alone, so its entry is a version 1 meta-address.
    pub fn from_seed(seed: &[u8; 32], suite_ids: &[u8]) -> Self {
        let spend_sk = scalar_from_seed(&crate::kem::sub_seed(seed, b"wallet/spend"));
        let keys = suite_ids
            .iter()
            .map(|&id| {
                let s = by_id(id).expect("known suite");
                let (pk, sk) = s.keygen(&crate::kem::sub_seed(seed, &[b"wallet/view/".as_slice(), &[id]].concat()));
                SuiteKeys { id, pk, sk }
            })
            .collect();
        Self { spends: vec![(SPEND_EOA, spend_sk)], spend_advertised: vec![SPEND_EOA], keys, advertised: suite_ids.to_vec() }
    }
    /// The same receiver listing the spending schemes `ids`, in order. A scheme it has
    /// not listed before carries the same spending key as its first one, which the
    /// ERC allows for `0x01` and `0x02`.
    pub fn listing_spends(mut self, ids: &[u8]) -> Self {
        for id in ids {
            if !self.spends.iter().any(|(x, _)| x == id) {
                let k = self.spends[0].1;
                self.spends.push((*id, k));
            }
        }
        self.spend_advertised = ids.to_vec();
        self
    }
    /// The spending key of its first spending scheme.
    pub fn spend_sk(&self) -> Scalar {
        self.spends[0].1
    }
    pub fn spend_pub(&self) -> ProjectivePoint {
        spend_pub(&self.spend_sk())
    }
    pub fn meta_address(&self) -> MetaAddress {
        let spends = self
            .spend_advertised
            .iter()
            .map(|id| (*id, spend_pub(&self.spends.iter().find(|(x, _)| x == id).unwrap().1)))
            .collect();
        let suites = self
            .advertised
            .iter()
            .map(|id| (*id, self.keys.iter().find(|k| k.id == *id).unwrap().pk.clone()))
            .collect();
        MetaAddress { spends, suites }
    }
    /// Stops advertising a suite. Its secret key is kept, so old payments are
    /// still found.
    /// The version 3 commitment to this receiver's meta-address (section 10.5).
    pub fn commitment(&self) -> [u8; COMMITMENT_LEN] {
        commitment(&self.meta_address().to_bytes())
    }

    pub fn retire(&mut self, id: u8) {
        self.advertised.retain(|x| *x != id);
    }
}

/// A payment the receiver found.
#[derive(Clone, Debug)]
pub struct Payment {
    pub suite: u8,
    /// The spending scheme whose one-time address was paid (ERC section 10.2).
    pub spend: u8,
    pub stealth: Address,
    /// The sealed note: opened, absent, or invalid (the payment is reported anyway).
    pub note: Note,
    pub stealth_sk: Scalar,
    /// Found under a suite on the deny list: its privacy is gone, treat it as public.
    pub exposed: bool,
}

#[derive(Debug, PartialEq)]
pub enum PayError {
    /// No suite in the receiver's list is known to this wallet, allowed, and has a
    /// key that passes its checks.
    NoAcceptableSuite,
    /// No spending scheme in the receiver's list is implemented here and not denied.
    NoAcceptableSpendingScheme,
    BadKey(u8),
}

/// What a sender did with a registry entry it read (ERC section 5).
#[derive(Debug, PartialEq)]
pub enum EntryUpdate {
    Accepted,
    /// The registry shows the entry the sender trusts.
    Unchanged,
    /// After a signature-break notice, the registry shows a change the sender cannot
    /// authenticate (a removal, a reordering or a new key alike): the sender keeps the
    /// entry it trusted and pauses payments to this receiver.
    Paused(&'static str),
}

/// A wallet's state as sender, receiver and watcher.
#[derive(Clone, Default)]
pub struct Wallet {
    /// Suites this wallet will not encapsulate to (section 8).
    pub deny: BTreeSet<u8>,
    /// Spending schemes this wallet will not pay under (section 8).
    pub deny_spend: BTreeSet<u8>,
    pub receiver: Option<Receiver>,
    /// Per suite, the canary posters this wallet trusts not to have all kept their
    /// secrets; the suite is denied once every one of them has a claimed canary.
    pub canary_posters: BTreeMap<u8, BTreeSet<Address>>,
    /// Claimed canaries seen, by suite and poster.
    pub canary_claims: BTreeMap<u8, BTreeSet<Address>>,
    /// Suites whose implementation is in doubt (section 9): not decapsulated.
    pub flagged: BTreeSet<u8>,
    /// Announcements under flagged suites, kept for a fixed implementation.
    pub deferred: Vec<(Address, Vec<u8>, Vec<u8>)>,
    /// Registry entries as last trusted, by registrant (section 5).
    pub cached_entries: BTreeMap<Address, Vec<u8>>,
    /// Receivers whose payments are paused: the registry shows a change to their entry
    /// that the sender cannot authenticate (section 5).
    pub paused: BTreeSet<Address>,
    /// Meta-addresses delivered off chain, by registrant, for entries that are version 3
    /// commitments (section 4.1). One is used only while it matches the trusted entry.
    pub delivered: BTreeMap<Address, Vec<u8>>,
    /// Set on a trusted notice that ECDSA, which authorizes ordinary entries, is broken.
    pub ecdsa_broken: bool,
    /// Registrants whose authorization the wallet knows survives that break.
    pub authorization_survives: BTreeSet<Address>,
}

impl Wallet {
    pub fn suites(&self) -> &'static [&'static dyn DynSuite] {
        SUITES
    }

    /// The suite a sender uses for `meta`: the first in the receiver's order that
    /// this wallet knows, has not denied, and whose key passes the suite's checks.
    pub fn choose<'m>(&self, meta: &'m MetaAddress) -> Option<(&'static dyn DynSuite, &'m [u8])> {
        meta.suites
            .iter()
            .filter(|(id, _)| !self.deny.contains(id))
            .find_map(|(id, pk)| by_id(*id).filter(|s| s.pk_valid(pk)).map(|s| (s, pk.as_slice())))
    }

    /// The spending scheme a sender pays `meta` under: the first in the receiver's
    /// order that this wallet implements and has not denied (section 10.5), with its key.
    pub fn choose_spend(&self, meta: &MetaAddress) -> Option<(u8, ProjectivePoint)> {
        meta.spends.iter().copied().find(|(id, _)| SPEND_SCHEMES.contains(id) && !self.deny_spend.contains(id))
    }

    /// Pays `meta`: the chosen spending scheme's one-time address and the envelope
    /// to announce. With no acceptable suite or spending scheme, it does not pay.
    pub fn pay(&self, meta: &MetaAddress, note: &[u8]) -> Result<(Address, Envelope), PayError> {
        let (s, pk) = self.choose(meta).ok_or(PayError::NoAcceptableSuite)?;
        let (spend_id, spend) = self.choose_spend(meta).ok_or(PayError::NoAcceptableSpendingScheme)?;
        s.send_under(pk, spend_id, &spend, note, &rand::random()).ok_or(PayError::BadKey(s.id()))
    }

    /// Takes a registry entry read for `registrant`, under the rules of section 5,
    /// and returns what the wallet did with it. After a signature-break notice, any
    /// change the wallet cannot authenticate pauses payments to the receiver,
    /// removals included, since a forged removal can single one receiver out by the
    /// suite it forces; the trusted entry is kept.
    pub fn update_entry(&mut self, registrant: &Address, fresh: &[u8]) -> EntryUpdate {
        let trusted = self.cached_entries.get(registrant);
        if trusted.map(|c| c.as_slice()) == Some(fresh) {
            self.paused.remove(registrant);
            return EntryUpdate::Unchanged;
        }
        if self.ecdsa_broken && !self.authorization_survives.contains(registrant) {
            self.paused.insert(*registrant);
            return EntryUpdate::Paused(if trusted.is_none() {
                "no entry was trusted before the signature-break notice"
            } else {
                "the registry shows a change that cannot be authenticated after the signature-break notice"
            });
        }
        self.paused.remove(registrant);
        self.cached_entries.insert(*registrant, fresh.to_vec());
        EntryUpdate::Accepted
    }

    /// The entry the wallet pays `registrant` under: the trusted one, if it decodes
    /// and payments to this receiver are not paused. For a version 3 entry, the
    /// meta-address delivered off chain, only if its commitment equals the trusted
    /// entry: once the registered commitment changes, a `meta` matching the old one
    /// is not used (section 4.1).
    pub fn entry(&self, registrant: &Address) -> Option<MetaAddress> {
        if self.paused.contains(registrant) {
            return None;
        }
        match Entry::decode(self.cached_entries.get(registrant)?).ok()? {
            Entry::Meta(d) => Some(d.meta),
            Entry::Commitment(c) => {
                let meta = self.delivered.get(registrant).filter(|m| commitment(m) == c)?;
                MetaAddress::from_bytes(meta)
            }
        }
    }

    /// Takes a meta-address delivered off chain for `registrant` (section 4.1): it is
    /// kept only if its commitment equals the trusted version 3 entry and it decodes.
    pub fn deliver(&mut self, registrant: &Address, meta: &[u8]) -> Result<(), DeliveryError> {
        if self.paused.contains(registrant) {
            return Err(DeliveryError::NoTrustedEntry);
        }
        let trusted = self.cached_entries.get(registrant).ok_or(DeliveryError::NoTrustedEntry)?;
        let c = match Entry::decode(trusted) {
            Ok(Entry::Commitment(c)) => c,
            Ok(Entry::Meta(_)) => return Err(DeliveryError::NotACommitment),
            Err(e) => return Err(DeliveryError::Entry(e)),
        };
        if commitment(meta) != c {
            return Err(DeliveryError::Mismatch);
        }
        MetaAddress::decode(meta).map_err(DeliveryError::Decode)?;
        self.delivered.insert(*registrant, meta.to_vec());
        Ok(())
    }

    /// Scans one announcement (`ephemeralPubKey`, `metadata`, stealth address). A
    /// suite whose implementation is flagged is not decapsulated.
    pub fn scan(&self, stealth: &Address, eph: &[u8], meta: &[u8]) -> Option<Payment> {
        let r = self.receiver.as_ref()?;
        let env = Envelope::from_announcement(SUITES, eph, meta)?;
        if self.flagged.contains(&env.suite) {
            return None;
        }
        let s = by_id(env.suite)?;
        // One address per spending scheme the receiver has listed, each with its key.
        let spends: Vec<(u8, ProjectivePoint)> = r.spends.iter().map(|(id, sk)| (*id, spend_pub(sk))).collect();
        // Every viewing key the receiver holds for this suite (newest first).
        let (i, got) = r.keys.iter().filter(|k| k.id == env.suite).find_map(|k| s.scan_under(&k.sk, &spends, stealth, &env))?;
        // The recipient's key, checked against the matched address under the matched
        // spending scheme (section 10.7).
        let (spend, spend_sk) = r.spends[i];
        let stealth_sk = spend_sk + got.tweak;
        if one_time_address(spend, &(ProjectivePoint::GENERATOR * stealth_sk)) != Some(*stealth) {
            return None;
        }
        Some(Payment { suite: env.suite, spend, stealth: *stealth, note: got.note, stealth_sk, exposed: self.deny.contains(&env.suite) })
    }

    /// `scan`, keeping announcements under flagged suites for later instead of
    /// decapsulating them (section 9).
    pub fn scan_or_keep(&mut self, stealth: &Address, eph: &[u8], meta: &[u8]) -> Option<Payment> {
        if eph.first().is_some_and(|id| self.flagged.contains(id)) {
            self.deferred.push((*stealth, eph.to_vec(), meta.to_vec()));
            return None;
        }
        self.scan(stealth, eph, meta)
    }

    /// An implementation of `suite` is in doubt: deny the suite and stop
    /// decapsulating it (section 9).
    pub fn flag_implementation(&mut self, suite: u8) {
        self.flagged.insert(suite);
        self.deny.insert(suite);
    }

    /// A fixed implementation of `suite` ships: scan what was kept for it.
    pub fn implementation_fixed(&mut self, suite: u8) -> Vec<Payment> {
        self.flagged.remove(&suite);
        let (now, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.deferred).into_iter().partition(|(_, eph, _)| eph.first() == Some(&suite));
        self.deferred = keep;
        now.iter().filter_map(|(st, eph, meta)| self.scan(st, eph, meta)).collect()
    }

    /// Records a claimed canary of `poster` for `suite`. The suite is denied once
    /// every poster the wallet trusts for it has a claimed canary (section 8). A
    /// claim changes nothing but the deny list. Returns whether this claim denied it.
    pub fn observe_canary_claim(&mut self, suite: u8, poster: &Address) -> bool {
        self.canary_claims.entry(suite).or_default().insert(*poster);
        let Some(trusted) = self.canary_posters.get(&suite).filter(|t| !t.is_empty()) else { return false };
        let all = trusted.is_subset(&self.canary_claims[&suite]);
        all && self.deny.insert(suite)
    }
}
