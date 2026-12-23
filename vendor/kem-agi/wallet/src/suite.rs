//! Suites on bytes: an object-safe interface over the generic SAP, implemented once
//! for every bound KEM, and the envelope
//! `suite_id || kem_ciphertext || view_tag || sealed_note`.
//!
//! This is the byte-level counterpart of `Agile` / `Envelope` / `agileSend` in the
//! specification (section 5): a suite is an id, a KEM and the shared derivation;
//! `SuiteImpl` runs `sap::send` and `sap::scan` with that KEM, and nothing in this
//! file depends on which KEM it is.

use crate::kem::{correctness_failures, Bound, KemBytes};
use crate::sap::{self, Aead, Announcement, MetaAddress, SpendScheme};
use crate::spend::{address_of, note_key, one_time_address, Address, EthPub, Kdf, NoteAead, Secp256k1, SPEND_EOA, SPEND_SCHEMES};
use k256::{ProjectivePoint, Scalar};

/// A KEM's display name.
pub trait Named {
    const NAME: &'static str;
}

/// A suite: a KEM bound to its id by the KDF.
pub trait SuiteDef: KemBytes<Ss = [u8; 32]> {
    const ID: u8;
    const NAME: &'static str;
    /// The specification's hypothesis on the suite's own KEM (before the KDF
    /// binding), on `n` random cases: the number of failures.
    fn kem_correctness_failures(n: usize) -> usize;
    /// The suite's own KEM, before the binding: (`ss_kem`, ct) and `ss_kem`.
    fn raw_encaps(pk: &[u8], seed: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)>;
    fn raw_decaps(sk: &[u8], ct: &[u8]) -> Option<Vec<u8>>;
}

impl<K: KemBytes + Named, const ID: u8> SuiteDef for Bound<K, ID> {
    const ID: u8 = ID;
    const NAME: &'static str = K::NAME;
    fn kem_correctness_failures(n: usize) -> usize {
        random_failures::<K>(n)
    }
    fn raw_encaps(pk: &[u8], seed: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)> {
        let (ss, ct) = K::encaps(&K::pk_from_bytes(pk)?, &K::coins_from_seed(seed));
        Some((K::ss_to_bytes(&ss), K::ct_to_bytes(&ct)))
    }
    fn raw_decaps(sk: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        let sk = <Self as KemBytes>::sk_from_bytes(sk)?;
        Some(K::ss_to_bytes(&K::decaps(&sk.inner, &K::ct_from_bytes(ct)?)))
    }
}

/// Every decapsulation a suite performs, counted (to check that a scanner stops
/// decapsulating a suite whose implementation is flagged, ERC section 9).
pub static DECAPSULATIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn count_decaps() {
    DECAPSULATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

pub fn decapsulations() -> u64 {
    DECAPSULATIONS.load(std::sync::atomic::Ordering::Relaxed)
}

/// An envelope as it travels: in an ERC-5564 announcement, `suite || ct` is the
/// `ephemeralPubKey` and `tag || sealed` is the `metadata`, whose first byte is
/// the view tag as ERC-5564 specifies.
#[derive(Clone, Debug, PartialEq)]
pub struct Envelope {
    pub suite: u8,
    pub ct: Vec<u8>,
    pub tag: u8,
    pub sealed: Vec<u8>,
}

impl Envelope {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = self.ephemeral_pub_key();
        v.extend(self.metadata());
        v
    }
    pub fn ephemeral_pub_key(&self) -> Vec<u8> {
        let mut v = vec![self.suite];
        v.extend_from_slice(&self.ct);
        v
    }
    pub fn metadata(&self) -> Vec<u8> {
        let mut v = vec![self.tag];
        v.extend_from_slice(&self.sealed);
        v
    }
    /// Parses an announcement's two fields. The ciphertext must have the length
    /// of the suite its first byte names, among `suites`.
    pub fn from_announcement(suites: &[&dyn DynSuite], eph: &[u8], meta: &[u8]) -> Option<Self> {
        let (&suite, ct) = eph.split_first()?;
        let (&tag, sealed) = meta.split_first()?;
        let s = suites.iter().find(|s| s.id() == suite)?;
        if ct.len() != s.ct_len() {
            return None;
        }
        Some(Self { suite, ct: ct.to_vec(), tag, sealed: sealed.to_vec() })
    }
    /// The associated data the sealed note is bound to: the header and the
    /// stealth address.
    pub fn ad(&self, stealth: &Address) -> Vec<u8> {
        let mut v = self.ephemeral_pub_key();
        v.push(self.tag);
        v.extend_from_slice(stealth);
        v
    }
}

/// The sealed note of a matched payment (ERC section 7).
#[derive(Clone, Debug, PartialEq)]
pub enum Note {
    /// `metadata` held only the view tag.
    Absent,
    Opened(Vec<u8>),
    /// The address matched, so the payment is reported, but the note did not open.
    Invalid,
}

impl Note {
    /// The opened note's bytes, or nothing.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Note::Opened(b) => b,
            _ => &[],
        }
    }
}

/// What a receiver learns from an envelope that is theirs.
#[derive(Clone, Debug)]
pub struct Received {
    pub tweak: Scalar,
    pub note: Note,
}

/// A suite as the wallet sees it: bytes in, bytes out.
pub trait DynSuite: Sync {
    fn id(&self) -> u8;
    fn name(&self) -> &'static str;
    fn ct_len(&self) -> usize;
    /// The length of the suite's `view_pk`, as in the ERC's suite table.
    fn pk_len(&self) -> usize;
    /// A viewing key pair from a seed: (public key bytes, secret key bytes).
    fn keygen(&self, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>);
    fn pk_valid(&self, pk: &[u8]) -> bool;
    /// `sap::send` to (`view_pk`, `spend`) under spending scheme `0x01`, sealing
    /// `note`: the stealth key's own address and the envelope.
    fn send(&self, view_pk: &[u8], spend: &ProjectivePoint, note: &[u8], seed: &[u8; 32]) -> Option<(Address, Envelope)> {
        self.send_under(view_pk, SPEND_EOA, spend, note, seed)
    }
    /// `sap::send` under spending scheme `scheme` (ERC section 10.2): that scheme's
    /// one-time address, and the envelope. The note is bound to the stealth key's
    /// own address whatever the scheme (ERC section 10.6).
    fn send_under(&self, view_pk: &[u8], scheme: u8, spend: &ProjectivePoint, note: &[u8], seed: &[u8; 32]) -> Option<(Address, Envelope)>;
    /// `sap::scan` of an envelope announced with `stealth`, under spending scheme
    /// `0x01`, then the note opened. A matched address is reported even if the note
    /// does not open (ERC section 7).
    fn scan(&self, view_sk: &[u8], spend: &ProjectivePoint, stealth: &Address, env: &Envelope) -> Option<Received> {
        self.scan_under(view_sk, &[(SPEND_EOA, *spend)], stealth, env).map(|(_, r)| r)
    }
    /// The scan of ERC sections 7 and 10.7 for a receiver listing several spending schemes,
    /// each with its key: one decapsulation, then each scheme's one-time address
    /// compared with `stealth`. Returns the index of the first that matches.
    fn scan_under(&self, view_sk: &[u8], spends: &[(u8, ProjectivePoint)], stealth: &Address, env: &Envelope) -> Option<(usize, Received)>;
    /// `sap::scan` alone (view tag and stealth address), without opening the note.
    fn scan_sap(&self, view_sk: &[u8], spend: &ProjectivePoint, stealth: &Address, env: &Envelope) -> bool;
    /// `sap::stealth_key`, checked to open `stealth` under a spending scheme this
    /// crate implements.
    fn stealth_key(&self, view_sk: &[u8], spend_sk: &Scalar, stealth: &Address, env: &Envelope) -> Option<Scalar>;
    /// The specification's one hypothesis, on the suite's KEM and `n` random
    /// cases: the number of cases where decapsulation did not return the
    /// encapsulated secret.
    fn correctness_failures(&self, n: usize) -> usize;
    /// Decapsulation alone, on bytes (for timing).
    fn decaps_only(&self, view_sk: &[u8], ct: &[u8]) -> Option<[u8; 32]>;
    /// Parsing and checking the viewing key, which `scan` and `decaps_only` do first (for timing).
    fn view_sk_ok(&self, view_sk: &[u8]) -> bool;
    /// The suite's KEM before the binding (canaries post `keccak256(ss_kem)`).
    fn kem_encaps(&self, view_pk: &[u8], seed: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)>;
    fn kem_decaps(&self, view_sk: &[u8], ct: &[u8]) -> Option<Vec<u8>>;
}

pub struct SuiteImpl<B>(core::marker::PhantomData<B>);

impl<B> SuiteImpl<B> {
    pub const NEW: Self = SuiteImpl(core::marker::PhantomData);
}

pub fn random_seed() -> [u8; 32] {
    rand::random()
}

/// `correctness_failures` with coins from random seeds.
pub fn random_failures<K: KemBytes>(n: usize) -> usize {
    correctness_failures::<K>(n, || K::coins_from_seed(&random_seed()))
}

impl<B: SuiteDef + Sync> DynSuite for SuiteImpl<B> {
    fn id(&self) -> u8 {
        B::ID
    }
    fn name(&self) -> &'static str {
        B::NAME
    }
    fn ct_len(&self) -> usize {
        B::CT_LEN
    }
    fn pk_len(&self) -> usize {
        B::PK_LEN
    }
    fn keygen(&self, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let (pk, sk) = B::keygen(&B::coins_from_seed(seed));
        (B::pk_to_bytes(&pk), B::sk_to_bytes(&sk))
    }
    fn pk_valid(&self, pk: &[u8]) -> bool {
        B::pk_from_bytes(pk).is_some()
    }
    fn send_under(&self, view_pk: &[u8], scheme: u8, spend: &ProjectivePoint, note: &[u8], seed: &[u8; 32]) -> Option<(Address, Envelope)> {
        if !SPEND_SCHEMES.contains(&scheme) {
            return None;
        }
        let m: MetaAddress<B, Secp256k1> = MetaAddress { spend: EthPub::spending(scheme, *spend), view: B::pk_from_bytes(view_pk)? };
        // If H(ss) fails its range check, draw fresh randomness (ERC section 10.4); the
        // chance is about 2^-128 per draw, so the bound is never reached in practice.
        let mut seed = *seed;
        for _ in 0..8 {
            let (a, ss) = sap::send_with_secret::<B, Secp256k1, Kdf>(&m, &B::coins_from_seed(&seed));
            if <Kdf as sap::Derive<_, _>>::tweak(&ss).is_none() {
                seed = crate::kem::sub_seed(&seed, b"redraw");
                continue;
            }
            let stealth = a.stealth.address;
            let own = address_of(&a.stealth.point?);
            let mut env = Envelope { suite: B::ID, ct: B::ct_to_bytes(&a.ct), tag: a.tag, sealed: vec![] };
            env.sealed = NoteAead::enc(&note_key(&ss), &env.ad(&own), &note.to_vec());
            return Some((stealth, env));
        }
        None
    }
    fn scan_under(&self, view_sk: &[u8], spends: &[(u8, ProjectivePoint)], stealth: &Address, env: &Envelope) -> Option<(usize, Received)> {
        if env.suite != B::ID {
            return None;
        }
        let a: Announcement<B, Secp256k1> =
            Announcement { ct: B::ct_from_bytes(&env.ct)?, tag: env.tag, stealth: EthPub::from_address(*stealth) };
        let sk = B::sk_from_bytes(view_sk)?;
        let keys: Vec<EthPub> = spends.iter().map(|(id, p)| EthPub::spending(*id, *p)).collect();
        count_decaps();
        // A failed H(ss), or a scheme with no address, gives a key with no address, so
        // the SAP's address check skips it.
        let (i, ss) = sap::scan_with_secret_any::<B, Secp256k1, Kdf>(&sk, &keys, &a)?;
        let tweak = <Kdf as sap::Derive<_, _>>::tweak(&ss)?;
        // The address matched: the payment is the receiver's whatever the note says.
        // The note is bound to the stealth key's own address, whichever spending
        // scheme's address was announced.
        let eoa = address_of(&(spends[i].1 + ProjectivePoint::GENERATOR * tweak));
        let note = if env.sealed.is_empty() {
            Note::Absent
        } else {
            match NoteAead::dec(&note_key(&ss), &env.ad(&eoa), &env.sealed) {
                Some(n) => Note::Opened(n),
                None => Note::Invalid,
            }
        };
        Some((i, Received { tweak, note }))
    }
    fn scan_sap(&self, view_sk: &[u8], spend: &ProjectivePoint, stealth: &Address, env: &Envelope) -> bool {
        let (Some(ct), Some(sk)) = (B::ct_from_bytes(&env.ct), B::sk_from_bytes(view_sk)) else { return false };
        let a: Announcement<B, Secp256k1> = Announcement { ct, tag: env.tag, stealth: EthPub::from_address(*stealth) };
        count_decaps();
        sap::scan::<B, Secp256k1, Kdf>(&sk, &EthPub::point_only(*spend), &a)
    }
    fn stealth_key(&self, view_sk: &[u8], spend_sk: &Scalar, stealth: &Address, env: &Envelope) -> Option<Scalar> {
        let a: Announcement<B, Secp256k1> =
            Announcement { ct: B::ct_from_bytes(&env.ct)?, tag: env.tag, stealth: EthPub::from_address(*stealth) };
        count_decaps();
        let k = sap::stealth_key::<B, Secp256k1, Kdf>(&B::sk_from_bytes(view_sk)?, spend_sk, &a);
        // `spend_correct`: the key opens the stealth address under one of the schemes.
        let p = ProjectivePoint::GENERATOR * k;
        (k != Scalar::ZERO && SPEND_SCHEMES.iter().any(|id| one_time_address(*id, &p) == Some(*stealth))).then_some(k)
    }
    fn correctness_failures(&self, n: usize) -> usize {
        B::kem_correctness_failures(n)
    }
    fn decaps_only(&self, view_sk: &[u8], ct: &[u8]) -> Option<[u8; 32]> {
        count_decaps();
        Some(B::decaps(&B::sk_from_bytes(view_sk)?, &B::ct_from_bytes(ct)?))
    }
    fn view_sk_ok(&self, view_sk: &[u8]) -> bool {
        B::sk_from_bytes(view_sk).is_some()
    }
    fn kem_encaps(&self, view_pk: &[u8], seed: &[u8; 32]) -> Option<(Vec<u8>, Vec<u8>)> {
        B::raw_encaps(view_pk, seed)
    }
    fn kem_decaps(&self, view_sk: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        count_decaps();
        B::raw_decaps(view_sk, ct)
    }
}

/// The spend public key of a spending secret key.
pub fn spend_pub(sk: &Scalar) -> ProjectivePoint {
    Secp256k1::public(sk).point.unwrap()
}
