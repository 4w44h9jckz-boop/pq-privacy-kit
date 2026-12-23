//! Toy modules for the flow tests. **None of this is secure.** The key encapsulation is a hash that
//! anyone holding the public key can undo, and the proof system trusts whoever runs it. The note,
//! nullifier, authority and tree hashes follow the pool's formulas, not its exact bytes.
#![allow(missing_docs, dead_code)]
use pqkit_interfaces::{
    authority::Authority,
    carrier::{Authorization, Carrier},
    guard::{Component, Guard, Refusal},
    keys::Published,
    membership::{HeldSet, Ledger, Path, Set},
    proof::{ProofSystem, Statement, ZeroKnowledge},
    spending::{Account, Notes, Spending},
    viewing::{Note, Notification, Opens, Viewing},
    Bytes32, Error, Family, Random, Secret, TxDigest,
};
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

pub fn h(parts: &[&[u8]]) -> Bytes32 {
    let mut k = Keccak256::new();
    parts.iter().for_each(|p| k.update(p));
    k.finalize().into()
}

/// ASCII, zero-padded to 32 bytes.
pub fn label(s: &str) -> Bytes32 {
    let mut o = [0; 32];
    o[..s.len()].copy_from_slice(s.as_bytes());
    o
}

fn b32(b: &[u8]) -> Bytes32 {
    b.try_into().unwrap()
}

pub struct Rng(pub u64);
impl Random for Rng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        for c in out.chunks_mut(32) {
            self.0 += 1;
            c.copy_from_slice(&h(&[b"rng", &self.0.to_be_bytes()])[..c.len()]);
        }
        Ok(())
    }
}

// ---- guard -------------------------------------------------------------------------------------

#[derive(Default)]
pub struct Rules {
    pub denied_suites: BTreeSet<Vec<u8>>,
    pub retired_rows: BTreeSet<u8>,
    /// The last trusted key list per owner, once lists can be forged.
    pub pinned: BTreeMap<Vec<u8>, Vec<u8>>,
}
impl Guard for Rules {
    fn check(&self, c: Component<'_>) -> Result<(), Refusal> {
        match c {
            Component::Suite(s) if self.denied_suites.contains(s) => Err(Refusal::Denied),
            Component::Row(r) if self.retired_rows.contains(&r) => Err(Refusal::Retired),
            Component::KeyList { owner, published } if self.pinned.get(owner).is_some_and(|p| p != published) => {
                Err(Refusal::Paused)
            }
            _ => Ok(()),
        }
    }
}

// ---- viewing: a list of suites -----------------------------------------------------------------

pub const FAMILY: Family = Family("toy/v1");

pub struct ToySecret(Secret, Bytes32);
impl AsRef<Secret> for ToySecret {
    fn as_ref(&self) -> &Secret {
        &self.0
    }
}
pub fn secret(b: Bytes32) -> Secret {
    Secret::new(FAMILY, zeroize::Zeroizing::new(b))
}

/// Delivers by one of the receiver's suites, in its order.
pub struct Suites;
pub struct SuiteDraft {
    suite: u8,
    ct: Bytes32,
    ss: Bytes32,
    channel: Option<Bytes32>,
}
fn encap(suite: u8, pk: &Bytes32, ct: &Bytes32) -> (Bytes32, Bytes32) {
    (h(&[b"ss", &[suite], pk, ct]), h(&[b"channel", &[suite], pk, ct]))
}
pub fn view_pk(sk: &Bytes32) -> Bytes32 {
    h(&[b"view", sk])
}
fn seal(ss: &Bytes32, bind: &[u8], note: &[u8]) -> Vec<u8> {
    if note.is_empty() {
        return vec![];
    }
    let mut out: Vec<u8> = note
        .chunks(32)
        .enumerate()
        .flat_map(|(i, c)| {
            let pad = h(&[b"pad", ss, &[i as u8]]);
            c.iter().zip(pad).map(|(a, b)| a ^ b).collect::<Vec<_>>()
        })
        .collect();
    let tag = h(&[b"tag", ss, bind, &out]);
    out.extend_from_slice(&tag);
    out
}
fn unseal(ss: &Bytes32, bind: &[u8], sealed: &[u8]) -> Note {
    if sealed.is_empty() {
        return Note::Absent;
    }
    let Some(n) = sealed.len().checked_sub(32) else { return Note::Invalid };
    let (body, tag) = sealed.split_at(n);
    if h(&[b"tag", ss, bind, body]) != tag {
        return Note::Invalid;
    }
    let plain = seal(ss, bind, body);
    Note::Opened(plain[..n].to_vec())
}

impl Viewing for Suites {
    type Receiver = Vec<(u8, Bytes32)>;
    type SendState = ();
    type Draft = SuiteDraft;
    type ScanKey = Vec<(u8, Bytes32)>;
    type ScanState = ();
    type Candidate = ToySecret;

    fn begin(
        &self,
        to: &Self::Receiver,
        _: &mut (),
        guard: &dyn Guard,
        random: &mut dyn Random,
    ) -> Result<(SuiteDraft, Secret), Error> {
        let ok = |s: u8| guard.check(Component::Suite(&[s])).is_ok();
        let (suite, pk) = *to.iter().find(|(s, _)| ok(*s)).ok_or(Error::NoUsableKey)?;
        let mut ct = [0; 32];
        random.fill(&mut ct)?;
        let (ss, channel) = encap(suite, &pk, &ct);
        Ok((SuiteDraft { suite, ct, ss, channel: Some(channel) }, secret(ss)))
    }
    fn finish(&self, d: SuiteDraft, target: &[u8], bind: &[u8], note: &[u8]) -> Result<Notification, Error> {
        let part = [&[d.suite][..], &d.ct, &h(&[b"view tag", &d.ss])[..1], &seal(&d.ss, bind, note)].concat();
        Ok(Notification { target: target.to_vec(), parts: vec![part] })
    }
    fn candidates(&self, key: &Self::ScanKey, _: &(), n: &Notification) -> Vec<ToySecret> {
        let [p] = &n.parts[..] else { return vec![] };
        if p.len() < 34 {
            return vec![];
        }
        let ct = b32(&p[1..33]);
        key.iter()
            .filter(|(s, _)| *s == p[0])
            .map(|(s, sk)| encap(*s, &view_pk(sk), &ct))
            .filter(|(ss, _)| h(&[b"view tag", ss])[0] == p[33])
            .map(|(ss, ch)| ToySecret(secret(ss), ch))
            .collect()
    }
    fn open(&self, c: &ToySecret, n: &Notification, bind: &[u8]) -> Note {
        c.0.expose(FAMILY).map_or(Note::Invalid, |ss| unseal(ss, bind, &n.parts[0][34..]))
    }
    fn confirm(&self, (): &mut (), _: &ToySecret) {}
}

// ---- viewing: a channel ------------------------------------------------------------------------

pub const WINDOW: u64 = 20;

/// Delivers by a counter on a key both sides already share.
pub struct Channel;
#[derive(Default)]
pub struct SendCounter {
    pub key: Bytes32,
    pub next: u64,
    /// The highest counter whose payment is final, as the wallet last read from the chain.
    pub included: u64,
}
#[derive(Default)]
pub struct Windows(pub BTreeMap<Bytes32, u64>);
pub struct ChannelDraft(Bytes32);
pub struct AtCounter {
    secret: Secret,
    key: Bytes32,
    pub counter: u64,
}
impl AsRef<Secret> for AtCounter {
    fn as_ref(&self) -> &Secret {
        &self.secret
    }
}
fn at(key: &Bytes32, i: u64) -> Bytes32 {
    h(&[b"memo", key, &i.to_be_bytes()])
}
impl Viewing for Channel {
    type Receiver = ();
    type SendState = SendCounter;
    type Draft = ChannelDraft;
    type ScanKey = ();
    type ScanState = Windows;
    type Candidate = AtCounter;

    fn begin(
        &self,
        (): &(),
        st: &mut SendCounter,
        _: &dyn Guard,
        _: &mut dyn Random,
    ) -> Result<(ChannelDraft, Secret), Error> {
        if st.next >= st.included + WINDOW {
            return Err(Error::Wait);
        }
        st.next += 1;
        let ss = at(&st.key, st.next);
        Ok((ChannelDraft(ss), secret(ss)))
    }
    fn finish(&self, d: ChannelDraft, target: &[u8], bind: &[u8], note: &[u8]) -> Result<Notification, Error> {
        let part = [&h(&[b"view tag", &d.0])[..1], &seal(&d.0, bind, note)].concat();
        Ok(Notification { target: target.to_vec(), parts: vec![part] })
    }
    fn candidates(&self, (): &(), st: &Windows, n: &Notification) -> Vec<AtCounter> {
        let [p] = &n.parts[..] else { return vec![] };
        let all = st.0.iter().flat_map(|(k, top)| (1..=top + WINDOW).map(move |i| (*k, i)));
        all.filter(|(k, i)| p.first() == h(&[b"view tag", &at(k, *i)]).first())
            .map(|(key, counter)| AtCounter { secret: secret(at(&key, counter)), key, counter })
            .collect()
    }
    fn open(&self, c: &AtCounter, n: &Notification, bind: &[u8]) -> Note {
        c.secret.expose(FAMILY).map_or(Note::Invalid, |ss| unseal(ss, bind, &n.parts[0][1..]))
    }
    fn confirm(&self, st: &mut Windows, c: &AtCounter) {
        let top = st.0.entry(c.key).or_default();
        *top = (*top).max(c.counter);
    }
}
impl Opens<Channel> for Suites {
    fn sender_side(&self, d: &mut SuiteDraft) -> Result<SendCounter, Error> {
        d.channel.take().map(|key| SendCounter { key, ..Default::default() }).ok_or(Error::Malformed)
    }
    fn admit(&self, c: &ToySecret, channels: &mut Windows) -> bool {
        channels.0.insert(c.1, 0).is_none()
    }
}

// ---- spending: an account that is claimed once ---------------------------------------------------

/// Like a one-time classical key that installs a post-quantum key. It rejects 3 of 4 secrets, so the
/// tests exercise drawing again.
pub struct ClaimedAccount;
pub struct AccountRoot {
    pub spend: Bytes32,
    pub pq_master: Bytes32,
}
fn sign(vk: &[u8], tx: &TxDigest) -> Authorization {
    Authorization { verifier: b"sig".to_vec(), public: vk.to_vec(), tx: *tx, data: h(&[b"sig", vk, &tx.0]).to_vec() }
}
impl ClaimedAccount {
    fn installed(root: &AccountRoot, s: &Secret) -> Result<Vec<u8>, Error> {
        Ok(h(&[b"pq account key", &root.pq_master, s.expose(FAMILY)?]).to_vec())
    }
}
impl Spending for ClaimedAccount {
    const FAMILY: Family = FAMILY;
    const ROW: u8 = 0x03;
    type Key = Bytes32;
    type Terms = ();
    fn target(&self, key: &Bytes32, s: &Secret, (): &()) -> Result<Vec<u8>, Error> {
        let tweak = h(&[b"tweak", s.expose(FAMILY)?]);
        if tweak[0] >= 0x40 {
            return Err(Error::Redraw);
        }
        Ok(h(&[b"address", key, &tweak])[12..].to_vec())
    }
    fn bind(&self, key: &Bytes32, s: &Secret, _: &[u8]) -> Result<Vec<u8>, Error> {
        self.target(key, s, &())
    }
    fn write_terms(&self, (): &()) -> Vec<u8> {
        vec![]
    }
    fn read_terms(&self, _: &Note) -> Option<()> {
        Some(()) // a payment counts even if its note is absent or broken
    }
}
impl Account for ClaimedAccount {
    type Root = AccountRoot;
    fn installs(&self, root: &AccountRoot, s: &Secret) -> Result<Option<Vec<u8>>, Error> {
        Self::installed(root, s).map(Some)
    }
    fn claim(&self, root: &AccountRoot, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        let address = self.target(&view_pk(&root.spend), s, &())?;
        Ok(vec![sign(&address, tx), sign(&Self::installed(root, s)?, tx)])
    }
    fn spend(&self, root: &AccountRoot, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        Ok(vec![sign(&Self::installed(root, s)?, tx)])
    }
}

// ---- spending: an account under an authority ------------------------------------------------------

/// The account commits to `keccak256(salt ‖ A)` with the salt from the payment's secret. It can spend
/// at once: there is nothing to claim.
pub struct AuthorityAccount;
fn salt_of(s: &Secret) -> Result<Bytes32, Error> {
    Ok(h(&[&label("account/salt"), s.expose(FAMILY)?]))
}
impl Spending for AuthorityAccount {
    const FAMILY: Family = FAMILY;
    const ROW: u8 = 0xf5;
    type Key = Bytes32;
    type Terms = ();
    fn target(&self, a: &Bytes32, s: &Secret, (): &()) -> Result<Vec<u8>, Error> {
        Ok(h(&[b"account", &OneSecret.commit(a, &salt_of(s)?)])[12..].to_vec())
    }
    fn bind(&self, a: &Bytes32, s: &Secret, _: &[u8]) -> Result<Vec<u8>, Error> {
        self.target(a, s, &())
    }
    fn write_terms(&self, (): &()) -> Vec<u8> {
        vec![]
    }
    fn read_terms(&self, _: &Note) -> Option<()> {
        Some(())
    }
}
impl Account for AuthorityAccount {
    type Root = Bytes32;
    fn installs(&self, _: &Bytes32, _: &Secret) -> Result<Option<Vec<u8>>, Error> {
        Ok(None)
    }
    fn claim(&self, root: &Bytes32, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        self.spend(root, s, tx)
    }
    fn spend(&self, root: &Bytes32, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        Ok(vec![OneSecret.approve(root, &salt_of(s)?, tx)?])
    }
}

// ---- spending: a note ---------------------------------------------------------------------------

pub const NO_TAG: Bytes32 = [0; 32];

/// `npk = H(mpk, random)`, `note = H(npk, token, amount, tag)`. `tag` is what a note inherits from the
/// deposit it came from; the plain pool sets it to zero.
pub struct PoolNote;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Value {
    pub token: Bytes32,
    pub amount: u128,
    pub tag: Bytes32,
}
#[derive(Clone, Copy)]
pub struct ProverKey {
    pub authority: Bytes32,
    pub nk: Bytes32,
}
impl ProverKey {
    pub fn mpk(&self) -> Bytes32 {
        h(&[&label("pool/mpk"), &self.authority, &self.nk])
    }
}
pub fn npk(mpk: &Bytes32, random: &Bytes32) -> Bytes32 {
    h(&[&label("pool/npk"), mpk, random])
}
pub fn note(npk: &Bytes32, v: &Value) -> Bytes32 {
    h(&[&label("pool/note"), npk, &v.token, &v.amount.to_be_bytes(), &v.tag])
}
/// The note's randomness, from the payment's secret, so that the receiver derives it too.
fn note_random(s: &Secret) -> Result<Bytes32, Error> {
    Ok(h(&[b"note random", s.expose(FAMILY)?]))
}
impl Spending for PoolNote {
    const FAMILY: Family = FAMILY;
    const ROW: u8 = 0xf6;
    type Key = Bytes32;
    type Terms = Value;
    fn target(&self, mpk: &Bytes32, s: &Secret, v: &Value) -> Result<Vec<u8>, Error> {
        Ok(note(&npk(mpk, &note_random(s)?), v).to_vec())
    }
    fn bind(&self, _: &Bytes32, _: &Secret, shown: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(shown.to_vec())
    }
    fn write_terms(&self, v: &Value) -> Vec<u8> {
        [&v.token[..], &v.amount.to_be_bytes(), &v.tag].concat()
    }
    fn read_terms(&self, n: &Note) -> Option<Value> {
        let Note::Opened(b) = n else { return None };
        (b.len() == 80).then(|| Value {
            token: b32(&b[..32]),
            amount: u128::from_be_bytes(b[32..48].try_into().unwrap()),
            tag: b32(&b[48..]),
        })
    }
}
/// A note's opening as its owner proves it.
pub struct Input {
    pub random: Bytes32,
    pub value: Value,
    pub path: Path,
}
impl Notes for PoolNote {
    type Prover = ProverKey;
    type Created = (Bytes32, Value);
    type Spent = Input;
    fn created(&self, mpk: &Bytes32, s: &Secret, v: &Value) -> Result<(Bytes32, Value), Error> {
        Ok((npk(mpk, &note_random(s)?), *v))
    }
    fn spent(&self, s: &Secret, v: &Value, path: Path) -> Result<Input, Error> {
        Ok(Input { random: note_random(s)?, value: *v, path })
    }
    fn nullifier(&self, p: &ProverKey, index: u64) -> Bytes32 {
        h(&[&label("pool/null"), &p.nk, &index.to_be_bytes()])
    }
}

// ---- authority: one secret ------------------------------------------------------------------------

pub struct OneSecret;
pub struct Approves;
impl Statement for Approves {
    type Public = Bytes32;
    type Witness = (Bytes32, Bytes32);
    fn holds(auth: &Bytes32, (msk, salt): &Self::Witness) -> bool {
        *auth == OneSecret.commit(&OneSecret.value(msk), salt)
    }
}
impl Authority for OneSecret {
    type Holder = Bytes32;
    fn value(&self, msk: &Bytes32) -> Bytes32 {
        h(&[&label("pool/spend"), msk])
    }
    fn commit(&self, a: &Bytes32, salt: &Bytes32) -> Bytes32 {
        h(&[salt, a])
    }
    fn approve(&self, msk: &Bytes32, salt: &Bytes32, tx: &TxDigest) -> Result<Authorization, Error> {
        let auth = self.commit(&self.value(msk), salt);
        let data = Ideal::<Approves>::NEW.prove(&auth, &(*msk, *salt), tx)?;
        Ok(Authorization { verifier: b"authority".to_vec(), public: auth.to_vec(), tx: *tx, data })
    }
}

/// A policy with two keys, both needed, whose keys can be replaced while its value stays. It stands in
/// for the policy keystore: `current` is what the store would hold.
pub struct TwoKeys {
    pub location: Bytes32,
    pub current: (Bytes32, Bytes32),
}
impl Authority for TwoKeys {
    type Holder = (Bytes32, Bytes32);
    fn value(&self, _: &Self::Holder) -> Bytes32 {
        self.location
    }
    fn commit(&self, a: &Bytes32, salt: &Bytes32) -> Bytes32 {
        OneSecret.commit(a, salt)
    }
    fn approve(&self, keys: &Self::Holder, salt: &Bytes32, tx: &TxDigest) -> Result<Authorization, Error> {
        if (view_pk(&keys.0), view_pk(&keys.1)) != self.current {
            return Err(Error::Unsatisfied);
        }
        let auth = self.commit(&self.location, salt);
        let data = Ideal::<Approves>::seal(&auth, tx);
        Ok(Authorization { verifier: b"authority".to_vec(), public: auth.to_vec(), tx: *tx, data })
    }
}

// ---- proof: an ideal system -------------------------------------------------------------------------

/// Checks the witness and then vouches for the statement with a tag. The tag depends on nothing but
/// the public values, so it reveals nothing else. Anyone who reads this file can forge it.
pub struct Ideal<S>(PhantomData<S>);
pub trait PublicBytes {
    fn bytes(&self) -> Vec<u8>;
}
impl PublicBytes for Bytes32 {
    fn bytes(&self) -> Vec<u8> {
        self.to_vec()
    }
}
impl<S> Ideal<S> {
    pub const NEW: Self = Self(PhantomData);
    fn seal(p: &impl PublicBytes, tx: &TxDigest) -> Vec<u8> {
        h(&[b"ideal", &p.bytes(), &tx.0]).to_vec()
    }
}
impl<S: Statement> ProofSystem<S> for Ideal<S>
where
    S::Public: PublicBytes,
{
    const NAME: &'static str = "ideal";
    fn prove(&self, p: &S::Public, w: &S::Witness, tx: &TxDigest) -> Result<Vec<u8>, Error> {
        if S::holds(p, w) {
            Ok(Self::seal(p, tx))
        } else {
            Err(Error::Unsatisfied)
        }
    }
    fn verify(&self, p: &S::Public, tx: &TxDigest, proof: &[u8]) -> bool {
        proof == Self::seal(p, tx)
    }
}
// By construction, see the type's comment.
impl<S> ZeroKnowledge for Ideal<S> {}

// ---- membership: a 4-ary tree -------------------------------------------------------------------------

#[derive(Default)]
pub struct Tree4(pub Vec<Bytes32>);
pub const LEVELS: usize = 4;
impl Set for Tree4 {
    fn root_of(&self, leaf: &Bytes32, path: &Path) -> Bytes32 {
        let mut node = *leaf;
        for (d, sib) in path.siblings.iter().enumerate() {
            let mut c = sib.clone();
            c.insert((path.index >> (2 * d)) as usize & 3, node);
            node = h(&[&c[0], &c[1], &c[2], &c[3]]);
        }
        node
    }
}
impl Tree4 {
    fn node(&self, d: usize, i: usize) -> Bytes32 {
        if d == 0 {
            return self.0.get(i).copied().unwrap_or([0; 32]);
        }
        let c: Vec<_> = (0..4).map(|j| self.node(d - 1, 4 * i + j)).collect();
        h(&[&c[0], &c[1], &c[2], &c[3]])
    }
}
impl HeldSet for Tree4 {
    fn append(&mut self, leaf: Bytes32) -> Option<u64> {
        (self.0.len() < 1 << (2 * LEVELS)).then(|| {
            self.0.push(leaf);
            self.0.len() as u64 - 1
        })
    }
    fn root(&self) -> Bytes32 {
        self.node(LEVELS, 0)
    }
    fn path(&self, index: u64) -> Option<Path> {
        self.0.get(index as usize)?;
        let siblings = (0..LEVELS)
            .map(|d| {
                let at = index as usize >> (2 * d);
                (0..4).filter(|j| *j != at & 3).map(|j| self.node(d, at / 4 * 4 + j)).collect()
            })
            .collect();
        Some(Path { index, siblings })
    }
}

/// Which roots the contract accepts, and the nullifiers it has seen.
#[derive(Default)]
pub struct Book {
    pub roots: BTreeSet<(String, Bytes32)>,
    pub spent: BTreeSet<Bytes32>,
}
impl Ledger for Book {
    fn knows_root(&self, set: &str, root: &Bytes32) -> bool {
        self.roots.contains(&(set.into(), *root))
    }
    fn spend(&mut self, n: &[Bytes32]) -> bool {
        let new: BTreeSet<_> = n.iter().copied().collect();
        if new.len() != n.len() || !new.is_disjoint(&self.spent) {
            return false;
        }
        self.spent.extend(new);
        true
    }
}

// ---- carrier -------------------------------------------------------------------------------------------

/// Everything in the transaction, or only a commitment per authorization, as when a block aggregates.
pub enum Carry {
    Inline,
    Aggregated,
}
impl Carrier for Carry {
    type Call = Vec<u8>;
    fn digest(&self, call: &Vec<u8>) -> TxDigest {
        TxDigest(h(&[b"tx", call]))
    }
    fn package(&self, call: &Vec<u8>, a: &[Authorization]) -> Result<Vec<u8>, Error> {
        if a.iter().any(|a| a.tx != self.digest(call)) {
            return Err(Error::Malformed);
        }
        let one = |a: &Authorization| match self {
            Self::Inline => [&a.verifier[..], &a.public, &a.data].concat(),
            Self::Aggregated => h(&[&a.verifier, &a.public, &a.tx.0]).to_vec(),
        };
        Ok([call.clone(), a.iter().flat_map(one).collect()].concat())
    }
}

/// What the chain does with a signature.
pub fn signature_ok(a: &Authorization) -> bool {
    a.data == h(&[b"sig", &a.public, &a.tx.0])
}

pub fn published<K>(owner: &str, bytes: Vec<u8>, keys: K) -> Published<K> {
    Published { owner: owner.as_bytes().to_vec(), bytes, keys }
}
