//! The stealth address protocol, written once for any KEM, mirroring sections 2
//! and 3 of spec/lean/PQSAP.lean (`SpendScheme`, `Derive`, `MetaAddress`,
//! `Announcement`, `send`, `scan`, `stealthKey`, `metaOf`). Nothing here names a
//! KEM: swapping one changes the type parameter `K`, not this code.

use crate::kem::Kem;

/// Spending keys with a tweak that commutes with taking the public key
/// (`structure SpendScheme`). `homomorphic` is a property each instance is tested
/// for: `public(tweak_priv(k, t)) == tweak_pub(public(k), t)`.
pub trait SpendScheme {
    type Pub: Clone + PartialEq;
    type Priv: Clone;
    type Tweak;
    fn public(k: &Self::Priv) -> Self::Pub;
    fn tweak_pub(p: &Self::Pub, t: &Self::Tweak) -> Self::Pub;
    fn tweak_priv(k: &Self::Priv, t: &Self::Tweak) -> Self::Priv;
}

/// What the SAP derives from a shared secret: the tweak and the 1-byte view tag,
/// as two separate functions (`structure Derive`).
pub trait Derive<Ss, Tweak> {
    fn tweak(ss: &Ss) -> Tweak;
    fn tag(ss: &Ss) -> u8;
}

pub struct MetaAddress<K: Kem, S: SpendScheme> {
    pub spend: S::Pub,
    pub view: K::Pk,
}

impl<K: Kem, S: SpendScheme> Clone for MetaAddress<K, S> {
    fn clone(&self) -> Self {
        Self { spend: self.spend.clone(), view: self.view.clone() }
    }
}

pub struct Announcement<K: Kem, S: SpendScheme> {
    pub ct: K::Ct,
    pub tag: u8,
    pub stealth: S::Pub,
}

impl<K: Kem, S: SpendScheme> Clone for Announcement<K, S> {
    fn clone(&self) -> Self {
        Self { ct: self.ct.clone(), tag: self.tag, stealth: self.stealth.clone() }
    }
}

/// Sender: encapsulate to the viewing key, tweak the spending key (`send`).
pub fn send<K: Kem, S: SpendScheme, D: Derive<K::Ss, S::Tweak>>(
    m: &MetaAddress<K, S>,
    c: &K::Coins,
) -> Announcement<K, S> {
    send_with_secret::<K, S, D>(m, c).0
}

/// `send`, also returning the shared secret, so a note can be sealed under a key
/// derived from the same encapsulation (the pool shape, section 7).
pub fn send_with_secret<K: Kem, S: SpendScheme, D: Derive<K::Ss, S::Tweak>>(
    m: &MetaAddress<K, S>,
    c: &K::Coins,
) -> (Announcement<K, S>, K::Ss) {
    let (ss, ct) = K::encaps(&m.view, c);
    let a = Announcement { ct, tag: D::tag(&ss), stealth: S::tweak_pub(&m.spend, &D::tweak(&ss)) };
    (a, ss)
}

/// Scanner: decapsulate, check the view tag, then the stealth address (`scan`).
pub fn scan<K: Kem, S: SpendScheme, D: Derive<K::Ss, S::Tweak>>(
    vsk: &K::Sk,
    spend_pub: &S::Pub,
    a: &Announcement<K, S>,
) -> bool {
    scan_with_secret::<K, S, D>(vsk, spend_pub, a).is_some()
}

/// `scan`, returning the shared secret when the announcement is the receiver's.
/// The view tag is checked first and the stealth address only if it matches,
/// as `&&` does in the specification.
pub fn scan_with_secret<K: Kem, S: SpendScheme, D: Derive<K::Ss, S::Tweak>>(
    vsk: &K::Sk,
    spend_pub: &S::Pub,
    a: &Announcement<K, S>,
) -> Option<K::Ss> {
    let ss = K::decaps(vsk, &a.ct);
    if D::tag(&ss) != a.tag {
        return None;
    }
    if S::tweak_pub(spend_pub, &D::tweak(&ss)) != a.stealth {
        return None;
    }
    Some(ss)
}

/// `scan_with_secret` for a receiver with several spending keys sharing one viewing
/// key (one per spending scheme it lists, ERC section 10.7): one decapsulation and one
/// view-tag check, then the stealth address of each key in order. The result, the
/// first key that matches and the secret, is what `scan_with_secret` gives for that
/// key, since decapsulation is deterministic.
pub fn scan_with_secret_any<K: Kem, S: SpendScheme, D: Derive<K::Ss, S::Tweak>>(
    vsk: &K::Sk,
    spend_pubs: &[S::Pub],
    a: &Announcement<K, S>,
) -> Option<(usize, K::Ss)> {
    let ss = K::decaps(vsk, &a.ct);
    if D::tag(&ss) != a.tag {
        return None;
    }
    let t = D::tweak(&ss);
    let i = spend_pubs.iter().position(|p| S::tweak_pub(p, &t) == a.stealth)?;
    Some((i, ss))
}

/// Receiver: the one-time spending key for an announcement (`stealthKey`).
pub fn stealth_key<K: Kem, S: SpendScheme, D: Derive<K::Ss, S::Tweak>>(
    vsk: &K::Sk,
    ssk: &S::Priv,
    a: &Announcement<K, S>,
) -> S::Priv {
    S::tweak_priv(ssk, &D::tweak(&K::decaps(vsk, &a.ct)))
}

/// The meta address of a receiver with viewing key pair from `kc` and spending
/// key `ssk` (`metaOf`).
pub fn meta_of<K: Kem, S: SpendScheme>(kc: &K::Coins, ssk: &S::Priv) -> MetaAddress<K, S> {
    MetaAddress { spend: S::public(ssk), view: K::keygen(kc).0 }
}

/// An authenticated encryption scheme as an interface (`structure AEAD`):
/// `dec` returns `None` on failure. `ad` is associated data the tag also covers.
pub trait Aead<Key> {
    type Pt;
    type Ct;
    fn enc(k: &Key, ad: &[u8], m: &Self::Pt) -> Self::Ct;
    fn dec(k: &Key, ad: &[u8], c: &Self::Ct) -> Option<Self::Pt>;
}

/// A note ciphertext (`NoteCiphertext`): the KEM ciphertext and the opening sealed
/// under the shared secret.
pub struct NoteCiphertext<K: Kem, A: Aead<K::Ss>> {
    pub kem_ct: K::Ct,
    pub sealed: A::Ct,
}

/// `poolSend`.
pub fn pool_send<K: Kem, A: Aead<K::Ss>>(pk: &K::Pk, c: &K::Coins, opening: &A::Pt) -> NoteCiphertext<K, A> {
    let (ss, ct) = K::encaps(pk, c);
    NoteCiphertext { kem_ct: ct, sealed: A::enc(&ss, &[], opening) }
}

/// `poolReceive`.
pub fn pool_receive<K: Kem, A: Aead<K::Ss>>(sk: &K::Sk, n: &NoteCiphertext<K, A>) -> Option<A::Pt> {
    A::dec(&K::decaps(sk, &n.kem_ct), &[], &n.sealed)
}
