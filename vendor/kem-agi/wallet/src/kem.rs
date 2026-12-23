//! The KEM interface, mirroring `PQSAP.KEM` in spec/lean/PQSAP.lean (section 1),
//! the hybrid of two KEMs (section 4), and the KDF binding that plays, on bytes,
//! the role the specification gives to per-suite types (section 5).

use sha3::{Digest, Sha3_256};

/// A KEM with explicit randomness, so every algorithm is a function
/// (`structure KEM` in the specification).
pub trait Kem {
    type Pk: Clone;
    type Sk: Clone;
    type Ct: Clone;
    type Ss: Clone + PartialEq;
    type Coins;
    fn keygen(c: &Self::Coins) -> (Self::Pk, Self::Sk);
    fn encaps(pk: &Self::Pk, c: &Self::Coins) -> (Self::Ss, Self::Ct);
    fn decaps(sk: &Self::Sk, ct: &Self::Ct) -> Self::Ss;
}

/// `KEM.Correct` at one pair of coins: decapsulating an honest encapsulation under
/// an honest key pair returns the encapsulated shared secret. The specification
/// takes this, for all coins, as the only hypothesis of every SAP theorem.
pub fn correct_at<K: Kem>(kc: &K::Coins, ec: &K::Coins) -> bool {
    let (pk, sk) = K::keygen(kc);
    let (ss, ct) = K::encaps(&pk, ec);
    K::decaps(&sk, &ct) == ss
}

/// Checks `correct_at` on `n` random cases drawn by `coins`.
/// Returns the number of failures.
pub fn correctness_failures<K: Kem>(n: usize, mut coins: impl FnMut() -> K::Coins) -> usize {
    (0..n).filter(|_| !correct_at::<K>(&coins(), &coins())).count()
}

/// A combiner over both secrets and both ciphertexts (`comb` in `hybrid`).
pub trait Combiner<K1: Kem, K2: Kem> {
    type Out: Clone + PartialEq;
    fn combine(ss1: &K1::Ss, ss2: &K2::Ss, ct1: &K1::Ct, ct2: &K2::Ct) -> Self::Out;
}

/// The hybrid of two KEMs (`hybrid` in the specification): correct whenever both
/// halves are (`hybrid_correct`).
pub struct Hybrid<K1, K2, C>(core::marker::PhantomData<(K1, K2, C)>);

impl<K1: Kem, K2: Kem, C: Combiner<K1, K2>> Kem for Hybrid<K1, K2, C> {
    type Pk = (K1::Pk, K2::Pk);
    type Sk = (K1::Sk, K2::Sk);
    type Ct = (K1::Ct, K2::Ct);
    type Ss = C::Out;
    type Coins = (K1::Coins, K2::Coins);
    fn keygen(c: &Self::Coins) -> (Self::Pk, Self::Sk) {
        let (pk1, sk1) = K1::keygen(&c.0);
        let (pk2, sk2) = K2::keygen(&c.1);
        ((pk1, pk2), (sk1, sk2))
    }
    fn encaps(pk: &Self::Pk, c: &Self::Coins) -> (Self::Ss, Self::Ct) {
        let (ss1, ct1) = K1::encaps(&pk.0, &c.0);
        let (ss2, ct2) = K2::encaps(&pk.1, &c.1);
        (C::combine(&ss1, &ss2, &ct1, &ct2), (ct1, ct2))
    }
    fn decaps(sk: &Self::Sk, ct: &Self::Ct) -> Self::Ss {
        C::combine(&K1::decaps(&sk.0, &ct.0), &K2::decaps(&sk.1, &ct.1), &ct.0, &ct.1)
    }
}

/// Byte encodings a KEM needs to live in a registry and on chain.
pub trait KemBytes: Kem {
    /// Every ciphertext of this KEM has this many bytes.
    const CT_LEN: usize;
    /// Every public key of this KEM, as bytes, has this many bytes.
    const PK_LEN: usize;
    fn pk_to_bytes(pk: &Self::Pk) -> Vec<u8>;
    fn pk_from_bytes(b: &[u8]) -> Option<Self::Pk>;
    fn sk_to_bytes(sk: &Self::Sk) -> Vec<u8>;
    fn sk_from_bytes(b: &[u8]) -> Option<Self::Sk>;
    fn ct_to_bytes(ct: &Self::Ct) -> Vec<u8>;
    fn ct_from_bytes(b: &[u8]) -> Option<Self::Ct>;
    fn ss_to_bytes(ss: &Self::Ss) -> Vec<u8>;
    /// Coins from a 32-byte seed (expanded inside each KEM as it needs).
    fn coins_from_seed(seed: &[u8; 32]) -> Self::Coins;
}

impl<K1: KemBytes, K2: KemBytes, C: Combiner<K1, K2>> KemBytes for Hybrid<K1, K2, C>
where
    C::Out: AsRef<[u8]>,
{
    const CT_LEN: usize = K1::CT_LEN + K2::CT_LEN;
    const PK_LEN: usize = 4 + K1::PK_LEN + K2::PK_LEN; // u32be(len(pk1)) || pk1 || pk2
    fn pk_to_bytes(pk: &Self::Pk) -> Vec<u8> {
        cat(&K1::pk_to_bytes(&pk.0), &K2::pk_to_bytes(&pk.1))
    }
    fn pk_from_bytes(b: &[u8]) -> Option<Self::Pk> {
        let (a, c) = split(b)?;
        Some((K1::pk_from_bytes(a)?, K2::pk_from_bytes(c)?))
    }
    fn sk_to_bytes(sk: &Self::Sk) -> Vec<u8> {
        cat(&K1::sk_to_bytes(&sk.0), &K2::sk_to_bytes(&sk.1))
    }
    fn sk_from_bytes(b: &[u8]) -> Option<Self::Sk> {
        let (a, c) = split(b)?;
        Some((K1::sk_from_bytes(a)?, K2::sk_from_bytes(c)?))
    }
    fn ct_to_bytes(ct: &Self::Ct) -> Vec<u8> {
        // Ciphertexts have fixed lengths per KEM, so no length prefix on the wire.
        let mut v = K1::ct_to_bytes(&ct.0);
        v.extend(K2::ct_to_bytes(&ct.1));
        v
    }
    fn ct_from_bytes(b: &[u8]) -> Option<Self::Ct> {
        if b.len() != Self::CT_LEN {
            return None;
        }
        let (a, c) = b.split_at(K1::CT_LEN);
        Some((K1::ct_from_bytes(a)?, K2::ct_from_bytes(c)?))
    }
    fn ss_to_bytes(ss: &Self::Ss) -> Vec<u8> {
        ss.as_ref().to_vec()
    }
    fn coins_from_seed(seed: &[u8; 32]) -> Self::Coins {
        (K1::coins_from_seed(&sub_seed(seed, b"hybrid/1")), K2::coins_from_seed(&sub_seed(seed, b"hybrid/2")))
    }
}

/// The KDF binding: `Bound<K, ID>` hashes `K`'s shared secret with the suite id,
/// the receiver's public key (by its digest, kept in the secret key) and the
/// ciphertext. It is a KEM, correct whenever `K` is (decapsulation only adds the
/// same hash on both sides), so the SAP and its proof apply to it unchanged. A
/// ciphertext relabelled with another suite's id decapsulates to a different
/// secret, which is how a byte-level envelope gets what the specification gets
/// from typing a ciphertext by its suite.
pub struct Bound<K, const ID: u8>(core::marker::PhantomData<K>);

pub const KDF_LABEL: &[u8] = b"pqsap/kdf/v1";

pub fn bind(id: u8, pk_digest: &[u8; 32], ct: &[u8], ss: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(KDF_LABEL);
    h.update([id]);
    h.update(pk_digest);
    h.update((ct.len() as u32).to_be_bytes());
    h.update(ct);
    h.update(ss);
    h.finalize().into()
}

pub fn digest(b: &[u8]) -> [u8; 32] {
    Sha3_256::digest(b).into()
}

#[derive(Clone)]
pub struct BoundSk<Sk> {
    pub inner: Sk,
    pub pk_digest: [u8; 32],
}

impl<K: KemBytes, const ID: u8> Kem for Bound<K, ID> {
    type Pk = K::Pk;
    type Sk = BoundSk<K::Sk>;
    type Ct = K::Ct;
    type Ss = [u8; 32];
    type Coins = K::Coins;
    fn keygen(c: &Self::Coins) -> (Self::Pk, Self::Sk) {
        let (pk, sk) = K::keygen(c);
        let pk_digest = digest(&K::pk_to_bytes(&pk));
        (pk, BoundSk { inner: sk, pk_digest })
    }
    fn encaps(pk: &Self::Pk, c: &Self::Coins) -> (Self::Ss, Self::Ct) {
        let (ss, ct) = K::encaps(pk, c);
        let d = digest(&K::pk_to_bytes(pk));
        (bind(ID, &d, &K::ct_to_bytes(&ct), &K::ss_to_bytes(&ss)), ct)
    }
    fn decaps(sk: &Self::Sk, ct: &Self::Ct) -> Self::Ss {
        let ss = K::decaps(&sk.inner, ct);
        bind(ID, &sk.pk_digest, &K::ct_to_bytes(ct), &K::ss_to_bytes(&ss))
    }
}

impl<K: KemBytes, const ID: u8> KemBytes for Bound<K, ID> {
    const CT_LEN: usize = K::CT_LEN;
    const PK_LEN: usize = K::PK_LEN;
    fn pk_to_bytes(pk: &Self::Pk) -> Vec<u8> {
        K::pk_to_bytes(pk)
    }
    fn pk_from_bytes(b: &[u8]) -> Option<Self::Pk> {
        K::pk_from_bytes(b)
    }
    fn sk_to_bytes(sk: &Self::Sk) -> Vec<u8> {
        let mut v = sk.pk_digest.to_vec();
        v.extend(K::sk_to_bytes(&sk.inner));
        v
    }
    fn sk_from_bytes(b: &[u8]) -> Option<Self::Sk> {
        if b.len() < 32 {
            return None;
        }
        Some(BoundSk { pk_digest: b[..32].try_into().ok()?, inner: K::sk_from_bytes(&b[32..])? })
    }
    fn ct_to_bytes(ct: &Self::Ct) -> Vec<u8> {
        K::ct_to_bytes(ct)
    }
    fn ct_from_bytes(b: &[u8]) -> Option<Self::Ct> {
        K::ct_from_bytes(b)
    }
    fn ss_to_bytes(ss: &Self::Ss) -> Vec<u8> {
        ss.to_vec()
    }
    fn coins_from_seed(seed: &[u8; 32]) -> Self::Coins {
        K::coins_from_seed(seed)
    }
}

/// A 32-byte sub-seed for one use of a seed, by a SHAKE256 expansion with a label.
pub fn sub_seed(seed: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand(seed, label, &mut out);
    out
}

/// SHAKE256(label_len || label || seed), squeezed into `out`.
pub fn expand(seed: &[u8], label: &[u8], out: &mut [u8]) {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut x = sha3::Shake256::default();
    x.update(&[label.len() as u8]);
    x.update(label);
    x.update(seed);
    x.finalize_xof().read(out);
}

fn cat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = (a.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    v
}

fn split(b: &[u8]) -> Option<(&[u8], &[u8])> {
    if b.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes(b[..4].try_into().ok()?) as usize;
    let rest = &b[4..];
    if rest.len() < n {
        return None;
    }
    Some(rest.split_at(n))
}
