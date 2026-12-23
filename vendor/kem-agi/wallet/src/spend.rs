//! The real instances of the SAP's spend scheme and derivation.
//!
//! * `Secp256k1`: ERC-5564 scheme 1's spending keys, `P_stealth = P_spend + t*G`,
//!   `p_stealth = p_spend + t`. ERC-5564 announces the stealth *address*, not the
//!   point, so a public key here is compared by its address under its spending
//!   scheme (ERC section 10.2): `0x01` pays the key's own address, `0x02` the
//!   counterfactual frame account whose initial signer that address is. Both share
//!   the tweak, so a key carries its scheme through it.
//! * `Kdf`: the tweak, the view tag and the note key, each derived apart from the
//!   bound shared secret, so the view tag says nothing about the tweak.

use crate::sap::{Aead, Derive, SpendScheme};
use chacha20poly1305::aead::{Aead as _, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{ProjectivePoint, Scalar, U256};
use sha3::{Digest, Keccak256, Sha3_256};

pub type Address = [u8; 20];

/// The Ethereum address of a secp256k1 point.
pub fn address_of(p: &ProjectivePoint) -> Address {
    let enc = p.to_affine().to_encoded_point(false);
    let h = Keccak256::digest(&enc.as_bytes()[1..]);
    h[12..].try_into().unwrap()
}

/// The fixed address of the CREATE2 factory the devnode puts in genesis
/// (wallet/contracts/Create2Factory.yul).
pub const FRAME_FACTORY: Address = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x41, 0xf0];

/// The init code of an EIP-8141 frame account (wallet/contracts/FrameAccountProxy.yul,
/// delegating to FrameAccount.yul) whose initial signer is `signer`.
pub fn frame_account_initcode(signer: &Address) -> Vec<u8> {
    static PREFIX: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let prefix = PREFIX.get_or_init(|| {
        let j: serde_json::Value = serde_json::from_str(include_str!("../contracts/build/FrameAccountProxy.json")).unwrap();
        hex::decode(j["bytecode"].as_str().unwrap().trim_start_matches("0x")).unwrap()
    });
    let mut v = prefix.clone();
    v.extend_from_slice(&[0u8; 12]);
    v.extend_from_slice(signer);
    v
}

/// The address of the frame account whose initial signer is `signer`:
/// CREATE2 from `FRAME_FACTORY` with salt 0.
pub fn frame_account_address(signer: &Address) -> Address {
    let code_hash = Keccak256::digest(frame_account_initcode(signer));
    let mut pre = vec![0xff];
    pre.extend_from_slice(&FRAME_FACTORY);
    pre.extend_from_slice(&[0u8; 32]);
    pre.extend_from_slice(&code_hash);
    Keccak256::digest(&pre)[12..].try_into().unwrap()
}

/// Spending scheme `0x01` (ERC section 10.2): the one-time key's own address, an
/// externally owned account, as in ERC-5564 `schemeId` 1.
pub const SPEND_EOA: u8 = 0x01;
/// Spending scheme `0x02`: the counterfactual frame account whose initial signer is
/// the one-time key's address (`frame_account_address`).
pub const SPEND_ACCOUNT: u8 = 0x02;
/// The spending schemes this crate implements.
pub const SPEND_SCHEMES: [u8; 2] = [SPEND_EOA, SPEND_ACCOUNT];
/// Spending scheme ids no meta-address may list (ERC section 10.2).
pub const RESERVED_SPEND: [u8; 2] = [0x00, 0xff];
/// The length of `spend_pk` for both schemes: a compressed secp256k1 point.
pub const SPEND_PK_LEN: usize = 33;

/// The one-time address a sender pays under spending scheme `id` for the stealth
/// key `p`, or `None` for a scheme this crate does not implement.
pub fn one_time_address(id: u8, p: &ProjectivePoint) -> Option<Address> {
    match id {
        SPEND_EOA => Some(address_of(p)),
        SPEND_ACCOUNT => Some(frame_account_address(&address_of(p))),
        _ => None,
    }
}

/// A spend public key under a spending scheme: a point, or only an address (as an
/// announcement carries it). Two keys are equal when their addresses are, so a
/// stealth key matches an announcement only at its own scheme's address.
#[derive(Clone, Debug)]
pub struct EthPub {
    pub point: Option<ProjectivePoint>,
    /// The spending scheme, which tweaking keeps.
    pub scheme: u8,
    pub address: Address,
    /// False for the result of a failed tweak, or a scheme with no address: equal to nothing.
    pub valid: bool,
}

impl EthPub {
    /// A key under spending scheme `0x01`.
    pub fn from_point(p: ProjectivePoint) -> Self {
        Self::under(SPEND_EOA, p)
    }
    /// A key under spending scheme `scheme`, with that scheme's address.
    pub fn under(scheme: u8, p: ProjectivePoint) -> Self {
        match one_time_address(scheme, &p) {
            Some(address) => Self { point: Some(p), scheme, address, valid: true },
            None => Self { point: Some(p), scheme, address: [0; 20], valid: false },
        }
    }
    /// A spending key the SAP only tweaks, whose own address is not needed.
    pub fn spending(scheme: u8, p: ProjectivePoint) -> Self {
        Self { point: Some(p), scheme, address: [0; 20], valid: true }
    }
    /// `spending` under scheme `0x01`.
    pub fn point_only(p: ProjectivePoint) -> Self {
        Self::spending(SPEND_EOA, p)
    }
    pub fn from_address(a: Address) -> Self {
        Self { point: None, scheme: 0, address: a, valid: true }
    }
    /// What tweaking by a failed `H(ss)` gives: no key, so no announced address matches.
    pub fn none() -> Self {
        Self { point: None, scheme: 0, address: [0; 20], valid: false }
    }
}

impl PartialEq for EthPub {
    fn eq(&self, o: &Self) -> bool {
        self.valid && o.valid && self.address == o.address
    }
}

pub struct Secp256k1;

/// The tweak is `H(ss)`, which can fail (ERC section 10.4): `None` is a failed tweak.
impl SpendScheme for Secp256k1 {
    type Pub = EthPub;
    type Priv = Scalar;
    type Tweak = Option<Scalar>;
    fn public(k: &Scalar) -> EthPub {
        EthPub::from_point(ProjectivePoint::GENERATOR * k)
    }
    fn tweak_pub(p: &EthPub, t: &Option<Scalar>) -> EthPub {
        let point = p.point.expect("a spending key is a point; only stealth keys arrive as addresses");
        match t {
            Some(t) => EthPub::under(p.scheme, point + ProjectivePoint::GENERATOR * t),
            None => EthPub::none(),
        }
    }
    /// With a failed tweak there is no stealth key: zero, which is not a valid key and
    /// opens no address. It is never reached, since a failed tweak matches no announcement.
    fn tweak_priv(k: &Scalar, t: &Option<Scalar>) -> Scalar {
        match t {
            Some(t) => k + t,
            None => Scalar::ZERO,
        }
    }
}

pub const TWEAK_LABEL: &[u8] = b"pqsap/tweak/v1";
pub const TAG_LABEL: &[u8] = b"pqsap/tag/v1";
pub const NOTE_LABEL: &[u8] = b"pqsap/note/v1";

fn h(label: &[u8], ss: &[u8; 32]) -> [u8; 32] {
    let mut d = Sha3_256::new();
    d.update(label);
    d.update(ss);
    d.finalize().into()
}

/// `base = SHA3-256("pqsap/tweak/v1" || ss)`.
pub fn tweak_base(ss: &[u8; 32]) -> [u8; 32] {
    h(TWEAK_LABEL, ss)
}

/// `H(ss)` from its base: the integer `u256be(base)` if `0 < u256be(base) < n`, and a
/// failure otherwise. As ERC section 10.4 (and ERC-8441) require, it is never reduced
/// mod `n` and no other candidate is derived.
pub fn tweak_from_base(base: &[u8; 32]) -> Option<Scalar> {
    use k256::elliptic_curve::PrimeField;
    let s: Option<Scalar> = Scalar::from_repr(k256::FieldBytes::from(*base)).into();
    s.filter(|s| *s != Scalar::ZERO)
}

/// The derivation from a bound shared secret.
pub struct Kdf;

impl Derive<[u8; 32], Option<Scalar>> for Kdf {
    fn tweak(ss: &[u8; 32]) -> Option<Scalar> {
        tweak_from_base(&tweak_base(ss))
    }
    fn tag(ss: &[u8; 32]) -> u8 {
        h(TAG_LABEL, ss)[0]
    }
}

/// The key a note is sealed under.
pub fn note_key(ss: &[u8; 32]) -> [u8; 32] {
    h(NOTE_LABEL, ss)
}

/// ChaCha20-Poly1305 under a key used once (so a fixed nonce), with associated data.
pub struct NoteAead;

impl Aead<[u8; 32]> for NoteAead {
    type Pt = Vec<u8>;
    type Ct = Vec<u8>;
    fn enc(k: &[u8; 32], ad: &[u8], m: &Vec<u8>) -> Vec<u8> {
        let c = ChaCha20Poly1305::new(k.into());
        c.encrypt(&[0u8; 12].into(), Payload { msg: m, aad: ad }).expect("encryption")
    }
    fn dec(k: &[u8; 32], ad: &[u8], c: &Vec<u8>) -> Option<Vec<u8>> {
        let a = ChaCha20Poly1305::new(k.into());
        a.decrypt(&[0u8; 12].into(), Payload { msg: c, aad: ad }).ok()
    }
}

/// A uniformly random nonzero scalar from 32 random bytes (rejecting zero).
pub fn scalar_from_seed(seed: &[u8; 32]) -> Scalar {
    let s = <Scalar as Reduce<U256>>::reduce_bytes(&(*seed).into());
    assert!(s != Scalar::ZERO);
    s
}
