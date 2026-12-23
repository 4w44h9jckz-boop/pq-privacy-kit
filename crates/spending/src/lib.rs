//! Rows that pay an ordinary account, over the vendored code.
//!
//! | row | module | first transaction | later |
//! |---|---|---|---|
//! | `0x01` | [`Eoa`] | none | secp256k1 |
//! | `0x03` | [`Claimed`] | secp256k1, once, together with the new key's signature | the installed post-quantum key |
//! | `0xf4` | [`row_z::RowZ`] | a leanPCS proof that designates a leanSPHINCS key, and that key's signature | the same |
//!
//! `0x01` and `0x03` pay `address(spending_pk + tweak(ss)·G)`, so a payment made for `0x01` can be claimed as
//! `0x03`. The two families differ only in how `ss` becomes the tweak ([`Tweak`]).
//!
//! **`0x01` is not post-quantum.** A quantum computer that sees one signature of the account, or that
//! holds the receiver's viewing key, takes the funds. `0x03` signs classically once, in the
//! transaction that turns that key off.
//!
//! What an authorization carries follows EIP-8141's draft of 2026-12-23: which verifier, which key
//! and which of the two hash lengths. [`eip8141`] has the values.

pub mod eip8141;
mod lean;
pub mod row_z;

pub use lean::LeanSphincs;

use core::marker::PhantomData;
use pqkit_interfaces::{
    Bytes32, Error, Family, Secret, TxDigest,
    carrier::Authorization,
    spending::{Account, Spending},
    viewing::Note,
};
use pqsa_ec::CompressedPoint;
use pqsa_spending::{native, pq::PqScheme, row_m, wallet::PqMaster};
use zeroize::Zeroizing;

/// A family's step from a payment's secret to the scalar that hides whom it pays.
pub trait Tweak {
    /// The family.
    const FAMILY: Family;
    /// The scalar.
    ///
    /// # Errors
    ///
    /// [`Error::Redraw`] if the hash is no valid scalar, with probability about 2^-128.
    fn tweak(ss: &Bytes32) -> Result<Zeroizing<Bytes32>, Error>;
}

/// ERC-8441 and the pairwise channel: SHA-256 under `pq-stealth/offset/v1`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PqStealth;
impl Tweak for PqStealth {
    const FAMILY: Family = Family("pq-stealth/v1");
    fn tweak(ss: &Bytes32) -> Result<Zeroizing<Bytes32>, Error> {
        pqsa_channel::sap::offset_of(ss).map_err(|_| Error::Redraw)
    }
}

/// The agile suites: SHA3-256 under `pqsap/tweak/v1`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Pqsap;
impl Tweak for Pqsap {
    const FAMILY: Family = Family("pqsap/v1");
    fn tweak(ss: &Bytes32) -> Result<Zeroizing<Bytes32>, Error> {
        pqsa_spending::profile::tweak(ss).map_err(|_| Error::Redraw)
    }
}

/// Row `0x01`: a secp256k1 account that stays one.
#[derive(Debug, Clone, Copy, Default)]
pub struct Eoa<T>(PhantomData<T>);

/// Row `0x03`: the same account, which installs a key of its own under scheme `P` in its first
/// transaction. That key comes from [`PqMaster`] and the payment's secret, never from an elliptic
/// curve key.
#[derive(Debug, Clone, Copy, Default)]
pub struct Claimed<T, P = LeanSphincs>(PhantomData<(T, P)>);

impl<T> Eoa<T> {
    /// The row.
    pub const NEW: Self = Self(PhantomData);
}
impl<T, P> Claimed<T, P> {
    /// The row.
    pub const NEW: Self = Self(PhantomData);
}

/// What spends from claimed accounts.
#[derive(Clone)]
pub struct Root {
    /// The secp256k1 key that every one-time key is offset from.
    pub spending: Zeroizing<Bytes32>,
    /// The root of the accounts' post-quantum keys.
    pub pq: PqMaster,
}

fn address<T: Tweak>(key: &CompressedPoint, s: &Secret) -> Result<Vec<u8>, Error> {
    let point = pqsa_ec::public_point(&*T::tweak(s.expose(T::FAMILY)?)?).map_err(|_| Error::Redraw)?;
    let stealth = pqsa_ec::add_points(key, &point).map_err(|_| Error::Redraw)?;
    Ok(pqsa_ec::address_of(&stealth).to_vec())
}

/// The one-time secp256k1 key and its address.
fn one_time<T: Tweak>(spending: &Bytes32, s: &Secret) -> Result<(Zeroizing<Bytes32>, [u8; 20]), Error> {
    let sk = pqsa_ec::add_scalars(spending, &*T::tweak(s.expose(T::FAMILY)?)?).map_err(|_| Error::WrongKey)?;
    let pk = pqsa_ec::public_point(&sk).map_err(|_| Error::WrongKey)?;
    Ok((sk, pqsa_ec::address_of(&pk)))
}

/// A secp256k1 authorization as EIP-8141's verifier reads it: the key is the left-padded address, the
/// message the 32-byte hash, the proof `v ‖ r ‖ s`.
fn classical<T: Tweak>(spending: &Bytes32, s: &Secret, tx: &TxDigest) -> Result<Authorization, Error> {
    let (sk, address) = one_time::<T>(spending, s)?;
    let rsv = native::ecdsa_sign(&sk, &tx.word()).map_err(|_| Error::WrongKey)?;
    Ok(Authorization {
        verifier: eip8141::SECP256K1_VERIFIER.to_vec(),
        public: eip8141::address_key(&address).to_vec(),
        tx: *tx,
        data: [&rsv[64..], &rsv[..64]].concat(),
    })
}

macro_rules! pays_an_address {
    ($row:ident<T $(, $p:ident: $bound:ident)?>, $id:expr) => {
        impl<T: Tweak $(, $p: $bound)?> Spending for $row<T $(, $p)?> {
            const FAMILY: Family = T::FAMILY;
            const ROW: u8 = $id;
            type Key = CompressedPoint;
            type Terms = ();
            fn target(&self, key: &CompressedPoint, s: &Secret, (): &()) -> Result<Vec<u8>, Error> {
                address::<T>(key, s)
            }
            /// The address as the chain shows it.
            fn bind(&self, _: &CompressedPoint, s: &Secret, shown: &[u8]) -> Result<Vec<u8>, Error> {
                s.expose(T::FAMILY).map(|_| shown.to_vec())
            }
            fn write_terms(&self, (): &()) -> Vec<u8> {
                vec![]
            }
            /// A payment to an account counts whatever its note says.
            fn read_terms(&self, _: &Note) -> Option<()> {
                Some(())
            }
        }
    };
}
pays_an_address!(Eoa<T>, 0x01);
pays_an_address!(Claimed<T, P: Protocol>, pqsa_spending::SPEND_ID_ROW_M);

impl<T: Tweak> Account for Eoa<T> {
    type Root = Zeroizing<Bytes32>;
    fn installs(&self, _: &Self::Root, s: &Secret) -> Result<Option<Vec<u8>>, Error> {
        s.expose(T::FAMILY).map(|_| None)
    }
    fn claim(&self, root: &Self::Root, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        self.spend(root, s, tx)
    }
    fn spend(&self, root: &Self::Root, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        Ok(vec![classical::<T>(root, s, tx)?])
    }
}

/// A signature scheme that the protocol verifies.
pub trait Protocol: PqScheme {
    /// Its verifier's address.
    const VERIFIER: [u8; 20];
}

/// The key a claimed account moves to. The vendored `AccountKey` signs one word, and this verifier
/// takes the 40-byte hash, so the scheme is called directly on the vendored seed.
fn account_key<T: Tweak, P: Protocol>(root: &Root, s: &Secret) -> Result<(P::SigningKey, Vec<u8>), Error> {
    let sk = P::keygen(&row_m::account_seed::<P>(&root.pq, s.expose(T::FAMILY)?));
    let pk = P::public_key(&sk);
    Ok((sk, pk))
}

impl<T: Tweak, P: Protocol> Account for Claimed<T, P> {
    type Root = Root;
    fn installs(&self, root: &Root, s: &Secret) -> Result<Option<Vec<u8>>, Error> {
        let (_, pk) = account_key::<T, P>(root, s)?;
        Ok(Some([&P::VERIFIER[..], &pk].concat()))
    }
    /// The account's own key, and proof that the owner holds the key it installs.
    fn claim(&self, root: &Root, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        let mut both = vec![classical::<T>(&root.spending, s, tx)?];
        both.extend(self.spend(root, s, tx)?);
        Ok(both)
    }
    fn spend(&self, root: &Root, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        let (sk, public) = account_key::<T, P>(root, s)?;
        Ok(vec![Authorization { verifier: P::VERIFIER.to_vec(), public, tx: *tx, data: P::sign(&sk, &tx.0) }])
    }
}
