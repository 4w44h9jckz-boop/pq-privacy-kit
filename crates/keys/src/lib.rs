//! One wallet seed, and every key the kit's modules use, derived from it.
//!
//! ```text
//! seed (64 bytes, as BIP-39 gives)
//! ├─ pq_master        HKDF-SHA-256(salt "pqsap/spend/pq-master/v1")          scheme666, as it is
//! ├─ zk_msk           HKDF-SHA-256(salt "pqsap/spend/zk-msk/v1")             scheme666, as it is (Row Z's msk)
//! └─ kit leaves       HKDF-SHA-256(salt "pqkit/keys/v1", info = label), 32 bytes each
//!    ├─ "pqkit/keys/erc8441-master/v1"  → keygen_seed(·, 3, name, j, 128) → ERC-8441 keygen   scheme3, as it is
//!    ├─ "pqkit/keys/agile-seed/v1"      → Receiver::from_seed(·, suites)                     kem-agi, as it is
//!    ├─ "pqkit/keys/pool-msk/v1"        the pool's authority of one secret
//!    ├─ "pqkit/keys/pool-nk/v1"         the pool's nullifying key
//!    └─ "pqkit/keys/pool-view/v1"       → Receiver::from_seed(·, suites), viewing keys only
//! ```
//!
//! None of the vendored derivations changes: each starts where its own repository says its input comes
//! from the wallet, and the kit only says where that input comes from. The vendored vectors pass
//! through these leaves (`tests/tree.rs`).
//!
//! Each profile's keys are a [`KeyTree`]: [`Erc8441`] and [`Agile`] for accounts. The pool's tree is in
//! the pool crate, from [`PoolSecrets`], because the authority and `mpk` are its formulas.
//!
//! [`labels`] lists every label the kit and its vendored code use.

pub mod labels;

use hkdf::Hkdf;
use pqkit_interfaces::{Bytes32, Error, keys::KeyTree};
use pqkit_spending::{Root, row_z};
use pqkit_viewing::suites::{self, SPEND_CLAIMED, ScanKey, ViewKey};
use pqsa_channel::scheme3::{self, MetaAddress, Scanner, Tracking};
use pqsa_core::StealthScheme;
use pqsa_per_payment::SchemeId3;
use pqsa_spending::wallet::{PqMaster, ZkMaster};
use pqsap_wallet::wallet::Receiver;
use sha2::Sha256;
use zeroize::Zeroizing;

/// The length of a wallet seed.
pub const SEED_BYTES: usize = 64;

/// How often ERC-8441 key generation moves to the next index before giving up. One index fails with
/// probability about 2^-127.
const KEYGEN_TRIES: u64 = 16;

/// The root of everything. Never leaves the owner.
pub struct Wallet {
    seed: Zeroizing<[u8; SEED_BYTES]>,
}

impl Wallet {
    /// The wallet of `seed`.
    #[must_use]
    pub fn new(seed: Zeroizing<[u8; SEED_BYTES]>) -> Self {
        Self { seed }
    }

    /// A kit leaf: `HKDF-SHA-256(salt = "pqkit/keys/v1", ikm = seed, info = label, L = 32)`.
    #[must_use]
    pub fn leaf(&self, label: labels::Kit) -> Zeroizing<Bytes32> {
        let mut out = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(labels::KEYS.0.as_bytes()), self.seed.as_ref())
            .expand(label.0.0.as_bytes(), out.as_mut())
            .expect("32 bytes is a valid length");
        out
    }

    /// The root of every claimed account's post-quantum key.
    #[must_use]
    pub fn pq_master(&self) -> PqMaster {
        PqMaster::from_wallet_seed(self.seed.as_ref())
    }

    /// Row Z's secret `msk`.
    #[must_use]
    pub fn zk_master(&self) -> ZkMaster {
        ZkMaster::from_wallet_seed(self.seed.as_ref())
    }

    /// What opens Row Z accounts: `msk`, and the root of the keys its proofs designate. The vendored
    /// `ZkMaster` shows `msk` only through `expose`.
    #[must_use]
    pub fn row_z(&self) -> row_z::Root {
        row_z::Root { msk: Zeroizing::new(*self.zk_master().expose()), pq: self.pq_master() }
    }

    /// The master that ERC-8441's key generation starts from.
    #[must_use]
    pub fn erc8441_master(&self) -> Zeroizing<Bytes32> {
        self.leaf(labels::ERC8441_MASTER)
    }

    /// The keys of an ERC-8441 receiver, which also opens channels and reads the blob form.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if no index up to 16 gives valid keys.
    pub fn erc8441(&self) -> Result<Erc8441, Error> {
        let master = self.erc8441_master();
        for j in 0..KEYGEN_TRIES {
            let seed =
                pqsa_core::keygen_seed(master.as_ref(), 3, SchemeId3::NAME.as_bytes(), j, scheme3::KEYGEN_SEED_BYTES)
                    .map_err(|_| Error::Malformed)?;
            if let Ok(keys) = Erc8441::from_keygen_seed(&seed, self.pq_master()) {
                return Ok(Erc8441 { index: j, ..keys });
            }
        }
        Err(Error::Malformed)
    }

    /// The keys of an agile-suites receiver, listing `suites` in this order.
    ///
    /// # Panics
    ///
    /// If a suite is unknown to the vendored wallet.
    #[must_use]
    pub fn agile(&self, suites: &[u8]) -> Agile {
        Agile { receiver: Receiver::from_seed(&self.leaf(labels::AGILE_SEED), suites), pq: self.pq_master(), z: None }
    }

    /// [`Self::agile`], listing Row Z before the other rows.
    ///
    /// # Panics
    ///
    /// As [`Self::agile`].
    #[must_use]
    pub fn agile_with_row_z(&self, suites: &[u8]) -> Agile {
        Agile { z: Some(self.row_z()), ..self.agile(suites) }
    }

    /// The pool's secrets.
    ///
    /// # Panics
    ///
    /// If a suite is unknown to the vendored wallet.
    #[must_use]
    pub fn pool(&self, suites: &[u8]) -> PoolSecrets {
        let view = Receiver::from_seed(&self.leaf(labels::POOL_VIEW), suites);
        PoolSecrets {
            msk: self.leaf(labels::POOL_MSK),
            nk: self.leaf(labels::POOL_NK),
            view: view
                .keys
                .iter()
                .map(|k| (ScanKey { suite: k.id, secret: Zeroizing::new(k.sk.clone()) }, (k.id, k.pk.clone())))
                .unzip(),
        }
    }
}

/// An ERC-8441 receiver's keys.
pub struct Erc8441 {
    /// The index at which key generation succeeded; 0 but with probability about 2^-127.
    pub index: u64,
    meta: MetaAddress,
    spending: Zeroizing<Bytes32>,
    tracking: Tracking,
    pq: PqMaster,
}

impl Erc8441 {
    /// The keys from a 128-byte key generation seed, by the vendored key generation.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the vendored key generation refuses the seed.
    pub fn from_keygen_seed(seed: &[u8], pq: PqMaster) -> Result<Self, Error> {
        let (meta, master, tracking) = scheme3::keygen(seed).map_err(|_| Error::Malformed)?;
        Ok(Self { index: 0, meta, spending: master.spending_seed, tracking, pq })
    }

    /// The 96-byte tracking key, for a scanning service: it finds every payment and opens every
    /// channel, and spends nothing.
    #[must_use]
    pub fn tracking(&self) -> Zeroizing<Vec<u8>> {
        self.tracking.to_bytes()
    }
}

impl KeyTree for Erc8441 {
    type Scan = Scanner;
    type Prove = ();
    type Spend = Root;
    type Public = MetaAddress;
    fn scan(&self) -> Scanner {
        scheme3::bind(&self.tracking, &self.meta).expect("the tracking key was made with this meta-address")
    }
    fn prove(&self) {}
    fn spend(&self) -> Root {
        Root { spending: self.spending.clone(), pq: self.pq.clone() }
    }
    fn publish(&self) -> (MetaAddress, Vec<u8>) {
        (self.meta.clone(), self.meta.to_bytes())
    }
}

/// An agile-suites receiver's keys. It lists Row M (`0x03`) first and `0x01` second, under one key, so a
/// sender that does not know Row M pays the same address. Made by [`Wallet::agile_with_row_z`], it
/// lists Row Z's `C` before both.
pub struct Agile {
    receiver: Receiver,
    pq: PqMaster,
    z: Option<row_z::Root>,
}

impl Agile {
    /// The spending key, compressed.
    #[must_use]
    pub fn spending_point(&self) -> pqsa_ec::CompressedPoint {
        pqsa_ec::public_point(&self.spend().spending).expect("a valid scalar")
    }

    /// What opens its Row Z accounts, if it lists Row Z.
    #[must_use]
    pub fn row_z(&self) -> Option<&row_z::Root> {
        self.z.as_ref()
    }
}

impl KeyTree for Agile {
    type Scan = Vec<ScanKey>;
    type Prove = ();
    type Spend = Root;
    type Public = suites::MetaAddress;
    fn scan(&self) -> Vec<ScanKey> {
        self.receiver.keys.iter().map(|k| ScanKey { suite: k.id, secret: Zeroizing::new(k.sk.clone()) }).collect()
    }
    fn prove(&self) {}
    fn spend(&self) -> Root {
        Root { spending: Zeroizing::new(self.receiver.spend_sk().to_bytes().into()), pq: self.pq.clone() }
    }
    fn publish(&self) -> (suites::MetaAddress, Vec<u8>) {
        let key = self.spending_point();
        let suites = self.receiver.keys.iter().map(|k| (k.id, k.pk.clone())).collect::<Vec<ViewKey>>();
        let meta = suites::MetaAddress {
            row_z: self.z.as_ref().map(row_z::Root::commitment),
            spends: vec![(SPEND_CLAIMED, key), (pqsap_wallet::spend::SPEND_EOA, key)],
            suites,
        };
        let bytes = meta.to_bytes().expect("lists of one to 255 entries");
        (meta, bytes)
    }
}

/// The pool's secrets, from which the pool crate builds its key tree.
pub struct PoolSecrets {
    /// The authority's one secret. Approves spends; never delegated.
    pub msk: Zeroizing<Bytes32>,
    /// The nullifying key. With the authority's public value it proves transfers and sees spends.
    pub nk: Zeroizing<Bytes32>,
    /// The viewing keys of the pool's notes, apart from the accounts' ones, and their public halves.
    pub view: (Vec<ScanKey>, Vec<ViewKey>),
}
