//! Row M (`spend_id 0x03`, proposed): classical bootstrap, migrate on first claim.
//!
//! ```text
//! payment          claim (one tx, nonce 0)                 sweep (later, separate tx)
//! codeless EOA ──▶ PROOF secp256k1   (stealth_sk)     ──▶ PROOF leanSPHINCS (pq_sk)
//! address(         PROOF leanSPHINCS (pq_pk)              VERIFY
//!  stealth_pk)     VERIFY                                 SENDER transfer / pool deposit
//!                  SENDER install(LEANSPHINCS, pq_pk)
//! ```
//!
//! - **Address**: `0x01`'s, `address(stealth_pk)`. A sender pays a Row M receiver exactly as
//!   it pays a `0x01` one, and every existing ERC-8441 / ERC-5564 stealth EOA can be claimed
//!   under Row M in place.
//! - **Bootstrap key**: `stealth_sk`, from whichever viewing layer matched the payment, used
//!   exactly once, in the claim.
//! - **Per-account PQ key** ([`account_seed`]):
//!
//!   ```text
//!   prk  = HKDF-Extract(salt = "pqsap/spend/acct-key/v1", ikm = pq_master)
//!   seed = HKDF-Expand(prk, info = u8(len(LABEL)) ‖ LABEL ‖ ss, L = SEED_BYTES)
//!   ```
//!
//!   `pq_master` comes from the wallet seed and from no elliptic-curve key
//!   ([`crate::wallet`]); `LABEL` names the PQ scheme. Unique per account, recoverable from
//!   the seed, stateless.
//! - **Claim** = [`crate::native::migration_tx`], nothing added.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::native::{self, Call, Installer, KeyInstall, Tx, TxBody, VerifierId};
use crate::pq::PqScheme;
use crate::wallet::PqMaster;
use crate::{Address, Bytes32, Error};

const DS_ACCT_KEY: &[u8] = b"pqsap/spend/acct-key/v1";

/// A matched payment's classical key, from any viewing layer.
pub struct Bootstrap {
    address: Address,
    stealth_sk: Zeroizing<Bytes32>,
}

impl Bootstrap {
    /// Take `stealth_sk` from the viewing layer that matched the payment and check that it
    /// controls `address`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] if `stealth_sk` is not a valid scalar, [`Error::KeyMismatch`] if
    /// its address is not `address`.
    pub fn new(address: Address, stealth_sk: Zeroizing<Bytes32>) -> Result<Self, Error> {
        let pk = pqsa_ec::public_point(&stealth_sk)?;
        if pqsa_ec::address_of(&pk) != address {
            return Err(Error::KeyMismatch);
        }
        Ok(Self { address, stealth_sk })
    }

    /// Under the agile-suites profile: `stealth_sk = spending_sk + H(ss)`.
    ///
    /// # Errors
    ///
    /// As [`crate::profile::stealth_sk`].
    pub fn from_profile(spending_sk: &Bytes32, ss: &Bytes32) -> Result<Self, Error> {
        let sk = crate::profile::stealth_sk(spending_sk, ss)?;
        let address = pqsa_ec::address_of(&pqsa_ec::public_point(&sk)?);
        Ok(Self { address, stealth_sk: sk })
    }

    /// The stealth address.
    #[must_use]
    pub fn address(&self) -> Address {
        self.address
    }
}

/// The per-account PQ keygen seed, `SEED_BYTES` long.
#[must_use]
pub fn account_seed<P: PqScheme>(pq_master: &PqMaster, ss: &Bytes32) -> Zeroizing<Vec<u8>> {
    assert!(P::LABEL.len() <= 255);
    let mut info = Vec::with_capacity(1 + P::LABEL.len() + 32);
    info.push(P::LABEL.len() as u8);
    info.extend_from_slice(P::LABEL);
    info.extend_from_slice(ss);
    let mut out = Zeroizing::new(vec![0u8; P::SEED_BYTES]);
    Hkdf::<Sha256>::new(Some(DS_ACCT_KEY), &pq_master.0)
        .expand(&info, &mut out)
        .expect("SEED_BYTES is at most 255 * 32");
    out
}

/// One stealth account's post-quantum key.
pub struct AccountKey<P: PqScheme> {
    /// The account it belongs to.
    pub address: Address,
    sk: P::SigningKey,
    /// Its public key, as the keystore record holds it.
    pub pk: Vec<u8>,
}

impl<P: PqScheme> AccountKey<P> {
    /// Derive the key of the account at `address`, paid with secret `ss`.
    #[must_use]
    pub fn derive(pq_master: &PqMaster, address: Address, ss: &Bytes32) -> Self {
        let seed = account_seed::<P>(pq_master, ss);
        let sk = P::keygen(&seed);
        let pk = P::public_key(&sk);
        Self { address, sk, pk }
    }

    /// Sign a sighash.
    #[must_use]
    pub fn sign(&self, h: &Bytes32) -> Vec<u8> {
        P::sign(&self.sk, h)
    }
}

/// The claim: the canonical migration transaction, nonce 0, fee from the account.
///
/// # Errors
///
/// [`Error::KeyMismatch`] if `key` belongs to another account.
pub fn claim<P: PqScheme>(
    boot: &Bootstrap,
    key: &AccountKey<P>,
    chain_id: u64,
    installer: Installer,
    fee: u128,
) -> Result<Tx, Error> {
    if key.address != boot.address {
        return Err(Error::KeyMismatch);
    }
    let install = KeyInstall { installer, verifier: VerifierId::LeanSphincs, pk: key.pk.clone() };
    native::migration_tx((chain_id, boot.address, 0, fee), &boot.stealth_sk, install, |h| key.sign(h))
}

/// A later spend from a claimed account: the sweep, or anything after it.
#[must_use]
pub fn spend<P: PqScheme>(
    key: &AccountKey<P>,
    chain_id: u64,
    nonce: u64,
    fee: u128,
    to: Address,
    value: u128,
    data: Vec<u8>,
) -> Tx {
    let body = TxBody { chain_id, account: key.address, nonce, fee, call: Call::Transfer { to, value, data } };
    native::pq_tx(body, key.pk.clone(), |h| key.sign(h))
}
