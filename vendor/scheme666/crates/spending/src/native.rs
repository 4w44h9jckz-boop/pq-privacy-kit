//! Native post-quantum accounts, modelled abstractly.
//!
//! Hegota's account designs are drafts: EIP-8141 frame transactions, a protocol keystore, and
//! two ways to install a key on an existing account, ethresear.ch 26508 (codeless accounts,
//! `setKey`) and 26495 / 26490 (a keystore-contract row plus `0xef0101` delegation). Their
//! encodings are not fixed, so this module carries **structure, not wire format**:
//!
//! - [`Tx`] is a frame transaction: PROOF frames ([`Proof`]), one VERIFY, one SENDER frame
//!   ([`Call`]).
//! - [`TxBody::sighash`] is a placeholder hash over the body, **not** EIP-8141's signature hash.
//! - [`VerifierId`] values are placeholders for the protocol's verifier identifiers.
//! - [`Installer`] abstracts over the two key-installation designs (open question Q-P).
//!   EIP-8141's draft (2026-12-22) now has a set-key operation that stores the key in the
//!   account and writes `0xef0101 ‖ DEFAULT_ACCOUNT`; [`Installer::KeystoreDelegation`]
//!   models its effect.
//!
//! [`migration_tx`] is the one function that builds the canonical migration transaction, for
//! an ordinary EOA and for a Row M stealth account alike: a claim is that transaction, with
//! nothing added.

use crate::profile::keccak;
use crate::{Address, Bytes32};

/// A protocol signature verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifierId {
    /// secp256k1 ECDSA, the legacy key of every EOA.
    Secp256k1,
    /// The hash-based verifier (leanSPHINCS; [`crate::pq::SlhDsaStandIn`] here).
    LeanSphincs,
    /// Row Z's claim verifier. Does not exist yet (phase 7).
    ZkClaim,
}

impl VerifierId {
    /// 20-byte identifier, as 26508's address form `keccak256(0x50 ‖ verifier ‖ pk)` takes
    /// it. **Placeholder values**, in the style of precompile addresses; the real identifiers
    /// and their width are fixed by the account design that ships.
    #[must_use]
    pub fn id(self) -> Address {
        let mut a = [0u8; 20];
        a[18] = 0x50;
        a[19] = match self {
            VerifierId::Secp256k1 => 0x01,
            VerifierId::LeanSphincs => 0x02,
            VerifierId::ZkClaim => 0xf4,
        };
        a
    }
}

/// 26508's codeless-account address: `keccak256(0x50 ‖ verifier ‖ pk)[12:]`.
#[must_use]
pub fn codeless_address(verifier: VerifierId, pk: &[u8]) -> Address {
    let h = keccak(&[&[0x50], &verifier.id(), pk]);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    a
}

/// How a key is installed on an existing account (open question Q-P).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installer {
    /// ethresear.ch 26508: `setKey(verifier, pk)`; the account stays codeless, its keystore
    /// record changes, ECDSA transactions become invalid, `ecrecover` with `r = 0` serves
    /// permits.
    SetKey,
    /// ethresear.ch 26495 / 26490: a keystore-contract row plus code
    /// `0xef0101 ‖ default_account` (EIP-7851 style), which disables ECDSA.
    KeystoreDelegation {
        /// The default account code the delegation points to.
        default_account: Address,
    },
}

/// The key an install call writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInstall {
    /// Which design installs it.
    pub installer: Installer,
    /// The new verifier.
    pub verifier: VerifierId,
    /// The new public key.
    pub pk: Vec<u8>,
}

/// The SENDER frame's call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// Install a key (the claim, or any later rotation).
    InstallKey(KeyInstall),
    /// Move value (the sweep, or any later spend).
    Transfer {
        /// Recipient.
        to: Address,
        /// Wei.
        value: u128,
        /// Calldata, for example a pool deposit.
        data: Vec<u8>,
    },
}

/// What a transaction commits to before any proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxBody {
    /// Chain id.
    pub chain_id: u64,
    /// The account that sends and pays.
    pub account: Address,
    /// Its nonce.
    pub nonce: u64,
    /// The fee, paid from the account's own balance (D9: the first spend is paid from the
    /// account).
    pub fee: u128,
    /// The SENDER frame.
    pub call: Call,
}

const DS_SIGHASH: &[u8] = b"pqsap/spend/placeholder-frame-sighash/v1";

impl TxBody {
    /// **Placeholder** signature hash: keccak256 over a fixed, unambiguous encoding of the
    /// body. EIP-8141 defines its own; every proof here signs this one instead.
    #[must_use]
    pub fn sighash(&self) -> Bytes32 {
        let mut enc = Vec::new();
        enc.extend_from_slice(&self.chain_id.to_be_bytes());
        enc.extend_from_slice(&self.account);
        enc.extend_from_slice(&self.nonce.to_be_bytes());
        enc.extend_from_slice(&self.fee.to_be_bytes());
        match &self.call {
            Call::InstallKey(k) => {
                enc.push(0x01);
                match &k.installer {
                    Installer::SetKey => enc.push(0x01),
                    Installer::KeystoreDelegation { default_account } => {
                        enc.push(0x02);
                        enc.extend_from_slice(default_account);
                    }
                }
                enc.extend_from_slice(&k.verifier.id());
                enc.extend_from_slice(&(k.pk.len() as u32).to_be_bytes());
                enc.extend_from_slice(&k.pk);
            }
            Call::Transfer { to, value, data } => {
                enc.push(0x02);
                enc.extend_from_slice(to);
                enc.extend_from_slice(&value.to_be_bytes());
                enc.extend_from_slice(&(data.len() as u32).to_be_bytes());
                enc.extend_from_slice(data);
            }
        }
        keccak(&[DS_SIGHASH, &enc])
    }
}

/// A PROOF frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Verifier that checks it.
    pub verifier: VerifierId,
    /// The public key or public input it is checked against: empty for secp256k1 (the key is
    /// recovered), the PQ public key for leanSPHINCS, `acct_commit` for a Row Z claim.
    pub public: Vec<u8>,
    /// Signature or proof bytes.
    pub data: Vec<u8>,
}

/// A frame transaction: PROOF frames, then VERIFY, then SENDER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    /// Body.
    pub body: TxBody,
    /// PROOF frames, in order.
    pub proofs: Vec<Proof>,
}

/// One frame, for display and for comparing transaction shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// PROOF frame under a verifier.
    Proof(VerifierId),
    /// VERIFY frame.
    Verify,
    /// SENDER frame installing a key.
    SenderInstallKey,
    /// SENDER frame moving value.
    SenderTransfer,
}

impl Tx {
    /// The frame sequence. Two transactions with the same shape and sizes are what §7 of the
    /// plan means by "the same transaction".
    #[must_use]
    pub fn shape(&self) -> Vec<Frame> {
        let mut f: Vec<Frame> = self.proofs.iter().map(|p| Frame::Proof(p.verifier)).collect();
        f.push(Frame::Verify);
        f.push(match self.body.call {
            Call::InstallKey(_) => Frame::SenderInstallKey,
            Call::Transfer { .. } => Frame::SenderTransfer,
        });
        f
    }

    /// Bytes the proofs carry: the part of the transaction that grows with post-quantum
    /// signatures.
    #[must_use]
    pub fn proof_bytes(&self) -> usize {
        self.proofs.iter().map(|p| p.public.len() + p.data.len()).sum()
    }
}

/// secp256k1 ECDSA over a 32-byte prehash: `r ‖ s ‖ v`, 65 bytes, low-`s`.
///
/// # Errors
///
/// [`crate::Error::InvalidKey`] if `sk` is not a valid scalar.
pub fn ecdsa_sign(sk: &Bytes32, prehash: &Bytes32) -> Result<Vec<u8>, crate::Error> {
    use k256::ecdsa::SigningKey;
    let key = SigningKey::from_bytes(sk.into()).map_err(|_| crate::Error::InvalidKey)?;
    let (sig, rec) = key
        .sign_prehash_recoverable(prehash)
        .map_err(|_| crate::Error::InvalidKey)?;
    let mut out = sig.to_bytes().to_vec();
    out.push(rec.to_byte());
    Ok(out)
}

/// The address an ECDSA proof recovers to, or `None` if it does not parse or recover.
#[must_use]
pub fn ecdsa_recover(prehash: &Bytes32, sig: &[u8]) -> Option<Address> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    if sig.len() != 65 {
        return None;
    }
    let s = Signature::from_slice(&sig[..64]).ok()?;
    if s.normalize_s().is_some() {
        return None; // high s: not canonical
    }
    let rec = RecoveryId::from_byte(sig[64])?;
    let vk = VerifyingKey::recover_from_prehash(prehash, &s, rec).ok()?;
    let point = vk.to_encoded_point(false);
    let h = keccak(&[&point.as_bytes()[1..]]);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    Some(a)
}

/// The canonical migration transaction of an existing EOA to a post-quantum key:
///
/// ```text
/// PROOF   secp256k1   (the EOA's key, over the sighash)
/// PROOF   leanSPHINCS (the new key, over the sighash: proof of possession)
/// VERIFY
/// SENDER  install (verifier, new_pk)
/// ```
///
/// The same function serves an ordinary EOA and a Row M claim, which is the point: a claim is
/// this transaction, with nothing added (D14).
///
/// # Errors
///
/// [`crate::Error::InvalidKey`] if `ecdsa_sk` is not a valid scalar.
pub fn migration_tx(
    body_without_call: (u64, Address, u64, u128),
    ecdsa_sk: &Bytes32,
    install: KeyInstall,
    pq_sign: impl FnOnce(&Bytes32) -> Vec<u8>,
) -> Result<Tx, crate::Error> {
    let (chain_id, account, nonce, fee) = body_without_call;
    let new_pk = install.pk.clone();
    let new_verifier = install.verifier;
    let body = TxBody { chain_id, account, nonce, fee, call: Call::InstallKey(install) };
    let h = body.sighash();
    let proofs = vec![
        Proof { verifier: VerifierId::Secp256k1, public: Vec::new(), data: ecdsa_sign(ecdsa_sk, &h)? },
        Proof { verifier: new_verifier, public: new_pk, data: pq_sign(&h) },
    ];
    Ok(Tx { body, proofs })
}

/// A transaction from an account that already has a post-quantum key.
pub fn pq_tx(body: TxBody, pk: Vec<u8>, pq_sign: impl FnOnce(&Bytes32) -> Vec<u8>) -> Tx {
    let h = body.sighash();
    Tx { body, proofs: vec![Proof { verifier: VerifierId::LeanSphincs, public: pk, data: pq_sign(&h) }] }
}
