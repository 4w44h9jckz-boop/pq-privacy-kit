//! A simulated chain, standing in for a Hegota devnet until one runs frame transactions.
//!
//! It enforces only the rules the spending rows depend on:
//!
//! - an account with no installed key is authorised by secp256k1 ECDSA (an EOA), or, for a
//!   Row Z address, by a claim proof against its `acct_commit`;
//! - an install needs a proof of possession by the new key;
//! - once a key is installed, ECDSA no longer authorises the account;
//! - the ECDSA cutoff ([`EcdsaPolicy`]), with or without the exemption for never-seen keys
//!   that Row M needs (D15, D20);
//! - fees and values come out of the account's balance; the nonce increments.
//!
//! Gas, sizes and encodings are not modelled; see `docs/cost.md`.

use std::collections::HashMap;

use crate::native::{self, Call, Proof, Tx, VerifierId, codeless_address};
use crate::pq::PqScheme;
use crate::row_z::{ClaimPublic, InsecureClearProof};
use crate::{Address, Error};

/// The protocol's rule for ECDSA after a quantum computer is feared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaPolicy {
    /// Before the cutoff: ECDSA authorises any account without an installed key.
    Allowed,
    /// After the cutoff, with the exemption Row M asks for: ECDSA authorises only an install
    /// from an account whose key has never been seen (nonce 0, no code, no installed key).
    CutoffExemptNeverSeen,
    /// After a cutoff with no exemption: ECDSA authorises nothing. Row M payments stop; Row Z
    /// still works.
    CutoffStrict,
}

/// Why the simulated chain refused a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Wrong nonce.
    Nonce,
    /// Balance below fee plus value.
    Balance,
    /// No proof authorises the account.
    NotAuthorised,
    /// The account has an installed key; ECDSA no longer counts.
    EcdsaDisabled,
    /// ECDSA after the cutoff, and the exemption does not apply.
    EcdsaCutoff,
    /// An install without a valid proof of possession by the new key.
    NoProofOfPossession,
    /// A Row Z claim proof that is not an install, or does not verify.
    BadClaim,
}

/// An account's authorisation state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    /// No key installed: an EOA (ECDSA) or a codeless address not yet claimed.
    Implicit,
    /// A key installed by `setKey` or a keystore row.
    Installed {
        /// Verifier.
        verifier: VerifierId,
        /// Public key.
        pk: Vec<u8>,
    },
}

/// One account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// Wei.
    pub balance: u128,
    /// Nonce.
    pub nonce: u64,
    /// Key state.
    pub key: KeyState,
}

impl Default for Account {
    fn default() -> Self {
        Self { balance: 0, nonce: 0, key: KeyState::Implicit }
    }
}

/// The chain, generic over the PQ scheme its hash-based verifier runs.
pub struct Chain<P: PqScheme> {
    /// Chain id.
    pub chain_id: u64,
    /// ECDSA rule.
    pub policy: EcdsaPolicy,
    accounts: HashMap<Address, Account>,
    _p: core::marker::PhantomData<P>,
}

impl<P: PqScheme> Chain<P> {
    /// An empty chain.
    #[must_use]
    pub fn new(chain_id: u64, policy: EcdsaPolicy) -> Self {
        Self { chain_id, policy, accounts: HashMap::new(), _p: core::marker::PhantomData }
    }

    /// Credit an address (a payment, or a faucet).
    pub fn credit(&mut self, to: Address, value: u128) {
        self.accounts.entry(to).or_default().balance += value;
    }

    /// An account's state; default if never touched.
    #[must_use]
    pub fn account(&self, a: &Address) -> Account {
        self.accounts.get(a).cloned().unwrap_or_default()
    }

    /// Check and apply a transaction.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] naming the rule.
    pub fn apply(&mut self, tx: &Tx) -> Result<(), Error> {
        let b = &tx.body;
        let acct = self.account(&b.account);
        if b.chain_id != self.chain_id || b.nonce != acct.nonce {
            return Err(Error::Refused(Refusal::Nonce));
        }
        let value = match &b.call {
            Call::Transfer { value, .. } => *value,
            Call::InstallKey(_) => 0,
        };
        if acct.balance < b.fee.saturating_add(value) {
            return Err(Error::Refused(Refusal::Balance));
        }
        let h = b.sighash();
        self.authorise(tx, &acct, &h).map_err(Error::Refused)?;

        // Install: proof of possession by the new key, then write it.
        let mut new_key = acct.key.clone();
        if let Call::InstallKey(k) = &b.call {
            let pop = tx.proofs.iter().any(|p| {
                p.verifier == k.verifier && p.public == k.pk && verify_pq::<P>(p, &h)
            });
            if !pop || k.verifier != VerifierId::LeanSphincs {
                return Err(Error::Refused(Refusal::NoProofOfPossession));
            }
            new_key = KeyState::Installed { verifier: k.verifier, pk: k.pk.clone() };
        }

        let a = self.accounts.entry(b.account).or_default();
        a.balance -= b.fee + value;
        a.nonce += 1;
        a.key = new_key;
        if let Call::Transfer { to, value, .. } = &b.call {
            self.accounts.entry(*to).or_default().balance += *value;
        }
        Ok(())
    }

    fn authorise(&self, tx: &Tx, acct: &Account, h: &[u8; 32]) -> Result<(), Refusal> {
        let b = &tx.body;
        match &acct.key {
            KeyState::Installed { verifier, pk } => {
                if tx.proofs.iter().any(|p| p.verifier == *verifier && &p.public == pk && verify_pq::<P>(p, h)) {
                    return Ok(());
                }
                if tx.proofs.iter().any(|p| p.verifier == VerifierId::Secp256k1) {
                    return Err(Refusal::EcdsaDisabled);
                }
                Err(Refusal::NotAuthorised)
            }
            KeyState::Implicit => {
                // Row Z: a claim proof against the address's commitment.
                if let Some(p) = tx.proofs.iter().find(|p| p.verifier == VerifierId::ZkClaim) {
                    let Call::InstallKey(k) = &b.call else { return Err(Refusal::BadClaim) };
                    let Ok(commit) = <[u8; 32]>::try_from(p.public.as_slice()) else {
                        return Err(Refusal::BadClaim);
                    };
                    if codeless_address(VerifierId::ZkClaim, &commit) != b.account {
                        return Err(Refusal::BadClaim);
                    }
                    let public = ClaimPublic { acct_commit: commit, sighash: h.to_vec(), new_pk: k.pk.clone() };
                    return if InsecureClearProof::verify(&public, &p.data) { Ok(()) } else { Err(Refusal::BadClaim) };
                }
                // An EOA: ECDSA, subject to the cutoff.
                let ok = tx.proofs.iter().any(|p| {
                    p.verifier == VerifierId::Secp256k1 && native::ecdsa_recover(h, &p.data) == Some(b.account)
                });
                if !ok {
                    return Err(Refusal::NotAuthorised);
                }
                match self.policy {
                    EcdsaPolicy::Allowed => Ok(()),
                    EcdsaPolicy::CutoffExemptNeverSeen
                        if acct.nonce == 0 && matches!(b.call, Call::InstallKey(_)) => Ok(()),
                    _ => Err(Refusal::EcdsaCutoff),
                }
            }
        }
    }
}

fn verify_pq<P: PqScheme>(p: &Proof, h: &[u8; 32]) -> bool {
    p.verifier == VerifierId::LeanSphincs && P::verify(&p.public, h, &p.data)
}
