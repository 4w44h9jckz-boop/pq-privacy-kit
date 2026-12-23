//! The pool in a wallet: the receiver's keys and address ([`PoolKeys`], [`PoolAddress`]), the spending row
//! a note is paid by ([`PoolNote`]), the authority of one secret ([`OneSecret`]), and a proof as the
//! authorization a leanPCS proof frame carries ([`authorization`]).
//!
//! A note travels as the agile suites deliver it (`pqkit_viewing::suites`): the sender draws a secret for
//! one of the receiver's viewing keys, the note's randomness comes from that secret, and the sealed note is
//! `token ‖ amount`. The pool's event carries the envelope next to the note.
use crate::{
    note,
    prover::{Approvals, split},
    statement::{Created, Spent},
};
use pqkit_carrier::frame::LEANPCS_VERIFIER;
use pqkit_interfaces::{
    Bytes32, Error, Family, Secret, TxDigest,
    authority::Authority,
    carrier::Authorization,
    keys::KeyTree,
    membership::Path,
    proof::prove_private,
    spending::{Notes, Spending},
    viewing::Note,
};
use pqkit_keys::PoolSecrets;
use pqkit_viewing::suites::{ScanKey, ViewKey};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

/// The family of secrets the row takes: those the agile suites deliver.
pub const FAMILY: Family = Family("pqsap/v1");
/// The row's id in a profile.
pub const ROW: u8 = 0xf6;
/// The prefix of a note's randomness.
pub const NOTE_RANDOM: &[u8] = b"pqkit/pool/note-random/v1";
/// The sealed note's plaintext: the token, then the amount as 16 big-endian bytes.
pub const TERMS_BYTES: usize = 48;
/// The token word of ether.
pub const ETHER: Bytes32 = [0; 32];

/// What a note holds besides its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Value {
    /// The token's address after 12 zero bytes; zero for ether.
    pub token: Bytes32,
    /// The amount.
    pub amount: u128,
}

/// A note's randomness: `SHA3-256("pqkit/pool/note-random/v1" ‖ ss)`, so that sender and receiver both
/// derive it from the payment's secret.
///
/// # Errors
///
/// [`Error::WrongFamily`] for a secret of another family.
pub fn note_random(s: &Secret) -> Result<Bytes32, Error> {
    Ok(Sha3_256::new().chain_update(NOTE_RANDOM).chain_update(s.expose(FAMILY)?).finalize().into())
}

/// The row a note is paid by: the target is the note itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct PoolNote;

impl Spending for PoolNote {
    const FAMILY: Family = FAMILY;
    const ROW: u8 = ROW;
    type Key = Bytes32;
    type Terms = Value;

    fn target(&self, mpk: &Bytes32, s: &Secret, v: &Value) -> Result<Vec<u8>, Error> {
        Ok(note::note(&note::npk(mpk, &note_random(s)?), &v.token, v.amount).to_vec())
    }

    fn bind(&self, _: &Bytes32, s: &Secret, shown: &[u8]) -> Result<Vec<u8>, Error> {
        s.expose(FAMILY)?;
        Ok(shown.to_vec())
    }

    fn write_terms(&self, v: &Value) -> Vec<u8> {
        [&v.token[..], &v.amount.to_be_bytes()].concat()
    }

    fn read_terms(&self, n: &Note) -> Option<Value> {
        let Note::Opened(b) = n else { return None };
        let (token, amount) = b.split_first_chunk::<32>()?;
        Some(Value { token: *token, amount: u128::from_be_bytes(amount.try_into().ok()?) })
    }
}

impl Notes for PoolNote {
    type Prover = ProverKey;
    type Created = Created;
    type Spent = Spent;

    fn created(&self, mpk: &Bytes32, s: &Secret, v: &Value) -> Result<Created, Error> {
        Ok(Created { npk: note::npk(mpk, &note_random(s)?), amount: v.amount })
    }

    fn spent(&self, s: &Secret, v: &Value, path: Path) -> Result<Spent, Error> {
        Ok(Spent { random: note_random(s)?, amount: v.amount, path })
    }

    fn nullifier(&self, p: &ProverKey, index: u64) -> Bytes32 {
        note::nullifier(&p.nk, index)
    }
}

/// What proves transfers and sees which notes are spent: the authority's value and the nullifying key.
/// It cannot approve a spend.
pub struct ProverKey {
    /// The authority's public value, `A`.
    pub authority: Bytes32,
    /// The nullifying key.
    pub nk: Zeroizing<Bytes32>,
}

impl ProverKey {
    /// The master public key.
    #[must_use]
    pub fn mpk(&self) -> Bytes32 {
        note::mpk(&self.authority, &self.nk)
    }
}

/// What a sender needs to pay into the pool: the master public key and the viewing keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolAddress {
    /// The master public key.
    pub mpk: Bytes32,
    /// Viewing keys, most preferred first.
    pub view: Vec<ViewKey>,
}

impl PoolAddress {
    /// `mpk ‖ n ‖ (suite ‖ length ‖ key) × n`, with a 1-byte count and 2-byte big-endian lengths.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for no key, more than 255, or a key over 65,535 bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let n = u8::try_from(self.view.len()).ok().filter(|n| *n > 0).ok_or(Error::Malformed)?;
        let mut out = [&self.mpk[..], &[n]].concat();
        for (id, pk) in &self.view {
            let len = u16::try_from(pk.len()).map_err(|_| Error::Malformed)?;
            out.extend([&[*id][..], &len.to_be_bytes(), pk].concat());
        }
        Ok(out)
    }

    /// Reads [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for anything else.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let (mpk, rest) = b.split_first_chunk::<32>().ok_or(Error::Malformed)?;
        let (n, mut rest) = rest.split_first().ok_or(Error::Malformed)?;
        let mut view = Vec::with_capacity(usize::from(*n));
        for _ in 0..*n {
            let (head, tail) = rest.split_first_chunk::<3>().ok_or(Error::Malformed)?;
            let (pk, tail) =
                tail.split_at_checked(usize::from(u16::from_be_bytes([head[1], head[2]]))).ok_or(Error::Malformed)?;
            view.push((head[0], pk.to_vec()));
            rest = tail;
        }
        (*n > 0 && rest.is_empty()).then_some(Self { mpk: *mpk, view }).ok_or(Error::Malformed)
    }
}

/// A wallet's pool keys, from the secrets the key tree gives it.
pub struct PoolKeys(pub PoolSecrets);

impl KeyTree for PoolKeys {
    type Scan = Vec<ScanKey>;
    type Prove = ProverKey;
    type Spend = Zeroizing<Bytes32>;
    type Public = PoolAddress;

    fn scan(&self) -> Vec<ScanKey> {
        self.0.view.0.clone()
    }

    fn prove(&self) -> ProverKey {
        ProverKey { authority: note::authority(&self.0.msk), nk: self.0.nk.clone() }
    }

    fn spend(&self) -> Zeroizing<Bytes32> {
        self.0.msk.clone()
    }

    fn publish(&self) -> (PoolAddress, Vec<u8>) {
        let address = PoolAddress { mpk: self.prove().mpk(), view: self.0.view.1.clone() };
        let bytes = address.to_bytes().expect("the key tree lists one to 255 suites");
        (address, bytes)
    }
}

/// The authority of one secret, approving with a leanPCS proof.
pub struct OneSecret<'a>(pub &'a Approvals);

impl Authority for OneSecret<'_> {
    type Holder = Zeroizing<Bytes32>;

    fn value(&self, msk: &Zeroizing<Bytes32>) -> Bytes32 {
        note::authority(msk)
    }

    fn commit(&self, authority: &Bytes32, salt: &Bytes32) -> Bytes32 {
        note::auth(salt, authority)
    }

    /// The approval for `tx`, whose first 32 bytes are the bound. The witness is copied once, into a
    /// value this function erases.
    fn approve(&self, msk: &Zeroizing<Bytes32>, salt: &Bytes32, tx: &TxDigest) -> Result<Authorization, Error> {
        let auth = self.commit(&self.value(msk), salt);
        let witness = Zeroizing::new([**msk, *salt]);
        let proof = prove_private(self.0, &auth, &(witness[0], witness[1]), tx)?;
        authorization(self.0.system().piop(), &auth, tx, &proof)
    }
}

/// A leanPCS proof as the authorization its frame takes: verifier `LEANPCS_VERIFIER`, public values the
/// claim's key and message (`piop`'s word, `y`, the bound), and data the frame's proof then the statement's
/// file. `pqkit_carrier::frame::Slot::leanpcs` makes the slot it fits.
///
/// # Errors
///
/// [`Error::Malformed`] for a proof shorter than a frame.
pub fn authorization(piop: [u8; 20], y: &Bytes32, tx: &TxDigest, proof: &[u8]) -> Result<Authorization, Error> {
    let (frame, file) = split(proof).ok_or(Error::Malformed)?;
    Ok(Authorization {
        verifier: LEANPCS_VERIFIER.to_vec(),
        public: [&note::address_word(&piop)[..], y, &tx.word()].concat(),
        tx: *tx,
        data: [&frame[98..], file].concat(),
    })
}
