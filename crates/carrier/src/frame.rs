//! EIP-8141 frame transactions: one proof frame for each authorization, then the frames that act.
//!
//! The authorizations are bound to the 40-byte signature hash, which elides every proof but keeps its
//! claim and its length. So the call fixes, before anything is signed, which claims the transaction
//! will prove ([`Slot`]) and how long each proof is. A secp256k1 authorization signs the first 32
//! bytes, a leanSPHINCS one all 40.
//!
//! A leanPCS proof frame ([`Slot::leanpcs`]) claims a message of its own, a statement's public values and
//! the bound they were proved for, and holds the statement and the transcript. Its statement's file does
//! not go in the transaction: [`FrameTx::package_with_files`] hands it back, for whoever aggregates the
//! block.
//!
//! Two carriers take the same call and the same authorizations, because the signature hash elides every
//! proof anyway. [`FrameTx`] puts each proof in its frame. [`Aggregated`] carries each leanSPHINCS frame
//! elided, as the draft's `elide` writes it, and hands its proof, with the statement files, to whoever
//! builds the block, in a wrapper beside the transaction. The block's aggregate then proves them once,
//! and the transaction pays [`STRIPPED_GAS`] for each stripped proof instead of the floor on its bytes.
use crate::rlp::{Rlp, uint};
use pqkit_interfaces::{
    Error, TxDigest,
    carrier::{Authorization, Carrier},
};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// An address.
pub type Address = [u8; 20];

const fn short(n: u16) -> Address {
    let mut a = [0; 20];
    a[18] = (n >> 8) as u8;
    a[19] = n as u8;
    a
}

/// `SECP256K1_VERIFIER`, provisional.
pub const SECP256K1_VERIFIER: Address = short(0x81a1);
/// `LEANSPHINCS_VERIFIER`, provisional.
pub const LEANSPHINCS_VERIFIER: Address = short(0x81a3);
/// `LEANPCS_VERIFIER`. The leanPCS draft leaves the address open; this is the one its model uses.
pub const LEANPCS_VERIFIER: Address = short(0x12);
/// `PCS_GAS`, paid for each leanPCS proof frame beside the frames' gas and the floor.
pub const PCS_GAS: u64 = 5_000;
/// A leanPCS frame's bytes after its claim: the 40-byte statement and the 248-byte transcript.
pub const LEANPCS_PROOF: u32 = 288;
/// The verifiers whose proofs [`Aggregated`] strips: leanSPHINCS, the one signature EIP-8288 aggregates.
/// secp256k1 proofs stay: 65 bytes cost less on the floor than a dependency would.
pub const STRIPPABLE: [Address; 1] = [LEANSPHINCS_VERIFIER];
/// What a stripped proof costs beside its frame's gas: EIP-8288's `dependency_proof_gas` for one
/// leanSPHINCS dependency.
pub const STRIPPED_GAS: u64 = 30_000;
/// The leanPCS draft's `LEANPCS_SCHEME`, which starts a statement's dependency record.
pub const LEANPCS_SCHEME: u8 = 0x12;
/// The leanPCS draft's `PCS_VK_HASH`, which it leaves open: zero here.
pub const PCS_VK_HASH: [u8; 32] = [0; 32];
/// Approval of payment and execution, for a `VERIFY` frame.
pub const APPROVE_ALL: u8 = 0x3;
/// The atomic batch flag.
pub const ATOMIC_BATCH: u8 = 0x4;

/// A frame's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// As `ENTRY_POINT`.
    Default = 0,
    /// Validation.
    Verify = 1,
    /// As the sender.
    Sender = 2,
}

/// A frame that acts. Proof frames come from [`Slot`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Its mode.
    pub mode: Mode,
    /// Approval scope or atomic batch.
    pub flags: u8,
    /// `None` is the sender.
    pub target: Option<Address>,
    /// Its execution gas.
    pub gas: u64,
    /// Wei.
    pub value: u128,
    /// Calldata.
    pub data: Vec<u8>,
}

impl Frame {
    /// The default code's check of the sender's key, approving execution and payment.
    #[must_use]
    pub fn verify() -> Self {
        Self { mode: Mode::Verify, flags: APPROVE_ALL, target: None, gas: 10_000, value: 0, data: vec![] }
    }

    /// A call from the sender.
    #[must_use]
    pub fn call(target: Address, value: u128, gas: u64, data: Vec<u8>) -> Self {
        Self { mode: Mode::Sender, flags: 0, target: Some(target), gas, value, data }
    }

    /// The default code's set-key operation, installing `installs` (`verifier ‖ key`).
    #[must_use]
    pub fn set_key(installs: &[u8]) -> Self {
        Self {
            mode: Mode::Sender,
            flags: 0,
            target: None,
            gas: 60_000,
            value: 0,
            data: [&[0x01][..], installs].concat(),
        }
    }

    /// A `DEFAULT` frame: the entry point calls `target` with `data`. An account's first transaction can
    /// deploy it this way, through EIP-7997's factory, before the account validates.
    #[must_use]
    pub fn entry_point(target: Address, gas: u64, data: Vec<u8>) -> Self {
        Self { mode: Mode::Default, flags: 0, target: Some(target), gas, value: 0, data }
    }

    /// The sender's own code validating, given `data`, and approving execution and payment with
    /// `APPROVE`.
    #[must_use]
    pub fn verify_code(gas: u64, data: Vec<u8>) -> Self {
        Self { gas, data, ..Self::verify() }
    }
}

/// A claim the transaction will prove: the verifier, the key, the message, and the length of the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// The verifier.
    pub verifier: Address,
    /// The key, as the claim holds it.
    pub key: Vec<u8>,
    /// The message, as the claim holds it: 32 or 40 zero bytes stand for the signature hash of that
    /// length. Key and message together are at most 128 bytes, `HASCLAIM`'s limit.
    pub msg: Vec<u8>,
    /// The proof's length in the frame.
    pub proof: u32,
    /// The frame's gas.
    pub gas: u64,
}

impl Slot {
    /// The slot for a key under one of the draft's protocol verifiers. [`None`] for another verifier.
    #[must_use]
    pub fn native(verifier: &[u8], key: &[u8]) -> Option<Self> {
        let verifier: Address = verifier.try_into().ok()?;
        let (msg, proof, gas) = match verifier {
            SECP256K1_VERIFIER if key.len() == 32 => (32, 65, 3_100),
            LEANSPHINCS_VERIFIER if key.len() == 40 => (40, 6_772, 23_600),
            _ => return None,
        };
        Some(Self { verifier, key: key.to_vec(), msg: vec![0; msg], proof, gas })
    }

    /// A leanPCS proof frame: the PIOP contract at `piop` returns a statement for the public values `y`
    /// proved for `bound`. The key is the contract's address, then its 12-byte `piop_key`, zeros for
    /// none. `gas` covers the contract's run; the chain charges what it uses.
    #[must_use]
    pub fn leanpcs(piop: Address, y: &[u8; 32], bound: &[u8; 32], gas: u64) -> Self {
        Self {
            verifier: LEANPCS_VERIFIER,
            key: [&piop[..], &[0; 12]].concat(),
            msg: [&y[..], bound].concat(),
            proof: LEANPCS_PROOF,
            gas,
        }
    }

    /// Whether the message is the signature hash, so that an authorization signs the transaction.
    fn signs(&self) -> bool {
        matches!(self.msg.len(), 32 | 40) && self.msg.iter().all(|b| *b == 0)
    }

    /// Whether the floor counts the proof's bytes at the lower rate.
    fn native_proof(&self) -> bool {
        [SECP256K1_VERIFIER, LEANSPHINCS_VERIFIER].contains(&self.verifier)
    }

    /// What an authorization for this slot holds as its public values: the key, or for a message of
    /// its own, the key and the message.
    #[must_use]
    pub fn public(&self) -> Vec<u8> {
        if self.signs() { self.key.clone() } else { [&self.key[..], &self.msg].concat() }
    }

    fn claim(&self) -> Vec<u8> {
        [&[self.key.len() as u8, self.msg.len() as u8][..], &self.key, &self.msg].concat()
    }

    /// The claim as the verifier checks it, the signature hash in place of a zero message.
    fn resolved(&self, digest: &TxDigest) -> Vec<u8> {
        let mut claim = self.claim();
        if self.signs() {
            let at = 2 + self.key.len();
            claim[at..].copy_from_slice(&digest.0[..self.msg.len()]);
        }
        claim
    }

    /// Whether [`Aggregated`] strips its proof.
    fn stripped(&self) -> bool {
        STRIPPABLE.contains(&self.verifier)
    }

    fn frame(&self, proof: Option<&[u8]>) -> Rlp {
        let (flags, data) = match proof {
            Some(p) => (0, [self.claim(), p.to_vec()].concat()),
            None => (0x40, [self.claim(), self.proof.to_be_bytes().to_vec()].concat()),
        };
        frame_rlp(3, flags, Some(&self.verifier), self.gas, 0, data)
    }
}

fn frame_rlp(mode: u8, flags: u8, target: Option<&Address>, gas: u64, value: u128, data: Vec<u8>) -> Rlp {
    Rlp::List(vec![
        uint(mode.into()),
        uint(flags.into()),
        Rlp::Bytes(target.map(|t| t.to_vec()).unwrap_or_default()),
        Rlp::List(vec![uint(gas.into()), uint(0)]),
        uint(value),
        Rlp::Bytes(data),
    ])
}

/// A frame transaction before its proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The chain.
    pub chain_id: u64,
    /// The sender's nonce.
    pub nonce: u64,
    /// The sender.
    pub sender: Address,
    /// The claims it proves, in this order, ahead of the other frames.
    pub slots: Vec<Slot>,
    /// The frames that act.
    pub frames: Vec<Frame>,
    /// `fees.max_fee`.
    pub max_fee: u128,
    /// `fees.max_priority_fee_per_gas`.
    pub max_priority_fee_per_gas: u128,
    /// Blob versioned hashes.
    pub blob_hashes: Vec<[u8; 32]>,
}

impl Call {
    /// The transaction, each slot with its proof or elided.
    fn rlp(&self, proofs: &[Option<&[u8]>]) -> Vec<u8> {
        let mut frames: Vec<Rlp> = self.slots.iter().zip(proofs).map(|(s, p)| s.frame(*p)).collect();
        frames.extend(
            self.frames
                .iter()
                .map(|f| frame_rlp(f.mode as u8, f.flags, f.target.as_ref(), f.gas, f.value, f.data.clone())),
        );
        let tx = Rlp::List(vec![
            uint(self.chain_id.into()),
            Rlp::List(vec![]),
            uint(self.nonce.into()),
            Rlp::Bytes(self.sender.to_vec()),
            Rlp::List(frames),
            Rlp::List(vec![uint(self.max_fee), uint(self.max_priority_fee_per_gas)]),
            Rlp::List(self.blob_hashes.iter().map(|h| Rlp::Bytes(h.to_vec())).collect()),
        ]);
        let mut out = vec![0x06];
        tx.encode(&mut out);
        out
    }

    /// The most gas the transaction may use with every proof in its frame: what a payer has to hold at
    /// `base_fee`, with a tip of zero, is this times the base fee.
    #[must_use]
    pub fn max_gas(&self) -> u64 {
        self.gas(false)
    }

    /// The most gas it may use carried by [`Aggregated`], its leanSPHINCS proofs stripped. A call whose
    /// `max_fee` covers only this cannot travel inline.
    #[must_use]
    pub fn max_gas_aggregated(&self) -> u64 {
        self.gas(true)
    }

    fn gas(&self, aggregated: bool) -> u64 {
        let tokens = |d: &[u8]| d.iter().map(|b| if *b == 0 { 1u64 } else { 4 }).sum::<u64>();
        let n = (self.slots.len() + self.frames.len()) as u64;
        let mut standard = 9_000 + 475 * n;
        let mut floor = 9_000;
        let mut dependencies = 0;
        for s in &self.slots {
            let claim = s.claim();
            let stripped = aggregated && s.stripped();
            let mut encoded = Vec::new();
            if stripped {
                standard += 4 * (tokens(&claim) + 4 * 4) + s.gas;
                s.frame(None).encode(&mut encoded);
                floor += 64 * encoded.len() as u64;
                dependencies += STRIPPED_GAS;
                continue;
            }
            standard += 4 * (tokens(&claim) + 4 * u64::from(s.proof)) + s.gas;
            s.frame(Some(&vec![0; s.proof as usize])).encode(&mut encoded);
            let native = if s.native_proof() { u64::from(s.proof) } else { 0 };
            floor += 64 * (encoded.len() as u64 - native) + 48 * native;
            if s.verifier == LEANPCS_VERIFIER {
                dependencies += PCS_GAS;
            }
        }
        for f in &self.frames {
            standard += 4 * tokens(&f.data)
                + f.gas
                + if f.value > 0 && f.target.is_some_and(|t| t != self.sender) { 6_000 } else { 0 };
            let mut encoded = Vec::new();
            frame_rlp(f.mode as u8, f.flags, f.target.as_ref(), f.gas, f.value, f.data.clone()).encode(&mut encoded);
            floor += 64 * encoded.len() as u64;
        }
        standard.max(floor) + dependencies
    }

    /// What the payer pays at most with every proof inline, with a tip of zero.
    #[must_use]
    pub fn max_cost(&self, base_fee: u128, blob_base_fee: u128) -> u128 {
        u128::from(self.max_gas()) * base_fee + self.blob_fee(blob_base_fee)
    }

    /// [`Self::max_cost`] carried by [`Aggregated`].
    #[must_use]
    pub fn max_cost_aggregated(&self, base_fee: u128, blob_base_fee: u128) -> u128 {
        u128::from(self.max_gas_aggregated()) * base_fee + self.blob_fee(blob_base_fee)
    }

    fn blob_fee(&self, blob_base_fee: u128) -> u128 {
        self.blob_hashes.len() as u128 * 131_072 * blob_base_fee
    }
}

/// A slot's proof, and its statement's file or nothing.
type Fitted<'a> = (&'a [u8], &'a [u8]);

/// Each slot's proof and, for a leanPCS slot, its statement's file, from the authorizations that fit.
///
/// A slot whose message is the signature hash takes an authorization for its key and this call's digest,
/// with a proof of the slot's length. A slot with a message of its own takes one whose public values are
/// the key and the message; it was made for whatever its prover bound it to. A leanPCS authorization's
/// data is the frame's proof and then the statement's file.
fn fit<'a>(call: &Call, digest: &TxDigest, authorizations: &'a [Authorization]) -> Result<Vec<Fitted<'a>>, Error> {
    call.slots
        .iter()
        .map(|s| {
            let public = s.public();
            let a = authorizations
                .iter()
                .find(|a| a.verifier == s.verifier && a.public == public)
                .ok_or(Error::Malformed)?;
            let (proof, file) = a.data.split_at_checked(s.proof as usize).ok_or(Error::Malformed)?;
            let ok = if s.verifier == LEANPCS_VERIFIER {
                !file.is_empty()
            } else {
                file.is_empty() && (!s.signs() || a.tx == *digest)
            };
            if ok { Ok((proof, file)) } else { Err(Error::Malformed) }
        })
        .collect()
}

/// Which carrier a wallet sends with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Form {
    /// Every proof in its frame: [`FrameTx`].
    #[default]
    Inline,
    /// leanSPHINCS proofs stripped to the block's aggregate: [`Aggregated`].
    Aggregated,
}

impl Form {
    /// What the payer of `call` pays at most in this form, with a tip of zero: its `max_fee` for these
    /// base fees.
    #[must_use]
    pub fn max_cost(self, call: &Call, base_fee: u128, blob_base_fee: u128) -> u128 {
        match self {
            Self::Inline => call.max_cost(base_fee, blob_base_fee),
            Self::Aggregated => call.max_cost_aggregated(base_fee, blob_base_fee),
        }
    }
}

/// EIP-8141's frame transaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameTx;

impl FrameTx {
    /// The transaction with its proofs, and the statement files of its leanPCS frames, in slot order.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if a slot has no authorization that fits it.
    pub fn package_with_files(
        &self,
        call: &Call,
        authorizations: &[Authorization],
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), Error> {
        let fits = fit(call, &self.digest(call), authorizations)?;
        let proofs: Vec<Option<&[u8]>> = fits.iter().map(|(p, _)| Some(*p)).collect();
        let files = fits.iter().filter(|(_, f)| !f.is_empty()).map(|(_, f)| f.to_vec()).collect();
        Ok((call.rlp(&proofs), files))
    }
}

impl Carrier for FrameTx {
    type Call = Call;

    fn digest(&self, call: &Call) -> TxDigest {
        let mut h = Shake256::default();
        h.update(&call.rlp(&vec![None; call.slots.len()]));
        let mut out = [0; 40];
        h.finalize_xof().read(&mut out);
        TxDigest(out)
    }

    /// [`FrameTx::package_with_files`], for a call with no leanPCS frame: the transaction alone would
    /// leave out statement files the chain needs, so such a call is [`Error::Malformed`] here.
    fn package(&self, call: &Call, authorizations: &[Authorization]) -> Result<Vec<u8>, Error> {
        if call.slots.iter().any(|s| s.verifier == LEANPCS_VERIFIER) {
            return Err(Error::Malformed);
        }
        self.package_with_files(call, authorizations).map(|(bytes, _)| bytes)
    }
}

/// EIP-8141's frame transaction as a block with an aggregate holds it: each leanSPHINCS proof frame
/// elided, its proof beside the transaction in a wrapper for whoever builds the block, with the statement
/// files of its leanPCS frames.
///
/// The wrapper is `rlp([tx, [[record, proof], ...]])`, the content of EIP-8288's wrapper in its mode
/// `0`, one proof per dependency. A stripped proof's record is the verifier's address as a word, the
/// claim as the verifier checks it, and the proof's length in 4 big-endian bytes: what EIP-8141's draft
/// says an aggregate must bind, in the kit's encoding. A statement's record is the leanPCS draft's.
#[derive(Debug, Clone, Copy, Default)]
pub struct Aggregated;

impl Carrier for Aggregated {
    type Call = Call;

    /// The same digest as [`FrameTx`]'s: an authorization moves between the two unchanged.
    fn digest(&self, call: &Call) -> TxDigest {
        FrameTx.digest(call)
    }

    /// The wrapper.
    fn package(&self, call: &Call, authorizations: &[Authorization]) -> Result<Vec<u8>, Error> {
        let digest = self.digest(call);
        let fits = fit(call, &digest, authorizations)?;
        let mut proofs = Vec::new();
        let mut pairs = Vec::new();
        for (s, (proof, file)) in call.slots.iter().zip(&fits) {
            if s.stripped() {
                let mut word = [0; 32];
                word[12..].copy_from_slice(&s.verifier);
                let record = [&word[..], &s.resolved(&digest), &s.proof.to_be_bytes()].concat();
                pairs.push(Rlp::List(vec![Rlp::Bytes(record), Rlp::Bytes(proof.to_vec())]));
                proofs.push(None);
                continue;
            }
            if s.verifier == LEANPCS_VERIFIER {
                let mut scheme = [0; 32];
                scheme[31] = LEANPCS_SCHEME;
                let record = [&scheme[..], &proof[..40], &PCS_VK_HASH].concat();
                pairs.push(Rlp::List(vec![Rlp::Bytes(record), Rlp::Bytes(file.to_vec())]));
            }
            proofs.push(Some(*proof));
        }
        let mut out = Vec::new();
        Rlp::List(vec![Rlp::Bytes(call.rlp(&proofs)), Rlp::List(pairs)]).encode(&mut out);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call() -> Call {
        Call {
            chain_id: 7,
            nonce: 0,
            sender: [1; 20],
            slots: vec![Slot::native(&SECP256K1_VERIFIER, &[[0; 12].as_slice(), &[1; 20]].concat()).unwrap()],
            frames: vec![Frame::verify(), Frame::call([2; 20], 5, 30_000, vec![])],
            max_fee: 1 << 60,
            max_priority_fee_per_gas: 0,
            blob_hashes: vec![],
        }
    }

    #[test]
    fn package_takes_only_matching_authorizations() {
        let c = call();
        let d = FrameTx.digest(&c);
        let a = Authorization {
            verifier: SECP256K1_VERIFIER.to_vec(),
            public: c.slots[0].key.clone(),
            tx: d,
            data: vec![1; 65],
        };
        let bytes = FrameTx.package(&c, std::slice::from_ref(&a)).unwrap();
        assert_eq!(bytes[0], 0x06);
        assert_eq!(FrameTx.package(&c, &[]), Err(Error::Malformed));
        let short = Authorization { data: vec![1; 64], ..a.clone() };
        assert_eq!(FrameTx.package(&c, &[short]), Err(Error::Malformed));
        let other = Authorization { tx: TxDigest([9; 40]), ..a.clone() };
        assert_eq!(FrameTx.package(&c, &[other]), Err(Error::Malformed));
        // The digest does not move with the proof's bytes, only with what the call says.
        let mut c2 = c.clone();
        c2.frames[1].value = 6;
        assert_ne!(FrameTx.digest(&c2), d);
    }

    #[test]
    fn a_leanpcs_slot_takes_its_own_message_and_hands_back_the_file() {
        let mut c = call();
        let slot = Slot::leanpcs([5; 20], &[6; 32], &[7; 32], 50_000);
        assert_eq!(slot.claim().len(), 98);
        assert_eq!(slot.claim()[..22], [&[32, 64][..], &[5; 20]].concat());
        c.slots.insert(0, slot.clone());
        let d = FrameTx.digest(&c);
        let sig = Authorization {
            verifier: SECP256K1_VERIFIER.to_vec(),
            public: c.slots[1].key.clone(),
            tx: d,
            data: vec![1; 65],
        };
        // Made for whatever the prover bound it to, not this digest.
        let pcs = Authorization {
            verifier: LEANPCS_VERIFIER.to_vec(),
            public: [&slot.key[..], &slot.msg].concat(),
            tx: TxDigest([7; 40]),
            data: [vec![2; 288], vec![3; 1000]].concat(),
        };
        let (bytes, files) = FrameTx.package_with_files(&c, &[sig.clone(), pcs.clone()]).unwrap();
        assert_eq!(files, vec![vec![3; 1000]]);
        assert!(bytes.windows(288).any(|w| w == [2; 288]));
        assert_eq!(FrameTx.package(&c, &[sig.clone(), pcs.clone()]), Err(Error::Malformed), "it would drop the file");
        // Another message, the key alone, or no file: no fit.
        let other = Authorization { public: [&slot.key[..], &[6; 32], &[8; 32]].concat(), ..pcs.clone() };
        let bare = Authorization { public: slot.key.clone(), ..pcs.clone() };
        let no_file = Authorization { data: vec![2; 288], ..pcs.clone() };
        for a in [other, bare, no_file] {
            assert_eq!(FrameTx.package_with_files(&c, &[sig.clone(), a]), Err(Error::Malformed));
        }
        // The frame's dependency and its bytes at the full floor rate.
        let without = Call { slots: c.slots[1..].to_vec(), ..c.clone() };
        assert!(c.max_gas() >= without.max_gas() + 50_000 + PCS_GAS);
    }

    #[test]
    fn one_set_of_authorizations_goes_inline_or_aggregated() {
        let mut c = call();
        let lean = Slot::native(&LEANSPHINCS_VERIFIER, &[8; 40]).unwrap();
        c.slots.push(lean.clone());
        let d = FrameTx.digest(&c);
        assert_eq!(Aggregated.digest(&c), d);
        let secp = Authorization {
            verifier: SECP256K1_VERIFIER.to_vec(),
            public: c.slots[0].key.clone(),
            tx: d,
            data: vec![1; 65],
        };
        let sig =
            Authorization { verifier: LEANSPHINCS_VERIFIER.to_vec(), public: vec![8; 40], tx: d, data: vec![2; 6_772] };
        let both = [secp.clone(), sig.clone()];

        let inline = FrameTx.package(&c, &both).unwrap();
        let wrapper = Aggregated.package(&c, &both).unwrap();
        let record = [&[0; 12][..], &LEANSPHINCS_VERIFIER, &[40, 40], &[8; 40], &d.0, &6_772u32.to_be_bytes()].concat();
        let pair = Rlp::List(vec![Rlp::Bytes(record), Rlp::Bytes(vec![2; 6_772])]);
        let stripped = c.rlp(&[Some(&[1; 65][..]), None]);
        let mut expected = Vec::new();
        Rlp::List(vec![Rlp::Bytes(stripped.clone()), Rlp::List(vec![pair])]).encode(&mut expected);
        assert_eq!(wrapper, expected);
        assert!(inline.windows(6_772).any(|w| w == [2; 6_772]));
        assert!(!stripped.windows(100).any(|w| w == [2; 100]), "the block's copy holds no proof");
        assert!(stripped.windows(86).any(|w| w == [&lean.claim()[..], &6_772u32.to_be_bytes()].concat()));
        // A signature for another transaction fits neither.
        let stale = Authorization { tx: TxDigest([3; 40]), ..sig };
        assert_eq!(Aggregated.package(&c, &[secp.clone(), stale.clone()]), Err(Error::Malformed));
        assert_eq!(FrameTx.package(&c, &[secp, stale]), Err(Error::Malformed));
        // The floor on 6,772 bytes gives way to one dependency.
        assert!(c.max_gas() > c.max_gas_aggregated() + 200_000, "{} {}", c.max_gas(), c.max_gas_aggregated());
        let without = Call { slots: c.slots[..1].to_vec(), ..c.clone() };
        assert!(c.max_gas_aggregated() > without.max_gas() + STRIPPED_GAS);
    }
}
