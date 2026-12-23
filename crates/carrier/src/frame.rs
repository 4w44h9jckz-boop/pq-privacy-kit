//! EIP-8141 frame transactions: one proof frame for each authorization, then the frames that act.
//!
//! The authorizations are bound to the 40-byte signature hash, which elides every proof but keeps its
//! claim and its length. So the call fixes, before anything is signed, which claims the transaction
//! will prove ([`Slot`]) and how long each proof is. A secp256k1 authorization signs the first 32
//! bytes, a leanSPHINCS one all 40.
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
}

/// A claim the transaction will prove: the verifier, the key, and the length of the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// The verifier.
    pub verifier: Address,
    /// The key, as the claim holds it.
    pub key: Vec<u8>,
    /// 32 or 40: the signature hash of that length is the message.
    pub msg: u8,
    /// The proof's length.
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
        Some(Self { verifier, key: key.to_vec(), msg, proof, gas })
    }

    fn claim(&self) -> Vec<u8> {
        [&[self.key.len() as u8, self.msg][..], &self.key, &vec![0; usize::from(self.msg)]].concat()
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
    fn rlp(&self, proofs: Option<&[&[u8]]>) -> Vec<u8> {
        let mut frames: Vec<Rlp> = self.slots.iter().enumerate().map(|(i, s)| s.frame(proofs.map(|p| p[i]))).collect();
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

    /// The most gas the transaction may use: what a payer has to hold at `base_fee`, with a tip of zero,
    /// is this times the base fee.
    #[must_use]
    pub fn max_gas(&self) -> u64 {
        let tokens = |d: &[u8]| d.iter().map(|b| if *b == 0 { 1u64 } else { 4 }).sum::<u64>();
        let n = (self.slots.len() + self.frames.len()) as u64;
        let mut standard = 9_000 + 475 * n;
        let mut floor = 9_000;
        for s in &self.slots {
            let claim = s.claim();
            standard += 4 * (tokens(&claim) + 4 * u64::from(s.proof)) + s.gas;
            let mut encoded = Vec::new();
            s.frame(Some(&vec![0; s.proof as usize])).encode(&mut encoded);
            floor += 64 * (encoded.len() as u64 - u64::from(s.proof)) + 48 * u64::from(s.proof);
        }
        for f in &self.frames {
            standard += 4 * tokens(&f.data)
                + f.gas
                + if f.value > 0 && f.target.is_some_and(|t| t != self.sender) { 6_000 } else { 0 };
            let mut encoded = Vec::new();
            frame_rlp(f.mode as u8, f.flags, f.target.as_ref(), f.gas, f.value, f.data.clone()).encode(&mut encoded);
            floor += 64 * encoded.len() as u64;
        }
        standard.max(floor)
    }

    /// What the payer pays at most, with a tip of zero.
    #[must_use]
    pub fn max_cost(&self, base_fee: u128, blob_base_fee: u128) -> u128 {
        u128::from(self.max_gas()) * base_fee + self.blob_hashes.len() as u128 * 131_072 * blob_base_fee
    }
}

/// EIP-8141's frame transaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct FrameTx;

impl Carrier for FrameTx {
    type Call = Call;

    fn digest(&self, call: &Call) -> TxDigest {
        let mut h = Shake256::default();
        h.update(&call.rlp(None));
        let mut out = [0; 40];
        h.finalize_xof().read(&mut out);
        TxDigest(out)
    }

    fn package(&self, call: &Call, authorizations: &[Authorization]) -> Result<Vec<u8>, Error> {
        let digest = self.digest(call);
        let proofs = call
            .slots
            .iter()
            .map(|s| {
                let a = authorizations
                    .iter()
                    .find(|a| a.verifier == s.verifier && a.public == s.key)
                    .ok_or(Error::Malformed)?;
                let ok = a.tx == digest && a.data.len() == s.proof as usize;
                ok.then_some(a.data.as_slice()).ok_or(Error::Malformed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(call.rlp(Some(&proofs)))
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
}
