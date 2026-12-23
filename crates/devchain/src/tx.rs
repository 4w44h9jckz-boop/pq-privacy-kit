//! EIP-8141's frame transaction: encoding, claims, the signature hash, and the checks that need no
//! state. Section names are the draft's.
use crate::rlp::Item;
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

/// An address.
pub type Address = [u8; 20];

/// `FRAME_TX_TYPE`.
pub const FRAME_TX_TYPE: u8 = 0x06;
/// `MAX_FRAMES`.
pub const MAX_FRAMES: usize = 64;
/// `ELIDED_FLAG`.
pub const ELIDED_FLAG: u8 = 0x40;
/// `ATOMIC_BATCH_FLAG`.
pub const ATOMIC_BATCH_FLAG: u8 = 0x04;
/// `APPROVE_PAYMENT`.
pub const APPROVE_PAYMENT: u8 = 0x1;
/// `APPROVE_EXECUTION`.
pub const APPROVE_EXECUTION: u8 = 0x2;
/// `APPROVE_SCOPE_MASK`.
pub const APPROVE_SCOPE_MASK: u8 = 0x3;

const fn short(n: u16) -> Address {
    let mut a = [0; 20];
    a[18] = (n >> 8) as u8;
    a[19] = n as u8;
    a
}

/// `ENTRY_POINT`.
pub const ENTRY_POINT: Address = short(0xaa);
/// `SECP256K1_VERIFIER`, a provisional devnet address.
pub const SECP256K1_VERIFIER: Address = short(0x81a1);
/// `LEANSPHINCS_VERIFIER`, a provisional devnet address.
pub const LEANSPHINCS_VERIFIER: Address = short(0x81a3);
/// `DEFAULT_ACCOUNT`, a provisional devnet address.
pub const DEFAULT_ACCOUNT: Address = short(0x8141);
/// The leanPCS draft's `LEANPCS_VERIFIER`, whose address the draft leaves open: leanPCS's own model's.
pub const LEANPCS_VERIFIER: Address = short(0x12);
/// The leanPCS draft's `PCS_GAS`: what each of its proof frames adds for the block's proof of its statement.
pub const PCS_GAS: u64 = 5_000;
/// The cold account access the leanPCS verifier charges for the PIOP contract.
pub const COLD_ACCOUNT_ACCESS: u64 = 2_600;
/// The leanPCS draft's `LEANPCS_SCHEME`: a statement's dependency record starts with it.
pub const LEANPCS_SCHEME: u8 = 0x12;
/// The leanPCS draft's `PCS_VK_HASH`, which the draft leaves open: zero here.
pub const PCS_VK_HASH: [u8; 32] = [0; 32];
/// The verifiers whose proofs a block may strip: leanSPHINCS, the one signature EIP-8288 aggregates.
pub const STRIPPABLE: [Address; 1] = [LEANSPHINCS_VERIFIER];
/// What a stripped proof adds beside the frame's gas and the floor: EIP-8288's `dependency_proof_gas` for
/// one leanSPHINCS dependency.
pub const STRIPPED_GAS: u64 = 30_000;

/// A 32-byte word holding `a`, as EVM code reads an address.
#[must_use]
pub fn address_word(a: &Address) -> [u8; 32] {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

/// A stripped proof's dependency record: the verifier as a word, the resolved claim, and the proof's
/// length as 4 big-endian bytes. EIP-8141's draft asks an aggregate to bind the verifier, the resolved
/// claim with both length bytes, and the length; it gives no encoding, so this one is the kit's. A
/// verifier's word cannot equal an EIP-8288 scheme word, whose only non-zero byte is the last.
#[must_use]
pub fn stripped_record(verifier: &Address, claim: &[u8], proof_length: u32) -> Vec<u8> {
    [&address_word(verifier)[..], claim, &proof_length.to_be_bytes()].concat()
}

/// A leanPCS statement's dependency record, as the leanPCS draft encodes it: `LEANPCS_SCHEME` after 31 zero
/// bytes, the statement, `PCS_VK_HASH`.
#[must_use]
pub fn statement_record(statement: &[u8; 40]) -> Vec<u8> {
    let mut scheme = [0; 32];
    scheme[31] = LEANPCS_SCHEME;
    [&scheme[..], statement, &PCS_VK_HASH].concat()
}

/// The leanPCS draft's `proof_start(data)`: where the statement starts, if the claim's key is 32, 52 or 60
/// bytes and the 40 bytes of the statement follow.
#[must_use]
pub fn proof_start(data: &[u8]) -> Option<usize> {
    let end = claim_length(data)?;
    ([32, 52, 60].contains(&data[0]) && data.len() >= end + 40).then_some(end)
}

/// A frame's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// Run as `ENTRY_POINT`.
    Default = 0,
    /// Validation.
    Verify = 1,
    /// Run as the sender.
    Sender = 2,
    /// Prove a claim.
    Proof = 3,
}

/// A frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Its mode.
    pub mode: Mode,
    /// Approval scope, atomic batch.
    pub flags: u8,
    /// `None` is the sender.
    pub target: Option<Address>,
    /// `limits.execution`.
    pub gas: u64,
    /// `limits.state`. This chain does not meter state gas, and wallets set it to zero.
    pub state_gas: u64,
    /// Wei, big-endian.
    pub value: u128,
    /// Calldata, or a claim and a proof.
    pub data: Vec<u8>,
}

impl Frame {
    /// A frame of `mode` to `target` with `data`, no value and no flags.
    #[must_use]
    pub fn new(mode: Mode, target: Option<Address>, gas: u64, data: Vec<u8>) -> Self {
        Self { mode, flags: 0, target, gas, state_gas: 0, value: 0, data }
    }

    /// A proof frame of `claim ‖ proof` for `verifier`.
    #[must_use]
    pub fn proof(verifier: Address, gas: u64, claim: &[u8], proof: &[u8]) -> Self {
        Self::new(Mode::Proof, Some(verifier), gas, [claim, proof].concat())
    }

    /// The default code's validation of the sender, approving `scope`.
    #[must_use]
    pub fn verify(scope: u8) -> Self {
        Self { flags: scope, ..Self::new(Mode::Verify, None, 20_000, vec![]) }
    }

    /// A call from the sender.
    #[must_use]
    pub fn send(target: Address, value: u128, gas: u64, data: Vec<u8>) -> Self {
        Self { value, ..Self::new(Mode::Sender, Some(target), gas, data) }
    }

    /// Whether it is a proof frame carried elided, its proof stripped to the block's aggregate.
    #[must_use]
    pub fn elided(&self) -> bool {
        self.mode == Mode::Proof && self.flags & ELIDED_FLAG != 0
    }

    fn rlp(&self) -> Item {
        let address = |a: &Option<Address>| Item::Bytes(a.map(|a| a.to_vec()).unwrap_or_default());
        Item::List(vec![
            Item::uint(&[self.mode as u8]),
            Item::uint(&[self.flags]),
            address(&self.target),
            Item::List(vec![Item::uint(&self.gas.to_be_bytes()), Item::uint(&self.state_gas.to_be_bytes())]),
            Item::uint(&self.value.to_be_bytes()),
            Item::Bytes(self.data.clone()),
        ])
    }

    /// `elide(frame)`.
    fn elide(&self) -> Option<Self> {
        if self.mode != Mode::Proof || self.flags & ELIDED_FLAG != 0 {
            return Some(self.clone());
        }
        let end = claim_length(&self.data)?;
        let n = u32::try_from(self.data.len() - end).ok()?;
        Some(Self {
            flags: self.flags | ELIDED_FLAG,
            data: [&self.data[..end], &n.to_be_bytes()[..]].concat(),
            ..self.clone()
        })
    }
}

/// A frame transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameTx {
    /// The chain.
    pub chain_id: u64,
    /// The sender's nonce.
    pub nonce: u64,
    /// The sender.
    pub sender: Address,
    /// The frames.
    pub frames: Vec<Frame>,
    /// `fees.max_fee`, in wei.
    pub max_fee: u128,
    /// `fees.max_priority_fee_per_gas`.
    pub max_priority_fee_per_gas: u128,
    /// EIP-4844 versioned hashes.
    pub blob_hashes: Vec<[u8; 32]>,
}

impl FrameTx {
    fn rlp_with(&self, frames: Vec<Item>) -> Item {
        Item::List(vec![
            Item::uint(&self.chain_id.to_be_bytes()),
            Item::List(vec![]),
            Item::uint(&self.nonce.to_be_bytes()),
            Item::Bytes(self.sender.to_vec()),
            Item::List(frames),
            Item::List(vec![
                Item::uint(&self.max_fee.to_be_bytes()),
                Item::uint(&self.max_priority_fee_per_gas.to_be_bytes()),
            ]),
            Item::List(self.blob_hashes.iter().map(|h| Item::Bytes(h.to_vec())).collect()),
        ])
    }

    /// `0x06 ‖ rlp(tx)`, proofs included.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&[FRAME_TX_TYPE][..], &self.rlp_with(self.frames.iter().map(Frame::rlp).collect()).encode()].concat()
    }

    /// `compute_sig_hash_40(tx)`. [`None`] if a proof frame's claim is malformed.
    #[must_use]
    pub fn sig_hash_40(&self) -> Option<[u8; 40]> {
        let frames = self.frames.iter().map(|f| f.elide().map(|f| f.rlp())).collect::<Option<Vec<_>>>()?;
        let mut h = Shake256::default();
        h.update(&[FRAME_TX_TYPE]);
        h.update(&self.rlp_with(frames).encode());
        let mut out = [0; 40];
        h.finalize_xof().read(&mut out);
        Some(out)
    }

    /// `compute_tx_hash(tx)`.
    #[must_use]
    pub fn hash(&self) -> Option<[u8; 32]> {
        self.sig_hash_40().map(|h| h[..32].try_into().unwrap())
    }

    /// The frame's resolved target.
    #[must_use]
    pub fn target(&self, f: &Frame) -> Address {
        f.target.unwrap_or(self.sender)
    }

    /// The claims its proof frames prove, resolved, with their verifiers.
    #[must_use]
    pub fn claims(&self, sig_hash_40: &[u8; 40]) -> Vec<(Address, Vec<u8>)> {
        let proofs = self.frames.iter().filter(|f| f.mode == Mode::Proof);
        proofs.filter_map(|f| Some((self.target(f), resolve_claim(&f.data, sig_hash_40)?))).collect()
    }

    /// The statements of its leanPCS proof frames, which the block has to prove.
    #[must_use]
    pub fn statements(&self) -> Vec<[u8; 40]> {
        self.frames
            .iter()
            .filter(|f| f.mode == Mode::Proof && f.target == Some(LEANPCS_VERIFIER))
            .filter_map(|f| proof_start(&f.data).map(|end| f.data[end..end + 40].try_into().expect("40 bytes")))
            .collect()
    }

    /// `PCS_GAS` for each leanPCS proof frame and [`STRIPPED_GAS`] for each elided one, beside the frames'
    /// gas and the floor.
    #[must_use]
    pub fn dependency_gas(&self) -> u64 {
        let leanpcs = self.frames.iter().filter(|f| f.mode == Mode::Proof && f.target == Some(LEANPCS_VERIFIER));
        PCS_GAS * leanpcs.count() as u64 + STRIPPED_GAS * self.frames.iter().filter(|f| f.elided()).count() as u64
    }

    /// What the block's aggregate has to prove for it: a record for each elided proof frame
    /// ([`stripped_record`]) and for each leanPCS statement ([`statement_record`]), in frame order.
    #[must_use]
    pub fn dependencies(&self, sig_hash_40: &[u8; 40]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for f in self.frames.iter().filter(|f| f.mode == Mode::Proof) {
            if f.elided() {
                let (Some(claim), Some(end)) = (resolve_claim(&f.data, sig_hash_40), claim_length(&f.data)) else {
                    continue;
                };
                let Ok(n) = <[u8; 4]>::try_from(&f.data[end..]) else { continue };
                out.push(stripped_record(&self.target(f), &claim, u32::from_be_bytes(n)));
            } else if f.target == Some(LEANPCS_VERIFIER)
                && let Some(end) = proof_start(&f.data)
            {
                out.push(statement_record(f.data[end..end + 40].try_into().expect("40 bytes")));
            }
        }
        out
    }

    /// `proves_key(tx, verifier, key)`.
    #[must_use]
    pub fn proves_key(&self, sig_hash_40: &[u8; 40], verifier: &Address, key: &[u8]) -> bool {
        let Ok(k) = u8::try_from(key.len()) else { return false };
        let wanted = [32, 40].map(|m| [&[k, m as u8][..], key, &sig_hash_40[..m]].concat());
        self.claims(sig_hash_40).iter().any(|(v, c)| v == verifier && wanted.contains(c))
    }

    /// The checks of "Constraints" that this chain makes, for a transaction carried whole.
    ///
    /// # Errors
    ///
    /// Which one failed.
    pub fn check(&self) -> Result<(), &'static str> {
        self.checks(false)
    }

    /// [`Self::check`], for a transaction in a block whose aggregate proves its stripped proofs. A proof
    /// frame may then be carried elided, as EIP-8141's draft says an encoding must: as `elide` outputs it,
    /// `ELIDED_FLAG` set and `data` of length `claim_length(data) + 4`. Only a verifier in [`STRIPPABLE`]
    /// may lose its proof.
    ///
    /// # Errors
    ///
    /// Which one failed.
    pub fn check_stripped(&self) -> Result<(), &'static str> {
        self.checks(true)
    }

    fn checks(&self, stripped: bool) -> Result<(), &'static str> {
        if self.frames.is_empty() || self.frames.len() > MAX_FRAMES {
            return Err("frame count");
        }
        if self.nonce == u64::MAX {
            return Err("nonce");
        }
        if self.blob_hashes.iter().any(|h| h[0] != 0x01) {
            return Err("versioned hash");
        }
        for (i, f) in self.frames.iter().enumerate() {
            if f.mode != Mode::Sender && f.value != 0 {
                return Err("value outside a sender frame");
            }
            if f.mode == Mode::Proof {
                if i > 0 && self.frames[i - 1].mode != Mode::Proof {
                    return Err("proof frames lead");
                }
                if f.elided() && !stripped {
                    return Err("an elided proof frame outside a block's aggregate");
                }
                if (f.flags != 0 && f.flags != ELIDED_FLAG) || f.state_gas != 0 {
                    return Err("proof frame flags");
                }
                let end = claim_length(&f.data).ok_or("claim")?;
                if f.elided() && (f.data.len() != end + 4 || !f.target.is_some_and(|t| STRIPPABLE.contains(&t))) {
                    return Err("elided proof frame");
                }
                if f.target == Some(LEANPCS_VERIFIER) {
                    proof_start(&f.data).ok_or("leanPCS proof frame")?;
                }
            } else if f.flags & !(APPROVE_SCOPE_MASK | ATOMIC_BATCH_FLAG) != 0 {
                return Err("flags");
            }
            if f.flags & APPROVE_EXECUTION != 0 && f.target.is_some_and(|t| t != self.sender) {
                return Err("approval of execution for another target");
            }
            let last = i + 1 == self.frames.len();
            if f.flags & ATOMIC_BATCH_FLAG != 0
                && (f.mode == Mode::Verify || last || self.frames[i + 1].mode == Mode::Verify)
            {
                return Err("atomic batch");
            }
            let batched =
                f.flags & ATOMIC_BATCH_FLAG != 0 || (i > 0 && self.frames[i - 1].flags & ATOMIC_BATCH_FLAG != 0);
            if batched && f.flags & APPROVE_SCOPE_MASK != 0 {
                return Err("approval in a batch");
            }
        }
        Ok(())
    }
}

fn bytes(i: &Item) -> Option<&[u8]> {
    match i {
        Item::Bytes(b) => Some(b),
        Item::List(_) => None,
    }
}

fn list(i: &Item) -> Option<&[Item]> {
    match i {
        Item::List(l) => Some(l),
        Item::Bytes(_) => None,
    }
}

/// An unsigned integer of at most `max` bytes, without leading zeros.
fn number(i: &Item, max: usize) -> Option<u128> {
    let b = bytes(i)?;
    (b.len() <= max && b.first() != Some(&0)).then(|| b.iter().fold(0u128, |a, x| (a << 8) | u128::from(*x)))
}

impl FrameTx {
    /// Reads `0x06 ‖ rlp(tx)`. [`None`] if the bytes are not a frame transaction in canonical form.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (&ty, rest) = b.split_first()?;
        if ty != FRAME_TX_TYPE {
            return None;
        }
        let top = crate::rlp::decode(rest)?;
        let [chain_id, nonce_keys, nonce, sender, frames, fees, blobs] = list(&top)? else { return None };
        if !list(nonce_keys)?.is_empty() {
            return None;
        }
        let [max_fee, tip] = list(fees)? else { return None };
        let frames = list(frames)?
            .iter()
            .map(|f| {
                let [mode, flags, target, limits, value, data] = list(f)? else { return None };
                let [gas, state] = list(limits)? else { return None };
                let mode = match number(mode, 1)? {
                    0 => Mode::Default,
                    1 => Mode::Verify,
                    2 => Mode::Sender,
                    3 => Mode::Proof,
                    _ => return None,
                };
                let target = match bytes(target)? {
                    [] => None,
                    t => Some(t.try_into().ok()?),
                };
                Some(Frame {
                    mode,
                    flags: u8::try_from(number(flags, 1)?).ok()?,
                    target,
                    gas: u64::try_from(number(gas, 8)?).ok()?,
                    state_gas: u64::try_from(number(state, 8)?).ok()?,
                    value: number(value, 16)?,
                    data: bytes(data)?.to_vec(),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            chain_id: u64::try_from(number(chain_id, 8)?).ok()?,
            nonce: u64::try_from(number(nonce, 8)?).ok()?,
            sender: bytes(sender)?.try_into().ok()?,
            frames,
            max_fee: number(max_fee, 16)?,
            max_priority_fee_per_gas: number(tip, 16)?,
            blob_hashes: list(blobs)?.iter().map(|h| bytes(h)?.try_into().ok()).collect::<Option<_>>()?,
        })
    }
}

/// `claim_length(data)`.
#[must_use]
pub fn claim_length(data: &[u8]) -> Option<usize> {
    let (&k, &m) = (data.first()?, data.get(1)?);
    let (k, m) = (k as usize, m as usize);
    let ok = (32..=64).contains(&k)
        && (32..=64).contains(&m)
        && data.len() >= 2 + k + m
        && data[2..2 + k].iter().any(|b| *b != 0);
    ok.then_some(2 + k + m)
}

/// `resolve_claim(data, sig_hash_40)`.
#[must_use]
pub fn resolve_claim(data: &[u8], sig_hash_40: &[u8; 40]) -> Option<Vec<u8>> {
    let end = claim_length(data)?;
    let (start, m) = (2 + data[0] as usize, data[1] as usize);
    if (m == 32 || m == 40) && data[start..end].iter().all(|b| *b == 0) {
        return Some([&data[..start], &sig_hash_40[..m]].concat());
    }
    Some(data[..end].to_vec())
}

/// A claim `k ‖ m ‖ key ‖ msg`. A zero `msg` of 32 or 40 bytes stands for the signature hash.
///
/// # Panics
///
/// If a length is outside 32 to 64.
#[must_use]
pub fn claim(key: &[u8], msg: &[u8]) -> Vec<u8> {
    assert!((32..=64).contains(&key.len()) && (32..=64).contains(&msg.len()));
    [&[key.len() as u8, msg.len() as u8][..], key, msg].concat()
}

/// An address as a claim's key: left-padded to 32 bytes.
#[must_use]
pub fn address_key(a: &Address) -> [u8; 32] {
    let mut k = [0; 32];
    k[12..].copy_from_slice(a);
    k
}

/// `tokens_in(data)`.
fn tokens_in(data: &[u8]) -> u64 {
    data.iter().map(|b| if *b == 0 { 1 } else { 4 }).sum()
}

impl FrameTx {
    /// `frame_tx_intrinsic_gas`.
    #[must_use]
    pub fn intrinsic_gas(&self) -> u64 {
        let data: u64 = self
            .frames
            .iter()
            .map(|f| match (f.mode, claim_length(&f.data)) {
                (Mode::Proof, Some(end)) => tokens_in(&f.data[..end]) + 4 * (f.data.len() - end) as u64,
                _ => tokens_in(&f.data),
            })
            .sum();
        let values =
            self.frames.iter().filter(|f| f.value > 0 && f.target.is_some_and(|t| t != self.sender)).count() as u64;
        9_000 + 475 * self.frames.len() as u64 + 4 * data + 6_000 * values
    }

    /// `calldata_floor_gas`.
    #[must_use]
    pub fn floor_gas(&self) -> u64 {
        let floor = |f: &Frame| {
            let native = f.mode == Mode::Proof
                && !f.elided()
                && [Some(SECP256K1_VERIFIER), Some(LEANSPHINCS_VERIFIER)].contains(&f.target);
            let proof = if native { f.data.len() - claim_length(&f.data).unwrap_or(f.data.len()) } else { 0 } as u64;
            64 * (f.rlp().encode().len() as u64 - proof) + 48 * proof
        };
        9_000 + self.frames.iter().map(floor).sum::<u64>()
    }

    /// `max_gas`.
    #[must_use]
    pub fn max_gas(&self) -> u64 {
        let state: u64 = self.frames.iter().map(|f| f.state_gas).sum();
        let standard = self.intrinsic_gas() + self.frames.iter().map(|f| f.gas).sum::<u64>() + state;
        standard.max(self.floor_gas() + state) + self.dependency_gas()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx() -> FrameTx {
        FrameTx {
            chain_id: 1,
            nonce: 0,
            sender: [0x11; 20],
            frames: vec![
                Frame::proof(SECP256K1_VERIFIER, 3_000, &claim(&address_key(&[0x11; 20]), &[0; 32]), &[7; 65]),
                Frame::verify(APPROVE_SCOPE_MASK),
                Frame::send([0x22; 20], 5, 21_000, vec![]),
            ],
            max_fee: 1,
            max_priority_fee_per_gas: 0,
            blob_hashes: vec![],
        }
    }

    #[test]
    fn the_hash_commits_to_the_proofs_length_not_its_bytes() {
        let a = tx();
        let mut b = tx();
        b.frames[0].data[66 + 3] ^= 1;
        assert_eq!(a.sig_hash_40(), b.sig_hash_40());
        assert_ne!(a.encode(), b.encode());
        let mut c = tx();
        c.frames[0].data.push(0);
        assert_ne!(a.sig_hash_40(), c.sig_hash_40());
        let mut d = tx();
        d.frames[2].value = 6;
        assert_ne!(a.sig_hash_40(), d.sig_hash_40());
        assert_eq!(a.hash().unwrap(), a.sig_hash_40().unwrap()[..32]);
    }

    #[test]
    fn a_zero_message_is_the_signature_hash() {
        let t = tx();
        let h = t.sig_hash_40().unwrap();
        assert!(t.proves_key(&h, &SECP256K1_VERIFIER, &address_key(&[0x11; 20])));
        assert!(!t.proves_key(&h, &SECP256K1_VERIFIER, &address_key(&[0x12; 20])));
        assert!(!t.proves_key(&h, &LEANSPHINCS_VERIFIER, &address_key(&[0x11; 20])));
        // A literal zero message of another length stays literal.
        let c = claim(&[1; 32], &[0; 33]);
        assert_eq!(resolve_claim(&c, &h).unwrap(), c);
    }

    #[test]
    fn decoding_reverses_encoding() {
        let t = tx();
        assert_eq!(FrameTx::decode(&t.encode()), Some(t.clone()));
        let mut bad = t.encode();
        bad[0] = 0x02;
        assert_eq!(FrameTx::decode(&bad), None);
        assert_eq!(FrameTx::decode(&t.encode()[..40]), None);
    }

    #[test]
    fn static_checks() {
        assert_eq!(tx().check(), Ok(()));
        let mut t = tx();
        t.frames.swap(0, 1);
        assert_eq!(t.check(), Err("proof frames lead"));
        let mut t = tx();
        t.frames[1].value = 1;
        assert_eq!(t.check(), Err("value outside a sender frame"));
        let mut t = tx();
        t.frames[0].data = claim(&[0; 32], &[0; 32]);
        assert_eq!(t.check(), Err("claim"));
        let mut t = tx();
        t.frames[1].target = Some([9; 20]);
        assert_eq!(t.check(), Err("approval of execution for another target"));
        assert!(tx().max_gas() > tx().intrinsic_gas());
    }
}
