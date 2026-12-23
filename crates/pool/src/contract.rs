//! The calls a wallet makes to `contracts/pool/Pool.sol`, and the events it reads from it.
//!
//! The contract holds ether only: a note's token is [`crate::wallet::ETHER`]. A transfer has one or two
//! inputs and always two outputs; with `amount` above zero the second output is a withdrawal to `to`,
//! which the contract recomputes, pays and keeps out of the tree.
use crate::{Bytes32, note, statement::TransferPublic};
use sha3::{Digest, Keccak256};

/// The text of the bound's label.
pub const BOUND: &[u8] = b"pqkit/pool/bound/v1";

const POOL_BUILD: &str = include_str!("../../../contracts/build/Pool.json");
const CLAIMS_BUILD: &str = include_str!("../../../contracts/build/Claims.json");

fn field(build: &str, name: &str) -> Vec<u8> {
    let key = format!("\"{name}\": \"0x");
    let at = build.find(&key).expect("a build file") + key.len();
    let end = at + build[at..].find('"').expect("a string");
    hex::decode(&build[at..end]).expect("hex")
}

/// The pool's creation code, as `contracts/build/Pool.json` records it (`tools/contracts.py` checks it
/// against the source). Deploy it followed by [`constructor`].
#[must_use]
pub fn creation_code() -> Vec<u8> {
    field(POOL_BUILD, "bytecode")
}

/// The code that answers `HASCLAIM` for the pool, as `contracts/build/Claims.json` records it.
#[must_use]
pub fn claims_code() -> Vec<u8> {
    field(CLAIMS_BUILD, "runtime")
}

fn word(n: u128) -> Bytes32 {
    note::amount_word(n)
}

fn selector(signature: &[u8]) -> [u8; 4] {
    Keccak256::digest(signature)[..4].try_into().expect("4 bytes")
}

/// One argument of an ABI-encoded call.
enum Abi<'a> {
    Word(Bytes32),
    Words(&'a [Bytes32]),
    Bytes(&'a [u8]),
}

fn encode(selector: [u8; 4], args: &[Abi<'_>]) -> Vec<u8> {
    let head_len = 32 * args.len();
    let (mut head, mut tail) = (selector.to_vec(), Vec::new());
    for a in args {
        match a {
            Abi::Word(w) => head.extend(w),
            Abi::Words(ws) => {
                head.extend(word((head_len + tail.len()) as u128));
                tail.extend(word(ws.len() as u128));
                ws.iter().for_each(|w| tail.extend(w));
            }
            Abi::Bytes(b) => {
                head.extend(word((head_len + tail.len()) as u128));
                tail.extend(word(b.len() as u128));
                tail.extend(*b);
                tail.resize(tail.len().next_multiple_of(32), 0);
            }
        }
    }
    [head, tail].concat()
}

/// What both proofs of a transfer are bound to: the parameters of the call that neither proof shows,
/// and the chain and contract it is made for.
///
/// `keccak256(label("pqkit/pool/bound/v1") ‖ chain id ‖ pool ‖ to ‖ amount ‖ keccak256(envelope 0) ‖
/// keccak256(envelope 1))`, every number and address as a word.
#[must_use]
pub fn bound(chain_id: u64, pool: &[u8; 20], to: &[u8; 20], amount: u128, envelopes: [&[u8]; 2]) -> Bytes32 {
    note::keccak(&[
        &note::label(BOUND),
        &word(chain_id.into()),
        &note::address_word(pool),
        &note::address_word(to),
        &word(amount),
        &Keccak256::digest(envelopes[0]),
        &Keccak256::digest(envelopes[1]),
    ])
}

/// A withdrawal's output: the note of the recipient's address word, ether and the amount.
#[must_use]
pub fn withdrawal(to: &[u8; 20], amount: u128) -> Bytes32 {
    note::note(&note::address_word(to), &crate::wallet::ETHER, amount)
}

/// The arguments of the constructor: the `HASCLAIM` helper, then the PIOP contracts of the approval and
/// of transfers with one and two inputs.
#[must_use]
pub fn constructor(claims: &[u8; 20], approvals: &[u8; 20], one: &[u8; 20], two: &[u8; 20]) -> Vec<u8> {
    [claims, approvals, one, two].iter().flat_map(|a| note::address_word(a)).collect()
}

/// `shield(bytes32 npk, bytes envelope)`, sent with the amount as its value.
#[must_use]
pub fn shield(npk: &Bytes32, envelope: &[u8]) -> Vec<u8> {
    encode(selector(b"shield(bytes32,bytes)"), &[Abi::Word(*npk), Abi::Bytes(envelope)])
}

/// A transfer's call, as the bound is computed from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    /// The proof's public values; two outputs.
    pub public: TransferPublic,
    /// The recipient of a withdrawal, or zero.
    pub to: [u8; 20],
    /// The withdrawal's amount, or zero.
    pub amount: u128,
    /// The envelopes of the outputs that go into the tree; the second is empty for a withdrawal.
    pub envelopes: [Vec<u8>; 2],
}

impl Transfer {
    /// The bound, for the pool at `pool` on chain `chain_id`.
    #[must_use]
    pub fn bound(&self, chain_id: u64, pool: &[u8; 20]) -> Bytes32 {
        bound(chain_id, pool, &self.to, self.amount, [&self.envelopes[0], &self.envelopes[1]])
    }

    /// `transfer(bytes32 auth, bytes32[] roots, bytes32[] nullifiers, bytes32[2] outputs, address to,
    /// uint128 amount, bytes envelope0, bytes envelope1)`.
    ///
    /// # Panics
    ///
    /// Unless there are two outputs.
    #[must_use]
    pub fn calldata(&self) -> Vec<u8> {
        let p = &self.public;
        let [o0, o1] = p.outputs[..] else { panic!("two outputs") };
        encode(
            selector(b"transfer(bytes32,bytes32[],bytes32[],bytes32[2],address,uint128,bytes,bytes)"),
            &[
                Abi::Word(p.auth),
                Abi::Words(&p.roots),
                Abi::Words(&p.nullifiers),
                Abi::Word(o0),
                Abi::Word(o1),
                Abi::Word(note::address_word(&self.to)),
                Abi::Word(word(self.amount)),
                Abi::Bytes(&self.envelopes[0]),
                Abi::Bytes(&self.envelopes[1]),
            ],
        )
    }
}

/// `root()`.
#[must_use]
pub fn root() -> Vec<u8> {
    selector(b"root()").to_vec()
}

/// Topic 0 of `Note(uint256 indexed index, bytes32 note, bytes envelope)`.
#[must_use]
pub fn note_topic() -> Bytes32 {
    Keccak256::digest(b"Note(uint256,bytes32,bytes)").into()
}

/// Topic 0 of `Nullified(bytes32[] nullifiers)`.
#[must_use]
pub fn nullified_topic() -> Bytes32 {
    Keccak256::digest(b"Nullified(bytes32[])").into()
}

fn number(data: &[u8], at: usize) -> Option<usize> {
    let w = data.get(at..at.checked_add(32)?)?;
    (w[..24] == [0; 24]).then(|| u64::from_be_bytes(w[24..].try_into().expect("8 bytes")) as usize)
}

/// A `Note` event: the leaf's index, the note and its envelope.
#[must_use]
pub fn read_note(topics: &[Bytes32], data: &[u8]) -> Option<(u64, Bytes32, Vec<u8>)> {
    let [t0, index] = topics else { return None };
    if *t0 != note_topic() || index[..24] != [0; 24] {
        return None;
    }
    let leaf = data.get(..32)?.try_into().ok()?;
    let at = number(data, 32)?;
    let start = at.checked_add(32)?;
    let envelope = data.get(start..start.checked_add(number(data, at)?)?)?.to_vec();
    Some((u64::from_be_bytes(index[24..].try_into().ok()?), leaf, envelope))
}

/// A `Nullified` event's nullifiers.
#[must_use]
pub fn read_nullified(topics: &[Bytes32], data: &[u8]) -> Option<Vec<Bytes32>> {
    let [t0] = topics else { return None };
    if *t0 != nullified_topic() {
        return None;
    }
    let at = number(data, 0)?;
    let n = number(data, at)?;
    let words = data.get(at + 32..at.checked_add(32)?.checked_add(n.checked_mul(32)?)?)?;
    Some(words.chunks(32).map(|w| w.try_into().expect("32 bytes")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_transfer_call_is_laid_out_as_the_abi_says() {
        let t = Transfer {
            public: TransferPublic {
                auth: [1; 32],
                roots: vec![[2; 32]],
                nullifiers: vec![[3; 32]],
                outputs: vec![[4; 32], [5; 32]],
            },
            to: [6; 20],
            amount: 7,
            envelopes: [vec![8; 33], vec![]],
        };
        let c = t.calldata();
        let w = |i: usize| &c[4 + 32 * i..4 + 32 * (i + 1)];
        assert_eq!(w(0), [1; 32]);
        assert_eq!(number(&c[4..], 32), Some(9 * 32));
        assert_eq!(w(9), word(1));
        assert_eq!(w(10), [2; 32]);
        assert_eq!(number(&c[4..], 64), Some(11 * 32));
        assert_eq!(w(12), [3; 32]);
        assert_eq!((w(3), w(4)), (&[4; 32][..], &[5; 32][..]));
        assert_eq!(w(5)[12..], [6; 20]);
        assert_eq!(w(6), word(7));
        assert_eq!(number(&c[4..], 7 * 32), Some(13 * 32));
        assert_eq!(w(13), word(33));
        assert_eq!(number(&c[4..], 8 * 32), Some(16 * 32));
        assert_eq!(w(16), word(0));
        assert_eq!(c.len(), 4 + 17 * 32);
    }

    #[test]
    fn the_builds_are_there() {
        assert!(creation_code().len() > 1_000);
        assert_eq!(claims_code()[..2], [0x36, 0x60]);
    }

    #[test]
    fn events_read_back() {
        let data = [&[9; 32][..], &word(64), &word(3), &[1, 2, 3], &[0; 29]].concat();
        let topics = [note_topic(), word(5)];
        assert_eq!(read_note(&topics, &data), Some((5, [9; 32], vec![1, 2, 3])));
        assert_eq!(read_note(&[nullified_topic(), word(5)], &data), None);
        let data = [&word(32)[..], &word(2), &[1; 32], &[2; 32]].concat();
        assert_eq!(read_nullified(&[nullified_topic()], &data), Some(vec![[1; 32], [2; 32]]));
    }
}
