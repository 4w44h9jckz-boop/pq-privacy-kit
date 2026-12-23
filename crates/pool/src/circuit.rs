//! The two statements as circuits of leanPCS's one gate (`quotient::circuit`).
//!
//! A circuit's free inputs are bits, in groups the [`Field`]s name, in the order the layout records. Its
//! public values are two words: `y`, the transfer's digest or `auth`, and the 32 bytes that bind the
//! transaction. A word's bit `i` is bit `i % 8` of its byte `i / 8`, as Keccak reads it.
//!
//! [`Fault`] plants one wrong constraint at a time. The tests show that each is caught: by a vector, or by
//! a cheat that the fault lets through and the circuit refuses.
use crate::{
    ARITY, LEVELS,
    note::{self, label},
    statement::{Shape, TransferWitness},
};
use pqkit_interfaces::Bytes32;
pub use pqkit_leanpcs::circuit::bits;
use pqkit_leanpcs::circuit::{W, be_word, constant, low_bits, pad, zeros};
use quotient::circuit::Src;

/// One of the pool's circuits.
pub type Built = pqkit_leanpcs::circuit::Built<Field>;
type C = pqkit_leanpcs::circuit::Builder<Field>;

/// What a group of free inputs holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The 32 bytes that bind the transaction.
    Bound,
    /// The authority `A`.
    Authority,
    /// The nullifying key.
    Nk,
    /// This spend's salt.
    Salt,
    /// The token.
    Token,
    /// Input `i`'s randomness.
    Random(usize),
    /// Input `i`'s amount, 128 bits, lowest first.
    InAmount(usize),
    /// Input `i`'s position at a level, two bits, lowest first.
    Direction(usize, usize),
    /// Input `i`'s three siblings at a level.
    Siblings(usize, usize),
    /// Output `j`'s note public key.
    OutNpk(usize),
    /// Output `j`'s amount, 128 bits, lowest first.
    OutAmount(usize),
    /// The authority's secret.
    Msk,
    /// A value that only a planted fault reads.
    Loose,
}

/// One wrong constraint, planted to show that the tests catch it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The transfer's `mpk` leaves out the nullifying key.
    MpkWithoutNk,
    /// A note leaves out its token.
    NoteWithoutToken,
    /// Every level puts the node first, whatever the direction.
    NoDirection,
    /// The adders drop their carries.
    NoCarry,
    /// The difference word is zero, whatever the amounts.
    NoBalance,
    /// The outputs take a token of their own.
    OutputToken,
    /// The first nullifier takes an index of its own.
    NullifierIndex,
    /// The nullifiers take a key of their own.
    NullifierKey,
    /// `auth` takes an authority of its own.
    AuthAuthority,
    /// The first root is a free value.
    FreeRoot,
    /// The first input counts an amount of its own.
    InputAmount,
    /// The first output counts an amount of its own.
    OutputAmount,
    /// The approval's authority is a free value, not the secret's hash.
    AuthorityFree,
    /// The approval's `auth` leaves out the salt.
    AuthorityWithoutSalt,
}

/// The faults of each circuit.
#[doc(hidden)]
pub const TRANSFER_FAULTS: [Fault; 12] = [
    Fault::MpkWithoutNk,
    Fault::NoteWithoutToken,
    Fault::NoDirection,
    Fault::NoCarry,
    Fault::NoBalance,
    Fault::OutputToken,
    Fault::NullifierIndex,
    Fault::NullifierKey,
    Fault::AuthAuthority,
    Fault::FreeRoot,
    Fault::InputAmount,
    Fault::OutputAmount,
];
#[doc(hidden)]
pub const AUTHORITY_FAULTS: [Fault; 2] = [Fault::AuthorityFree, Fault::AuthorityWithoutSalt];

/// The free inputs of a transfer for its witness and bound. A fault's loose value is `loose`, or zeros.
#[must_use]
pub fn transfer_inputs(built: &Built, w: &TransferWitness, bound: &Bytes32, loose: &[bool]) -> Vec<bool> {
    built.inputs(|f| match f {
        Field::Bound => bits(bound),
        Field::Authority => bits(&w.authority),
        Field::Nk => bits(&w.nk),
        Field::Salt => bits(&w.salt),
        Field::Token => bits(&w.token),
        Field::Random(i) => bits(&w.inputs[i].random),
        Field::InAmount(i) => low_bits(w.inputs[i].amount, 128),
        Field::Direction(i, d) => {
            let at = (w.inputs[i].path.index >> (2 * d)) & 3;
            low_bits(u128::from(at), 2)
        }
        Field::Siblings(i, d) => w.inputs[i].path.siblings[d].iter().flat_map(|s| bits(s)).collect(),
        Field::OutNpk(j) => bits(&w.outputs[j].npk),
        Field::OutAmount(j) => low_bits(w.outputs[j].amount, 128),
        Field::Msk => unreachable!("not a transfer's"),
        Field::Loose => loose.to_vec(),
    })
}

/// The free inputs of an approval.
#[must_use]
pub fn authority_inputs(built: &Built, msk: &Bytes32, salt: &Bytes32, bound: &Bytes32, loose: &[bool]) -> Vec<bool> {
    built.inputs(|f| match f {
        Field::Bound => bits(bound),
        Field::Msk => bits(msk),
        Field::Salt => bits(salt),
        Field::Loose => loose.to_vec(),
        other => unreachable!("{other:?} is not an approval's"),
    })
}

/// One level up: the node at the position `dir` gives, the siblings in the other positions in order.
fn level(c: &mut C, dir: &[Src], siblings: &[Src], node: &[Src], directed: bool) -> W {
    let s: Vec<&[Src]> = siblings.chunks(256).collect();
    if !directed {
        return c.keccak(&[node, s[0], s[1], s[2]]);
    }
    let (i0, i1) = (dir[0], dir[1]);
    let (n0, n1) = (c.not(i0), c.not(i1));
    let e = [c.and(n0, n1), c.and(i0, n1), c.and(n0, i1), c.and(i0, i1)];
    let c0 = c.mux(e[0], node, s[0]);
    let t = c.mux(e[1], node, s[1]);
    let c1 = c.mux(e[0], s[0], &t);
    let t = c.mux(e[2], node, s[2]);
    let c2 = c.mux(n1, s[1], &t);
    let c3 = c.mux(e[3], node, s[2]);
    c.keccak(&[&c0, &c1, &c2, &c3])
}

/// The transfer of `shape`, with a fault planted or none.
///
/// # Panics
///
/// If the shape does not fit leanPCS's largest circuit.
#[must_use]
pub fn transfer(shape: Shape, fault: Option<Fault>) -> Built {
    let is = |f: Fault| fault == Some(f);
    let mut c = C::new();
    let l = |t: &[u8]| constant(&label(t));
    let bound = c.input(Field::Bound, 256);
    let a = c.input(Field::Authority, 256);
    let nk = c.input(Field::Nk, 256);
    let salt = c.input(Field::Salt, 256);
    let token = c.input(Field::Token, 256);

    let mpk_nk = if is(Fault::MpkWithoutNk) { zeros(256) } else { nk.clone() };
    let mpk = c.keccak(&[&l(note::MPK), &a, &mpk_nk]);
    let auth_a = if is(Fault::AuthAuthority) { c.input(Field::Loose, 256) } else { a.clone() };
    let auth = c.keccak(&[&salt, &auth_a]);
    let note_token = if is(Fault::NoteWithoutToken) { zeros(256) } else { token.clone() };
    let out_token = if is(Fault::OutputToken) { c.input(Field::Loose, 256) } else { note_token.clone() };
    let null_nk = if is(Fault::NullifierKey) { c.input(Field::Loose, 256) } else { nk };
    let carries = !is(Fault::NoCarry);

    let (mut roots, mut nulls, mut outs) = (vec![], vec![], vec![]);
    let (mut sum_in, mut sum_out) = (zeros(136), zeros(136));
    for i in 0..shape.inputs {
        let random = c.input(Field::Random(i), 256);
        let amount = c.input(Field::InAmount(i), 128);
        let npk = c.keccak(&[&l(note::NPK), &mpk, &random]);
        let mut node = c.keccak(&[&l(note::NOTE), &npk, &note_token, &be_word(&amount)]);
        let mut index = Vec::with_capacity(2 * LEVELS);
        for d in 0..LEVELS {
            let dir = c.input(Field::Direction(i, d), 2);
            let siblings = c.input(Field::Siblings(i, d), 256 * (ARITY - 1));
            node = level(&mut c, &dir, &siblings, &node, !is(Fault::NoDirection));
            index.extend(dir);
        }
        let first = i == 0;
        roots.push(if first && is(Fault::FreeRoot) { c.input(Field::Loose, 256) } else { node });
        let index = if first && is(Fault::NullifierIndex) { c.input(Field::Loose, 2 * LEVELS) } else { index };
        nulls.push(c.keccak(&[&l(note::NULL), &null_nk, &be_word(&index)]));
        let counted = if first && is(Fault::InputAmount) { c.input(Field::Loose, 128) } else { amount };
        sum_in = c.add(&sum_in, &pad(&counted, 136), carries);
    }
    for j in 0..shape.outputs {
        let npk = c.input(Field::OutNpk(j), 256);
        let amount = c.input(Field::OutAmount(j), 128);
        outs.push(c.keccak(&[&l(note::NOTE), &npk, &out_token, &be_word(&amount)]));
        let counted = if j == 0 && is(Fault::OutputAmount) { c.input(Field::Loose, 128) } else { amount };
        sum_out = c.add(&sum_out, &pad(&counted, 136), carries);
    }
    let difference: W = if is(Fault::NoBalance) {
        zeros(256)
    } else {
        let d: W = sum_in.iter().zip(&sum_out).map(|(&x, &y)| c.xor(x, y)).collect();
        pad(&d, 256)
    };
    let y = c.keccak(&[&auth, &roots.concat(), &nulls.concat(), &outs.concat(), &difference]);
    c.finish(y, bound)
}

/// The approval by an authority of one secret, with a fault planted or none.
#[must_use]
pub fn authority(fault: Option<Fault>) -> Built {
    let is = |f: Fault| fault == Some(f);
    let mut c = C::new();
    let bound = c.input(Field::Bound, 256);
    let msk = c.input(Field::Msk, 256);
    let salt = c.input(Field::Salt, 256);
    let a = if is(Fault::AuthorityFree) {
        c.input(Field::Loose, 256)
    } else {
        c.keccak(&[&constant(&label(note::SPEND)), &msk])
    };
    let salt = if is(Fault::AuthorityWithoutSalt) { zeros(256) } else { salt };
    let auth = c.keccak(&[&salt, &a]);
    c.finish(auth, bound)
}
