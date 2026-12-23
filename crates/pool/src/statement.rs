//! The two statements of a spend (`spec/pool.md`): the pool's transfer, and the authority's approval.
//! Both are bound to the same transaction and show the same `auth`; the contract accepts the two only
//! together.
use crate::{ARITY, LEAVES, LEVELS, note, tree::Notes};
use pqkit_interfaces::{
    Bytes32,
    membership::{Path, Set},
    proof::Statement,
};

/// How many notes a transfer spends and creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Shape {
    /// Notes spent.
    pub inputs: usize,
    /// Notes created. A withdrawal is one of them.
    pub outputs: usize,
}

/// The shapes v0.1 proves: one or two notes in, two out.
pub const SHAPES: [Shape; 2] = [Shape { inputs: 1, outputs: 2 }, Shape { inputs: 2, outputs: 2 }];

impl Shape {
    /// Whether v0.1 proves this shape.
    #[must_use]
    pub fn supported(&self) -> bool {
        SHAPES.contains(self)
    }

    /// Keccak-f permutations of the circuit: `n · (3 + L) + m + 2 + D`, `D` the digest's blocks.
    #[must_use]
    pub fn permutations(&self) -> usize {
        let words = 1 + 2 * self.inputs + self.outputs + 1;
        self.inputs * (3 + LEVELS) + self.outputs + 2 + (32 * words / 136 + 1)
    }
}

/// What the contract knows of a transfer, besides the transaction it binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPublic {
    /// `keccak256(salt ‖ A)`, which the authority's proof shows too.
    pub auth: Bytes32,
    /// A root of the notes' tree for each input.
    pub roots: Vec<Bytes32>,
    /// One per input.
    pub nullifiers: Vec<Bytes32>,
    /// The new notes. A withdrawal's the contract computes itself.
    pub outputs: Vec<Bytes32>,
}

impl TransferPublic {
    /// The shape these values are of, if the roots and the nullifiers agree.
    #[must_use]
    pub fn shape(&self) -> Option<Shape> {
        (self.roots.len() == self.nullifiers.len())
            .then_some(Shape { inputs: self.roots.len(), outputs: self.outputs.len() })
    }

    /// The digest the circuit outputs and the contract recomputes.
    #[must_use]
    pub fn digest(&self) -> Bytes32 {
        note::digest(&self.auth, &self.roots, &self.nullifiers, &self.outputs)
    }
}

/// A note the transfer spends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spent {
    /// The note's randomness.
    pub random: Bytes32,
    /// Its amount.
    pub amount: u128,
    /// Where it is in the tree.
    pub path: Path,
}

/// A note the transfer creates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    /// The receiver's note public key, or a withdrawal's address word.
    pub npk: Bytes32,
    /// Its amount.
    pub amount: u128,
}

/// What the device that proves a transfer knows. It has the authority's value and the nullifying key,
/// never the secret that approves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferWitness {
    /// The authority `A` the notes were made for.
    pub authority: Bytes32,
    /// The nullifying key.
    pub nk: Bytes32,
    /// This spend's salt.
    pub salt: Bytes32,
    /// The one token of every note.
    pub token: Bytes32,
    /// The notes spent.
    pub inputs: Vec<Spent>,
    /// The notes created.
    pub outputs: Vec<Created>,
}

impl TransferWitness {
    /// The public values this witness gives, the roots as its paths compute them.
    #[must_use]
    pub fn public(&self) -> TransferPublic {
        let mpk = note::mpk(&self.authority, &self.nk);
        TransferPublic {
            auth: note::auth(&self.salt, &self.authority),
            roots: self
                .inputs
                .iter()
                .map(|s| Notes.root_of(&note::note(&note::npk(&mpk, &s.random), &self.token, s.amount), &s.path))
                .collect(),
            nullifiers: self.inputs.iter().map(|s| note::nullifier(&self.nk, s.path.index)).collect(),
            outputs: self.outputs.iter().map(|c| note::note(&c.npk, &self.token, c.amount)).collect(),
        }
    }

    /// The shape of the witness.
    #[must_use]
    pub fn shape(&self) -> Shape {
        Shape { inputs: self.inputs.len(), outputs: self.outputs.len() }
    }
}

fn total(amounts: impl Iterator<Item = u128>) -> (u128, u128) {
    amounts.fold((0, 0), |(hi, lo), a| {
        let (lo, carry) = lo.overflowing_add(a);
        (hi + u128::from(carry), lo)
    })
}

/// The pool's statement: the notes spent are in the tree under the given roots, made for the authority
/// behind `auth`; their nullifiers are those of their leaves; the notes created are of the same token;
/// and the amounts balance.
#[derive(Debug, Clone, Copy)]
pub struct Transfer;

impl Statement for Transfer {
    type Public = TransferPublic;
    type Witness = TransferWitness;

    fn holds(public: &TransferPublic, w: &TransferWitness) -> bool {
        let shape = w.shape();
        shape.supported()
            && public.shape() == Some(shape)
            && w.inputs.iter().all(|s| {
                s.path.index < LEAVES
                    && s.path.siblings.len() == LEVELS
                    && s.path.siblings.iter().all(|l| l.len() == ARITY - 1)
            })
            && w.public() == *public
            && total(w.inputs.iter().map(|s| s.amount)) == total(w.outputs.iter().map(|c| c.amount))
    }
}

/// The authority's statement for one secret: `auth = keccak256(salt ‖ keccak256(label ‖ msk))`.
#[derive(Debug, Clone, Copy)]
pub struct Approves;

impl Statement for Approves {
    /// `auth`.
    type Public = Bytes32;
    /// `msk` and the salt.
    type Witness = (Bytes32, Bytes32);

    fn holds(auth: &Bytes32, (msk, salt): &(Bytes32, Bytes32)) -> bool {
        note::auth(salt, &note::authority(msk)) == *auth
    }
}
