//! The notes' tree: 4-ary, [`LEVELS`] levels, Keccak-256 of the four children.
//!
//! An empty leaf is 32 zero bytes, and an empty node the hash of four empty children. No note is zero,
//! since a note is a hash. The depth is fixed, so no inner node can be shown as a note.
use crate::{ARITY, LEAVES, LEVELS, note::keccak};
use pqkit_interfaces::{
    Bytes32,
    membership::{HeldSet, Path, Set},
};
use std::sync::OnceLock;

/// The empty node of each level, the leaves' first.
#[must_use]
pub fn empty() -> &'static [Bytes32; LEVELS + 1] {
    static EMPTY: OnceLock<[Bytes32; LEVELS + 1]> = OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut out = [[0; 32]; LEVELS + 1];
        for d in 0..LEVELS {
            out[d + 1] = parent(&[out[d]; ARITY]);
        }
        out
    })
}

/// A node from its children.
#[must_use]
pub fn parent(children: &[Bytes32; ARITY]) -> Bytes32 {
    keccak(&[&children[0], &children[1], &children[2], &children[3]])
}

/// The four children of a node, given one of them at `position` and the other three in order.
fn children(node: &Bytes32, position: usize, siblings: &[Bytes32]) -> [Bytes32; ARITY] {
    let mut out = [[0; 32]; ARITY];
    let mut s = siblings.iter();
    for (i, c) in out.iter_mut().enumerate() {
        *c = if i == position { *node } else { *s.next().expect("three siblings") };
    }
    out
}

/// The set of the pool's notes.
#[derive(Debug, Clone, Copy, Default)]
pub struct Notes;

impl Set for Notes {
    /// The root of `leaf` under `path`, or 32 zero bytes for a path of the wrong shape. No root is zero.
    fn root_of(&self, leaf: &Bytes32, path: &Path) -> Bytes32 {
        if path.index >= LEAVES || path.siblings.len() != LEVELS || path.siblings.iter().any(|s| s.len() != ARITY - 1) {
            return [0; 32];
        }
        let (mut node, mut at) = (*leaf, path.index as usize);
        for level in &path.siblings {
            node = parent(&children(&node, at % ARITY, level));
            at /= ARITY;
        }
        node
    }
}

/// A tree whose leaves the caller holds, as a wallet or an indexer does.
#[derive(Debug, Clone)]
pub struct Tree {
    /// Every level's nodes that are not empty, the leaves first.
    levels: Vec<Vec<Bytes32>>,
}

impl Default for Tree {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self { levels: vec![Vec::new(); LEVELS + 1] }
    }

    /// The number of leaves.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.levels[0].len() as u64
    }

    /// Whether there is no leaf.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    fn node(&self, level: usize, i: usize) -> Bytes32 {
        self.levels[level].get(i).copied().unwrap_or(empty()[level])
    }
}

impl Set for Tree {
    fn root_of(&self, leaf: &Bytes32, path: &Path) -> Bytes32 {
        Notes.root_of(leaf, path)
    }
}

impl HeldSet for Tree {
    fn append(&mut self, leaf: Bytes32) -> Option<u64> {
        let index = self.len();
        if index >= LEAVES {
            return None;
        }
        self.levels[0].push(leaf);
        let mut at = index as usize;
        for level in 0..LEVELS {
            at /= ARITY;
            let first = at * ARITY;
            let node = parent(&core::array::from_fn(|j| self.node(level, first + j)));
            let up = &mut self.levels[level + 1];
            if at < up.len() {
                up[at] = node;
            } else {
                up.push(node);
            }
        }
        Some(index)
    }

    fn root(&self) -> Bytes32 {
        self.node(LEVELS, 0)
    }

    fn path(&self, index: u64) -> Option<Path> {
        if index >= self.len() {
            return None;
        }
        let mut at = index as usize;
        let mut siblings = Vec::with_capacity(LEVELS);
        for level in 0..LEVELS {
            let first = at / ARITY * ARITY;
            siblings.push((first..first + ARITY).filter(|&i| i != at).map(|i| self.node(level, i)).collect());
            at /= ARITY;
        }
        Some(Path { index, siblings })
    }
}
