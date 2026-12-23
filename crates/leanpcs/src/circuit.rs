//! Circuits of leanPCS's one gate (`quotient::circuit`), with Keccak-256 and a few bit operations.
//!
//! A circuit's free inputs are bits, in groups that a protocol names with its own type `F`, in the order
//! the layout records. A word's bit `i` is bit `i % 8` of its byte `i / 8`, as Keccak reads it.
use core::fmt::Debug;
use pqkit_interfaces::Bytes32;
use quotient::circuit::{Builder as Gates, Circuit, PUBLIC_WORDS, RANDOM_ROWS, Src, WORD_BITS, public_words};
use quotient::v5z::{MAX_LOG_ROWS, MIN_LOG_ROWS};

/// Wires, one bit each.
pub type W = Vec<Src>;

/// Bits of a byte string, as a circuit reads them.
#[must_use]
pub fn bits(bytes: &[u8]) -> Vec<bool> {
    (0..8 * bytes.len()).map(|i| (bytes[i / 8] >> (i % 8)) & 1 == 1).collect()
}

/// The low `n` bits of a number, lowest first.
#[must_use]
pub fn low_bits(x: u128, n: usize) -> Vec<bool> {
    (0..n).map(|j| (x >> j) & 1 == 1).collect()
}

/// Where bit `j` of a big-endian number sits in its word.
fn be_wire(j: usize) -> usize {
    (31 - j / 8) * 8 + j % 8
}

/// Wires that hold `bytes`.
#[must_use]
pub fn constant(bytes: &[u8]) -> W {
    bits(bytes).into_iter().map(|x| if x { Src::One } else { Src::Zero }).collect()
}

/// `n` zero wires.
#[must_use]
pub fn zeros(n: usize) -> W {
    vec![Src::Zero; n]
}

/// `v`, padded with zero wires to `n`.
#[must_use]
pub fn pad(v: &[Src], n: usize) -> W {
    let mut v = v.to_vec();
    v.resize(n, Src::Zero);
    v
}

/// A word holding a big-endian number whose bits, lowest first, are `low`.
#[must_use]
pub fn be_word(low: &[Src]) -> W {
    let mut w = zeros(256);
    for (j, &b) in low.iter().enumerate() {
        w[be_wire(j)] = b;
    }
    w
}

/// A circuit, the order of its free inputs, and where its public words are.
pub struct Built<F> {
    /// The circuit, closed on `2^log_rows` rows.
    pub circuit: Circuit,
    /// The groups of free inputs, in order, with their lengths in bits.
    pub layout: Vec<(F, usize)>,
    /// `log2` of its rows.
    pub log_rows: usize,
    /// Rows used before closing it.
    pub rows: usize,
    /// Keccak-f permutations.
    pub permutations: usize,
    y: W,
    bound: W,
}

impl<F: Copy + Debug> Built<F> {
    /// The free inputs, each group's bits from `value`.
    ///
    /// # Panics
    ///
    /// If `value` gives a group a length other than the layout's.
    #[must_use]
    pub fn inputs(&self, value: impl Fn(F) -> Vec<bool>) -> Vec<bool> {
        let mut out = Vec::new();
        for &(field, n) in &self.layout {
            let v = value(field);
            assert_eq!(v.len(), n, "{field:?}");
            out.extend(v);
        }
        out
    }

    /// The public words, `y` and the bound, that the circuit computes from its inputs.
    #[must_use]
    pub fn evaluate(&self, inputs: &[bool]) -> (Bytes32, Bytes32) {
        let v = self.circuit.outputs(inputs);
        (read(&v, &self.y), read(&v, &self.bound))
    }
}

fn read(v: &[u8], wires: &[Src]) -> Bytes32 {
    let mut out = [0; 32];
    for (i, s) in wires.iter().enumerate() {
        let bit = match s {
            Src::One => 1,
            Src::Row(r) => v[*r as usize],
            _ => 0,
        };
        out[i / 8] |= bit << (i % 8);
    }
    out
}

/// A circuit being built.
pub struct Builder<F> {
    gates: Gates,
    perms: usize,
    layout: Vec<(F, usize)>,
}

impl<F> Default for Builder<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F> Builder<F> {
    /// An empty circuit.
    #[must_use]
    pub fn new() -> Self {
        Self { gates: Gates::new(), perms: 0, layout: Vec::new() }
    }

    /// `n` free inputs, named `field`.
    pub fn input(&mut self, field: F, n: usize) -> W {
        self.layout.push((field, n));
        (0..n).map(|_| self.gates.input()).collect()
    }

    /// Keccak-256 of whole bytes.
    ///
    /// # Panics
    ///
    /// If the parts are not whole bytes.
    pub fn keccak(&mut self, parts: &[&[Src]]) -> W {
        let mut m: W = parts.concat();
        assert_eq!(m.len() % 8, 0);
        let n = m.len() / 8;
        let blocks = n / 136 + 1;
        m.resize(blocks * 1088, Src::Zero);
        m[n * 8] = Src::One;
        let last = m.len() - 1;
        m[last] = Src::One;
        let mut st = [[Src::Zero; 64]; 25];
        for block in m.chunks(1088) {
            for (i, &x) in block.iter().enumerate() {
                st[i / 64][i % 64] = self.gates.xor(st[i / 64][i % 64], x);
            }
            st = self.gates.keccak_f(st);
            self.perms += 1;
        }
        (0..256).map(|i| st[i / 64][i % 64]).collect()
    }

    /// `a ⊕ b`.
    pub fn xor(&mut self, a: Src, b: Src) -> Src {
        self.gates.xor(a, b)
    }

    /// `¬a`.
    pub fn not(&mut self, a: Src) -> Src {
        self.gates.not(a)
    }

    /// `a ∧ b`.
    pub fn and(&mut self, a: Src, b: Src) -> Src {
        let na = self.gates.not(a);
        self.gates.chi(Src::Zero, na, b)
    }

    /// `s ? a : b`, bit by bit.
    pub fn mux(&mut self, s: Src, a: &[Src], b: &[Src]) -> W {
        let ns = self.gates.not(s);
        a.iter()
            .zip(b)
            .map(|(&x, &y)| {
                let d = self.gates.xor(x, y);
                self.gates.chi(y, ns, d)
            })
            .collect()
    }

    /// `a + b`, as long as `a`, lowest bit first; without carries if `carries` is false, which only a
    /// planted fault wants.
    pub fn add(&mut self, a: &[Src], b: &[Src], carries: bool) -> W {
        let mut c = Src::Zero;
        let mut out = Vec::with_capacity(a.len());
        for i in 0..a.len() {
            let ab = self.gates.xor(a[i], b[i]);
            out.push(self.gates.xor(ab, c));
            if carries {
                let ac = self.gates.xor(a[i], c);
                let t = self.and(ab, ac);
                c = self.gates.xor(a[i], t);
            }
        }
        out
    }

    /// Closes the circuit on the fewest rows leanPCS takes, with `y` and `bound` public.
    ///
    /// # Panics
    ///
    /// If it does not fit leanPCS's largest circuit.
    #[must_use]
    pub fn finish(self, y: W, bound: W) -> Built<F> {
        let rows = self.gates.len();
        let log_rows = (MIN_LOG_ROWS..=MAX_LOG_ROWS)
            .find(|&g| rows + PUBLIC_WORDS * (WORD_BITS - 1) + RANDOM_ROWS <= 1 << g)
            .unwrap_or_else(|| panic!("{rows} rows do not fit 2^{MAX_LOG_ROWS}"));
        let circuit = self.gates.finish(log_rows, &public_words(&y, &bound));
        Built { circuit, layout: self.layout, log_rows, rows, permutations: self.perms, y, bound }
    }
}
