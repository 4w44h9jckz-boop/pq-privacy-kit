//! Feasibility check for PLAN.md Section 5: a transfer shaped like Railgun's, on leanPCS's circuit builder.
//!
//! Public: a digest over (Merkle roots, nullifiers, output commitments, a zero word) and the 32 bytes that
//! bind the transaction. Private: the spend secret, the nullifying key, the token, the notes and their paths.
//! The zero word is `sum of inputs XOR sum of outputs`: the pool contract hashes zeros there, so a transfer
//! that does not balance has no accepted proof.
//!
//! `cargo run --release` counts rows for several shapes. `cargo run --release -- prove` also proves one.
use evm_link::{frame::proof_frame_gas, machine::Chain};
use pcs_claim::lean_pcs::block_proves;
use quotient::circuit::{Builder, Circuit, Src, public_words};

use quotient::statement::{Statement, key_of};
use quotient::v5z::{
    circuit::HalfCircuit,
    index::Index,
    prover, supported,
    verifier::{open, verify, verify_openings},
};
use revm::primitives::Address;
use sha3::{Digest, Keccak256};
use std::time::Instant;
#[global_allocator]
static A: prover_alloc::ProverAlloc = prover_alloc::ProverAlloc;
type W = Vec<Src>;
type H = [u8; 32];
fn lab(s: &str) -> H {
    let mut o = [0; 32];
    o[..s.len()].copy_from_slice(s.as_bytes());
    o
}
fn k(p: &[&[u8]]) -> H {
    let mut h = Keccak256::new();
    for x in p {
        h.update(x)
    }
    h.finalize().into()
}
fn cst(b: &[u8]) -> W {
    bits(b)
        .into_iter()
        .map(|x| if x { Src::One } else { Src::Zero })
        .collect()
}
fn bits(b: &[u8]) -> Vec<bool> {
    (0..8 * b.len()).map(|i| (b[i / 8] >> (i % 8)) & 1 == 1).collect()
}
struct C {
    b: Builder,
    perms: usize,
}
impl C {
    fn inp(&mut self, n: usize) -> W {
        (0..n).map(|_| self.b.input()).collect()
    }
    fn keccak(&mut self, msg: &[&[Src]]) -> W {
        let mut m: W = msg.concat();
        let n = m.len() / 8;
        let blocks = n / 136 + 1;
        m.resize(blocks * 1088, Src::Zero);
        m[n * 8] = Src::One;
        let l = m.len();
        m[l - 1] = Src::One;
        let mut st = [[Src::Zero; 64]; 25];
        for bl in m.chunks(1088) {
            for (i, &x) in bl.iter().enumerate() {
                st[i / 64][i % 64] = self.b.xor(st[i / 64][i % 64], x);
            }
            st = self.b.keccak_f(st);
            self.perms += 1;
        }
        (0..256).map(|i| st[i / 64][i % 64]).collect()
    }
    fn and(&mut self, a: Src, b: Src) -> Src {
        let na = self.b.not(a);
        self.b.chi(Src::Zero, na, b)
    }
    fn mux(&mut self, s: Src, a: &[Src], b: &[Src]) -> W {
        // s ? a : b
        let ns = self.b.not(s);
        a.iter()
            .zip(b)
            .map(|(&x, &y)| {
                let d = self.b.xor(x, y);
                self.b.chi(y, ns, d)
            })
            .collect()
    }
    fn add(&mut self, a: &[Src], b: &[Src]) -> W {
        let mut c = Src::Zero;
        let mut o = vec![];
        for i in 0..a.len() {
            let ab = self.b.xor(a[i], b[i]);
            o.push(self.b.xor(ab, c));
            let ac = self.b.xor(a[i], c);
            let t = self.and(ab, ac);
            c = self.b.xor(a[i], t); // majority
        }
        o
    }
    fn level(&mut self, ar: usize, node: W) -> W {
        if ar == 2 {
            let d = self.b.input();
            let s = self.inp(256);
            let l = self.mux(d, &s, &node);
            let r = self.mux(d, &node, &s);
            return self.keccak(&[&l, &r]);
        }
        let (i0, i1) = (self.b.input(), self.b.input());
        let s: Vec<W> = (0..3).map(|_| self.inp(256)).collect();
        let (n0, n1) = (self.b.not(i0), self.b.not(i1));
        let e = [self.and(n0, n1), self.and(i0, n1), self.and(n0, i1), self.and(i0, i1)];
        let c0 = self.mux(e[0], &node, &s[0]);
        let t = self.mux(e[1], &node, &s[1]);
        let c1 = self.mux(e[0], &s[0], &t);
        let t = self.mux(e[2], &node, &s[2]);
        let c2 = self.mux(n1, &s[1], &t);
        let c3 = self.mux(e[3], &node, &s[2]);
        self.keccak(&[&c0, &c1, &c2, &c3])
    }
}
const L_: [&str; 5] = ["pool/spend", "pool/mpk", "pool/npk", "pool/note", "pool/null"];
fn build(n: usize, m: usize, ar: usize, depth: usize, log: Option<usize>) -> (usize, usize, Option<Circuit>, W) {
    let mut c = C {
        b: Builder::new(),
        perms: 0,
    };
    let l: Vec<W> = L_.iter().map(|s| cst(&lab(s))).collect();
    let (msk, nk, token, bound) = (c.inp(256), c.inp(256), c.inp(256), c.inp(256));
    let spk = c.keccak(&[&l[0], &msk]);
    let mpk = c.keccak(&[&l[1], &spk, &nk]);
    let pad = |v: &W, k: usize| {
        let mut v = v.clone();
        v.resize(k, Src::Zero);
        v
    };
    let (mut roots, mut nulls, mut outs) = (vec![], vec![], vec![]);
    let mut si = vec![Src::Zero; 136];
    let mut so = si.clone();
    for _ in 0..n {
        let r = c.inp(256);
        let v = c.inp(128);
        let npk = c.keccak(&[&l[2], &mpk, &r]);
        let mut node = c.keccak(&[&l[3], &npk, &token, &pad(&v, 256)]);
        // the index bits are the path's own direction inputs, collected as they are made
        let mut idx = vec![];
        for _ in 0..depth {
            let at = c.b.len() as u32;
            node = c.level(ar, node);
            idx.push(Src::Row(at));
            if ar == 4 {
                idx.push(Src::Row(at + 1));
            }
        }
        nulls.push(c.keccak(&[&l[4], &nk, &pad(&idx, 256)]));
        roots.push(node);
        si = c.add(&si, &pad(&v, 136));
    }
    for _ in 0..m {
        let npk = c.inp(256);
        let v = c.inp(128);
        outs.push(c.keccak(&[&l[3], &npk, &token, &pad(&v, 256)]));
        so = c.add(&so, &pad(&v, 136));
    }
    let diff: W = si.iter().zip(&so).map(|(&a, &b)| c.b.xor(a, b)).collect();
    let all: W = [roots.concat(), nulls.concat(), outs.concat(), pad(&diff, 256)].concat();
    let y = c.keccak(&[&all]);
    let (rows, perms) = (c.b.len(), c.perms);
    let circ = log.map(|g| c.b.finish(g, &public_words(&y, &bound)));
    (rows, perms, circ, y)
}
/// A witness and the digest the pool contract would compute (difference word zero).
fn witness(n: usize, m: usize, ar: usize, depth: usize, cheat: bool) -> (Vec<bool>, H, H) {
    let f = |t: &str, i: usize| k(&[t.as_bytes(), &[i as u8], &(depth as u64).to_be_bytes()]);
    let (msk, nk, bound) = (f("msk", 0), f("nk", 0), f("bound", 0));
    let mut token = [0; 32];
    token[..20].copy_from_slice(&f("t", 0)[..20]);
    let l: Vec<H> = L_.iter().map(|s| lab(s)).collect();
    let spk = k(&[&l[0], &msk]);
    let mpk = k(&[&l[1], &spk, &nk]);
    let word = |v: u128| {
        let mut o = [0u8; 32];
        o[..16].copy_from_slice(&v.to_le_bytes());
        o
    };
    let mut w = [bits(&msk), bits(&nk), bits(&token), bits(&bound)].concat();
    let leafs: Vec<(H, u128, H)> = (0..n)
        .map(|i| {
            let v = 1000u128 << (100 + i);
            let r = f("r", i);
            let npk = k(&[&l[2], &mpk, &r]);
            (r, v, k(&[&l[3], &npk, &token, &word(v)]))
        })
        .collect();
    // The spent notes are leaves 0..n of one tree whose other leaves are filler; small dense build of the first block.
    let mut zero = vec![f("fill", 0)];
    for d in 0..depth {
        let z = zero[d];
        zero.push(if ar == 2 { k(&[&z, &z]) } else { k(&[&z, &z, &z, &z]) });
    }
    let mut lv: Vec<Vec<H>> = vec![leafs.iter().map(|x| x.2).collect()];
    for d in 0..depth {
        let cur = &lv[d];
        let g = |i: usize| *cur.get(i).unwrap_or(&zero[d]);
        lv.push(
            (0..cur.len().div_ceil(ar))
                .map(|i| {
                    let ch: Vec<H> = (0..ar).map(|j| g(i * ar + j)).collect();
                    k(&ch.iter().map(|x| &x[..]).collect::<Vec<_>>())
                })
                .collect(),
        );
    }
    let root = lv[depth][0];
    let mut nul = vec![];
    for (i, (r, v, _)) in leafs.iter().enumerate() {
        w.extend(bits(r));
        w.extend(bits(&v.to_le_bytes()));
        let mut p = i;
        for d in 0..depth {
            let pos = p % ar;
            if ar == 2 {
                w.push(pos == 1)
            } else {
                w.push(pos & 1 == 1);
                w.push(pos >> 1 == 1)
            }
            for j in 0..ar {
                if j != pos {
                    w.extend(bits(lv[d].get(p / ar * ar + j).unwrap_or(&zero[d])))
                }
            }
            p /= ar;
        }
        nul.push(k(&[&l[4], &nk, &word(i as u128)]));
    }
    let tot: u128 = leafs.iter().map(|x| x.1).sum();
    let mut left = tot + cheat as u128;
    let mut outs = vec![];
    for j in 0..m {
        let v = if j + 1 == m { left } else { 7 << j };
        left -= v;
        let npk = f("out", j);
        w.extend(bits(&npk));
        w.extend(bits(&v.to_le_bytes()));
        outs.push(k(&[&l[3], &npk, &token, &word(v)]));
    }
    let mut all: Vec<H> = vec![root; n];
    all.extend(nul);
    all.extend(outs);
    all.push([0; 32]);
    (w, k(&all.iter().map(|x| &x[..]).collect::<Vec<_>>()), bound)
}
fn read(v: &[u8], w: &[Src]) -> H {
    let mut o = [0; 32];
    for (i, s) in w.iter().enumerate() {
        if let Src::Row(r) = s {
            o[i / 8] |= v[*r as usize] << (i % 8)
        }
    }
    o
}
fn main() {
    println!("in out arity levels leaves perms rows fits2^22");
    for (n, m, ar, d) in [
        (1, 2, 2, 16),
        (2, 2, 2, 16),
        (1, 2, 2, 32),
        (1, 2, 4, 8),
        (2, 2, 4, 8),
        (2, 2, 4, 10),
        (2, 2, 4, 12),
        (1, 2, 4, 16),
        (2, 2, 4, 16),
        (2, 3, 4, 10),
    ] {
        let (rows, perms, _, _) = build(n, m, ar, d, None);
        println!(
            "{n} {m} {ar} {d} 2^{} {perms} {rows} {}",
            if ar == 2 { d } else { 2 * d },
            rows + 504 + 16 <= 1 << 22
        );
    }
    if std::env::args().nth(1).is_none() {
        return;
    }
    prover::set_memory_defaults();
    let th = pcs_claim::threads_from_env();
    let (n, m, ar, d, g) = (2, 2, 4, 8, 22);
    assert!(supported(g));
    let (_, _, circ, yw) = build(n, m, ar, d, Some(g));
    let circ = circ.unwrap();
    let (w, y, bound) = witness(n, m, ar, d, false);
    println!(
        "honest digest equals the contract's: {}",
        read(&circ.outputs(&w), &yw) == y
    );
    let (wc, yc, _) = witness(n, m, ar, d, true);
    println!(
        "outputs exceeding inputs by 1 refused: {}",
        read(&circ.outputs(&wc), &yw) != yc
    );
    let mut flip = w.clone();
    flip[3] ^= true;
    println!("another spend secret refused: {}", read(&circ.outputs(&flip), &yw) != y);
    // The first sibling bit of input 0: after msk, nk, token, bound, the note's random and value, two index bits.
    let mut flip = w.clone();
    flip[4 * 256 + 256 + 128 + 2] ^= true;
    println!(
        "a note outside the tree refused: {}",
        read(&circ.outputs(&flip), &yw) != y
    );
    let t = Instant::now();
    let half = HalfCircuit::of(&circ);
    let index = Index::new(&half);
    let com = index.commitment();
    println!(
        "setup {:.1}s, threads {th}, padding rows {}",
        t.elapsed().as_secs_f64(),
        half.padding_rows().len()
    );
    let piop = {
        let mut a = [0u8; 20];
        a[19] = 0x77;
        a
    };
    let mut chain = Chain::default();
    let code = evm::v5z::contract(g, &com);
    chain.install(Address::from(piop), &code.code);
    let st = Statement {
        y,
        root: bound,
        piop: key_of(piop),
    };
    for run in 0..3 {
        let t = Instant::now();
        let cells = circ.cells(&w);
        let p = prover::prove(&half, &index, &com, &st, &cells);
        let op = open(p.tables, &p.claims, &index);
        let tp = t.elapsed().as_secs_f64();
        let ok =
            verify(&com, &st, &p.proof, g).is_ok() && verify_openings(g, &com, &p.commitments, &p.claims, &op).is_ok();
        let pcs = evm::v5z::statement(&com, &p.commitments, &p.claims);
        let pairs: Vec<_> = evm::v5z::pcs_claims(&com, &p.commitments, &p.claims)
            .into_iter()
            .zip(op.0.iter().cloned())
            .collect();
        let data = evm::v5z::frame(&st, &p.proof, &pcs).unwrap();
        let ex = chain.proof_frame_execution(&data).unwrap();
        let mut other = st.clone();
        other.root[0] ^= 1;
        println!(
            "run {run}: prove {tp:.2}s verified {ok} block_proves {} evm {} frame {}B gas {} | other tx refused {}",
            block_proves(&pcs, &pairs),
            chain.leanpcs_verifier(&data, ex).accepted,
            data.len(),
            proof_frame_gas(&data, ex).total,
            verify(&com, &other, &p.proof, g)
                .map(|(c, cl)| verify_openings(g, &com, &c, &cl, &op).is_err())
                .unwrap_or(true)
        );
    }
}
