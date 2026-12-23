//! A block's aggregate: a leanSPHINCS proof leaves the transaction, the block proves it once, and the
//! transaction's hash, effects and approvals stay as they were.
mod common;
use common::*;
use pqkit_devchain::{
    Chain, Frame, FrameTx, Invalid, Mode, Wrapper,
    rlp::Item,
    tx::{
        APPROVE_SCOPE_MASK, ELIDED_FLAG, LEANSPHINCS_VERIFIER, STRIPPED_GAS, claim_length, resolve_claim,
        stripped_record,
    },
};

/// Dependency records, each with its proof.
type Proofs = Vec<(Vec<u8>, Vec<u8>)>;

/// The transaction with its leanSPHINCS frames elided, and each stripped proof with its record.
fn strip(t: &FrameTx) -> (FrameTx, Proofs) {
    let h = t.sig_hash_40().unwrap();
    let mut proofs = vec![];
    let mut out = t.clone();
    for f in out.frames.iter_mut().filter(|f| f.mode == Mode::Proof && f.target == Some(LEANSPHINCS_VERIFIER)) {
        let end = claim_length(&f.data).unwrap();
        let proof = f.data.split_off(end);
        let record = stripped_record(&LEANSPHINCS_VERIFIER, &resolve_claim(&f.data, &h).unwrap(), proof.len() as u32);
        f.data.extend((proof.len() as u32).to_be_bytes());
        f.flags = ELIDED_FLAG;
        proofs.push((record, proof));
    }
    (out, proofs)
}

fn wrap(t: &FrameTx, proofs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let pairs = proofs.iter().map(|(r, p)| Item::List(vec![Item::Bytes(r.clone()), Item::Bytes(p.clone())]));
    Item::List(vec![Item::Bytes(t.encode()), Item::List(pairs.collect())]).encode()
}

struct Case {
    alice: Eoa,
    bob: Eoa,
    chain: Chain,
    signed: FrameTx,
}

/// Alice pays Bob, with her own proof and a leanSPHINCS key's signature of the transaction.
fn case(nonce: u64, chain: Option<Chain>) -> Case {
    let (alice, bob) = (Eoa::new(1), Eoa::new(2));
    let chain = chain.unwrap_or_else(|| chain_with(&[&alice]));
    let sk = lean(9);
    let frames = vec![
        alice.frame(),
        lean_frame(&sk),
        Frame::verify(APPROVE_SCOPE_MASK),
        Frame::send(bob.address(), ETH, 30_000, vec![]),
    ];
    let signed = sign(tx(alice.address(), nonce, frames), &[&alice], &[&sk]);
    Case { alice, bob, chain, signed }
}

#[test]
fn a_stripped_proof_moves_to_the_aggregate_and_nothing_else_changes() {
    let c = case(0, None);
    let (stripped, proofs) = strip(&c.signed);
    assert_eq!(stripped.sig_hash_40(), c.signed.sig_hash_40(), "the hash elides the proof anyway");

    let mut inline = c.chain.clone();
    let r = inline.submit(&c.signed).unwrap();
    let mut aggregated = c.chain.clone();
    let b = aggregated.include(&[(&wrap(&stripped, &proofs), &[])]).unwrap();
    let s = &b.receipts[0];

    assert_eq!(s.hash, r.hash);
    assert_eq!(b.dependencies, vec![proofs[0].0.clone()]);
    assert_eq!(b.bytes[0], stripped.encode().len());
    // The proof's 6,772 bytes leave, the length's 4 come in, and two RLP length prefixes shrink by a byte.
    assert_eq!(c.signed.encode().len() - b.bytes[0], 6_772 - 4 + 2);
    for chain in [&inline, &aggregated] {
        assert_eq!(chain.balance(c.bob.address()), ETH);
        assert_eq!(chain.nonce(c.alice.address()), 1);
    }
    // The floor charged the proof's 6,772 bytes; the aggregate charges a dependency instead.
    assert!(r.gas_used > 300_000, "{}", r.gas_used);
    assert!(s.gas_used < r.gas_used / 4 && s.gas_used > STRIPPED_GAS, "{}", s.gas_used);
    assert_eq!(c.chain.balance(c.alice.address()) - aggregated.balance(c.alice.address()), ETH + s.fee);
    println!(
        "inline: {} gas, {} bytes; aggregated: {} gas, {} bytes in the block, {} in the wrapper",
        r.gas_used,
        c.signed.encode().len(),
        s.gas_used,
        b.bytes[0],
        wrap(&stripped, &proofs).len()
    );
}

#[test]
fn the_aggregate_proves_every_dependency_and_nothing_more() {
    let c = case(0, None);
    let (stripped, proofs) = strip(&c.signed);
    let include = |w: &[u8]| c.chain.clone().include(&[(w, &[])]);

    assert_eq!(c.chain.clone().submit(&stripped), Err(Invalid("an elided proof frame outside a block's aggregate")));
    assert_eq!(include(&wrap(&stripped, &[])), Err(Invalid("a dependency is not proven")));
    let mut bad = proofs.clone();
    bad[0].1[100] ^= 1;
    assert_eq!(include(&wrap(&stripped, &bad)), Err(Invalid("a dependency's proof does not verify")));
    // A proof of another transaction's claim is a proof, but not of this block's dependency.
    let other = strip(&case(1, None).signed).1;
    assert_eq!(
        include(&wrap(&stripped, &[proofs.clone(), other.clone()].concat())),
        Err(Invalid("the aggregate proves what no transaction depends on"))
    );
    assert_eq!(include(&wrap(&stripped, &other)), Err(Invalid("a dependency is not proven")));
    // The record names the length the transaction signed.
    let mut short = proofs.clone();
    short[0].1.pop();
    assert_eq!(include(&wrap(&stripped, &short)), Err(Invalid("a dependency's proof does not verify")));

    // Only leanSPHINCS loses its proof, and only as `elide` would write it.
    let mut secp = stripped.clone();
    let end = claim_length(&secp.frames[0].data).unwrap();
    secp.frames[0].data.truncate(end);
    secp.frames[0].data.extend(65u32.to_be_bytes());
    secp.frames[0].flags = ELIDED_FLAG;
    assert_eq!(include(&wrap(&secp, &proofs)), Err(Invalid("elided proof frame")));
    let mut long = stripped.clone();
    long.frames[1].data.push(0);
    assert_eq!(include(&wrap(&long, &proofs)), Err(Invalid("elided proof frame")));
    // The frame's limit still covers the verification the aggregate stands in for.
    let mut low = c.signed.clone();
    low.frames[1].gas = 1_000;
    let (low, low_proofs) = strip(&sign(low, &[&c.alice], &[&lean(9)]));
    assert_eq!(include(&wrap(&low, &low_proofs)), Err(Invalid("a claim does not hold")));
    assert_eq!(include(b"\x01\x02"), Err(Invalid("encoding")));
    assert_eq!(Wrapper::decode(&wrap(&stripped, &proofs)).unwrap().proofs, proofs);
}

#[test]
fn a_block_with_an_invalid_transaction_changes_nothing() {
    let first = case(0, None);
    let (s0, p0) = strip(&first.signed);
    // Nonce 2 after nonce 0: invalid, so the first payment is undone with the block.
    let second = case(2, Some(first.chain.clone()));
    let (s1, p1) = strip(&second.signed);
    let mut chain = first.chain.clone();
    let before = chain.block();
    let block = chain.include(&[(&wrap(&s0, &p0), &[]), (&wrap(&s1, &p1), &[])]);
    assert_eq!(block, Err(Invalid("nonce")));
    assert_eq!((chain.block(), chain.nonce(first.alice.address()), chain.balance(first.bob.address())), (before, 0, 0));

    // In order, both go in one block, each with its own dependency.
    let second = case(1, Some(first.chain.clone()));
    let (s1, p1) = strip(&second.signed);
    let block = chain.include(&[(&wrap(&s0, &p0), &[]), (&wrap(&s1, &p1), &[])]).unwrap();
    assert_eq!(block.receipts.len(), 2);
    assert!(block.receipts.iter().all(|r| r.block == before));
    assert_eq!(block.dependencies.len(), 2);
    assert!(block.dependencies.is_sorted());
    assert_eq!(chain.block(), before + 1);
    assert_eq!(chain.balance(first.bob.address()), 2 * ETH);
}
