//! Each check the pool contract makes (spec/pool.md, "What the contract checks"), and each the chain makes
//! for a leanPCS frame, refuses a transfer whose proofs are valid but do not fit the call.
//!
//! Every test proves at least one transfer on 2^22 rows: run them with `RUSTFLAGS="-C target-cpu=native"`
//! and `--ignored`. A shield of `2^128` wei or more is the one check not here: no account on any chain
//! holds that much ether, and this chain keeps balances below it.
use pqkit_carrier::frame::{LEANPCS_PROOF, Slot};
use pqkit_example_pool::{
    Account, CHAIN_ID, ETH, Out, Owned, PCS_FRAME_GAS, Person, Proved, Systems, World, output, prove, prove_call,
    prove_with, send, shield,
};
use pqkit_interfaces::{TxDigest, authority::Authority, carrier::Authorization, keys::KeyTree, membership::HeldSet};
use pqkit_pool::{
    contract,
    note::address_word,
    statement::{Created, Spent, TransferWitness},
    wallet::{ETHER, OneSecret},
};
use std::sync::{Arc, OnceLock};

fn systems() -> Arc<Systems> {
    static SYSTEMS: OnceLock<Arc<Systems>> = OnceLock::new();
    SYSTEMS.get_or_init(|| Arc::new(Systems::new())).clone()
}

/// Bob holds one ether in the pool; Carol holds nothing yet.
struct Start {
    w: World,
    bob: Person,
    carol: Person,
    gas: Account,
    note: Owned,
}

fn start() -> Start {
    let mut w = World::new(systems());
    let alice = w.account(0xa1, 10 * ETH).unwrap();
    let mut bob = Person::new("Bob", 0xb0);
    shield(&mut w, &alice, &bob, ETH).unwrap();
    let note = bob.scan(&w).unwrap().remove(0);
    let gas = w.account(0xb1, ETH).unwrap();
    Start { w, bob, carol: Person::new("Carol", 0xc0), gas, note }
}

/// Bob pays Carol `amount` from his note, the rest back to himself.
fn pay_carol(s: &Start, amount: u128) -> Proved {
    let (a, b) = (output(&s.carol, amount).unwrap(), output(&s.bob, s.note.value.amount - amount).unwrap());
    prove(&s.w, &s.bob, std::slice::from_ref(&s.note), [Out::Note(a.0, a.1), Out::Note(b.0, b.1)]).unwrap()
}

fn refused(s: &mut Start, p: &Proved, why: &str) {
    let err = send(&mut s.w, p, &s.gas).unwrap_err();
    assert!(err.0.ends_with(why), "wanted {why:?}, got {:?}", err.0);
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn a_root_the_pool_never_had() {
    let mut s = start();
    let mut tree = s.w.tree().unwrap();
    tree.append([7; 32]).unwrap();
    let (a, b) = (output(&s.carol, ETH).unwrap(), output(&s.bob, 0).unwrap());
    let outs = [Out::Note(a.0, a.1), Out::Note(b.0, b.1)];
    let p = prove_with(&s.w, &tree, &s.bob, std::slice::from_ref(&s.note), outs, &[9; 32]).unwrap();
    refused(&mut s, &p, "root");
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn a_note_spent_before() {
    let mut s = start();
    let first = pay_carol(&s, ETH / 2);
    send(&mut s.w, &first, &s.gas).unwrap();
    let again = pay_carol(&s, ETH / 4);
    refused(&mut s, &again, "spent");
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn one_note_twice_in_one_transfer() {
    // The circuit counts each input; only the contract sees that both are the same leaf.
    let mut s = start();
    let (a, b) = (output(&s.carol, 3 * ETH / 2).unwrap(), output(&s.bob, ETH / 2).unwrap());
    let twice = [s.note.clone(), s.note.clone()];
    let p = prove(&s.w, &s.bob, &twice, [Out::Note(a.0, a.1), Out::Note(b.0, b.1)]).unwrap();
    assert_eq!(p.call.public.nullifiers[0], p.call.public.nullifiers[1]);
    refused(&mut s, &p, "spent");
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn outputs_changed_after_proving() {
    let mut s = start();
    let p = pay_carol(&s, ETH / 2);
    let mut changed = Proved { call: p.call.clone(), slots: p.slots.clone(), authorizations: p.authorizations.clone() };
    changed.call.public.outputs[1] = [8; 32];
    refused(&mut s, &changed, "transfer");
    // The same proofs with the call they were made for go through.
    send(&mut s.w, &p, &s.gas).unwrap();
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn an_envelope_changed_after_proving() {
    let mut s = start();
    let mut p = pay_carol(&s, ETH / 2);
    p.call.envelopes[0][40] ^= 1;
    refused(&mut s, &p, "transfer");
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn an_approval_of_another_auth() {
    let mut s = start();
    let mut p = pay_carol(&s, ETH / 2);
    let bound = p.call.bound(CHAIN_ID, &s.w.pool);
    let systems = s.w.systems.clone();
    let one = OneSecret(&systems.approvals);
    // Bob's secret under another salt, and Carol's secret: each approves an `auth` the transfer does not show.
    for (msk, salt) in [(s.bob.keys.spend(), [1; 32]), (s.carol.keys.spend(), [2; 32])] {
        let a = one.approve(&msk, &salt, &TxDigest::from(bound)).unwrap();
        let auth = one.commit(&one.value(&msk), &salt);
        p.slots[1] = Slot::leanpcs(pqkit_example_pool::APPROVALS, &auth, &bound, PCS_FRAME_GAS);
        p.authorizations[1] = a;
        refused(&mut s, &p, "approval");
    }
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn no_approval() {
    let mut s = start();
    let mut p = pay_carol(&s, ETH / 2);
    p.slots.truncate(1);
    p.authorizations.truncate(1);
    refused(&mut s, &p, "approval");
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn a_withdrawal_sent_elsewhere() {
    let mut s = start();
    let (me, thief) = ([0xd1; 20], [0xd2; 20]);
    let change = output(&s.bob, 0).unwrap();
    let outs = [Out::Note(change.0.clone(), change.1.clone()), Out::Withdraw(me, ETH)];
    let mut p = prove(&s.w, &s.bob, std::slice::from_ref(&s.note), outs).unwrap();
    // The recipient changed after proving: the bound is another.
    p.call.to = thief;
    refused(&mut s, &p, "transfer");

    // Proved for the thief's bound, with the output still paying `me`: the contract recomputes the note.
    let path = s.w.tree().unwrap().path(s.note.index).unwrap();
    let prover = s.bob.keys.prove();
    let witness = TransferWitness {
        authority: prover.authority,
        nk: *prover.nk,
        salt: [3; 32],
        token: ETHER,
        inputs: vec![Spent { random: s.note.random, amount: ETH, path }],
        outputs: vec![change.0, Created { npk: address_word(&me), amount: ETH }],
    };
    let call = contract::Transfer { public: witness.public(), to: thief, amount: ETH, envelopes: [change.1, vec![]] };
    let p = prove_call(&s.w, &s.bob, &witness, call).unwrap();
    refused(&mut s, &p, "withdrawal");
    assert_eq!(s.w.chain.balance(thief), 0);
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn a_statement_file_missing() {
    let mut s = start();
    let p = pay_carol(&s, ETH / 2);
    let frames = vec![pqkit_carrier::frame::Frame::call(s.w.pool, 0, 1_000_000, p.call.calldata())];
    let (bytes, files) = s.w.package(&s.gas, p.slots.clone(), p.authorizations.clone(), frames).unwrap();
    assert_eq!(files.len(), 2);
    for kept in [&files[..1], &files[1..], &[]] {
        assert_eq!(s.w.submit(&bytes, kept).unwrap_err().0, "chain: a statement is not proven");
    }
    s.w.submit(&bytes, &files).unwrap();
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn the_piop_named_as_its_own_verifier() {
    // Called with its claim and transcript, the PIOP contract returns the statement, so the frame holds
    // with nothing proven, under the PIOP's address and not LEANPCS_VERIFIER's.
    let mut s = start();
    let mut p = pay_carol(&s, ETH / 2);
    let slot = &p.slots[0];
    let piop: [u8; 20] = slot.key[..20].try_into().unwrap();
    let echo = Slot { verifier: piop, key: slot.key.clone(), msg: slot.msg.clone(), proof: 248, gas: PCS_FRAME_GAS };
    let data = p.authorizations[0].data[40..LEANPCS_PROOF as usize].to_vec();
    let a = Authorization { verifier: piop.to_vec(), public: echo.public(), tx: p.authorizations[0].tx, data };
    (p.slots[0], p.authorizations[0]) = (echo, a);
    refused(&mut s, &p, "transfer");
}

#[test]
#[ignore = "proves on 2^22 rows; run natively with --ignored"]
fn a_transfer_replayed_on_another_pool() {
    // A second pool on the same chain, with the same PIOP contracts and the same first note: root, digest
    // and nullifier all fit there, and only the bound, which names the pool, does not.
    let mut s = start();
    let first = s.w.notes()[0].clone();
    let p = pay_carol(&s, ETH / 2);
    let args = contract::constructor(
        &pqkit_example_pool::CLAIMS,
        &pqkit_example_pool::APPROVALS,
        &pqkit_example_pool::TRANSFERS_ONE,
        &pqkit_example_pool::TRANSFERS_TWO,
    );
    let other = s.w.chain.deploy(&[contract::creation_code(), args].concat());
    let npk = shielded_npk(&s);
    let alice = s.w.account(0xa2, 2 * ETH).unwrap();
    let frames = vec![pqkit_carrier::frame::Frame::call(other, ETH, 400_000, contract::shield(&npk, &first.2))];
    let (bytes, files) = s.w.package(&alice, vec![], vec![], frames).unwrap();
    s.w.submit(&bytes, &files).unwrap();
    let ours = s.w.root();
    let at_other = s.w.chain.view(other, &contract::root()).output;
    assert_eq!(at_other[..32], ours, "the same tree");
    let mine = s.w.pool;
    s.w.pool = other;
    refused(&mut s, &p, "transfer");
    s.w.pool = mine;
    send(&mut s.w, &p, &s.gas).unwrap();
}

/// The `npk` of Bob's shielded note, from what his keys and the note's randomness give.
fn shielded_npk(s: &Start) -> [u8; 32] {
    pqkit_pool::note::npk(&s.bob.address.mpk, &s.note.random)
}
