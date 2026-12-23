//! One set of authorizations, two carriers. Phase 7 would be wrong if an authorization could not move
//! between them unchanged.
use pqkit_carrier::frame::{Aggregated, Call, Frame, FrameTx, Slot};
use pqkit_devchain::Invalid;
use pqkit_example_stealth::{CHAIN_ID, ETH, World, account};
use pqkit_interfaces::carrier::Carrier;
use pqkit_wallet::Signer;

#[test]
fn one_set_of_authorizations_travels_inline_or_aggregated() {
    let mut w = World::new();
    let (alice, alice_signer) = account(&mut w, 0xa1, 10 * ETH).unwrap();
    let bob = [0xb0; 20];
    let lean = Signer::lean_sphincs(&[7; 32]);
    let slot = |s: &Signer| {
        let (verifier, key) = s.key().unwrap();
        Slot::native(&verifier, &key).unwrap()
    };
    let mut call = Call {
        chain_id: CHAIN_ID,
        nonce: 0,
        sender: alice,
        slots: vec![slot(&alice_signer), slot(&lean)],
        frames: vec![Frame::verify(), Frame::call(bob, ETH, 30_000, vec![])],
        max_fee: 0,
        max_priority_fee_per_gas: 0,
        blob_hashes: vec![],
    };
    call.max_fee = call.max_cost(w.chain.base_fee, w.chain.blob_base_fee);
    let digest = FrameTx.digest(&call);
    assert_eq!(Aggregated.digest(&call), digest);
    let authorizations = [alice_signer.authorize(&digest).unwrap(), lean.authorize(&digest).unwrap()];

    let mut inline = w.chain.clone();
    let r = inline.submit_raw(&FrameTx.package(&call, &authorizations).unwrap(), &[]).unwrap();
    let mut aggregated = w.chain.clone();
    let block = aggregated.include(&[(&Aggregated.package(&call, &authorizations).unwrap(), &[])]).unwrap();
    let a = &block.receipts[0];
    assert_eq!(a.hash, r.hash);
    assert_eq!(inline.balance(bob), ETH);
    assert_eq!(aggregated.balance(bob), ETH);
    assert_eq!(block.dependencies.len(), 1);
    assert!(a.gas_used < r.gas_used / 4, "{} {}", a.gas_used, r.gas_used);

    // A fee budget for the aggregated form alone: the same authorizations travel there, and not inline.
    call.max_fee = call.max_cost_aggregated(w.chain.base_fee, w.chain.blob_base_fee);
    let digest = FrameTx.digest(&call);
    let authorizations = [alice_signer.authorize(&digest).unwrap(), lean.authorize(&digest).unwrap()];
    assert_eq!(
        w.chain.clone().submit_raw(&FrameTx.package(&call, &authorizations).unwrap(), &[]),
        Err(Invalid("max fee below the base fees"))
    );
    w.chain.clone().include(&[(&Aggregated.package(&call, &authorizations).unwrap(), &[])]).unwrap();
}
