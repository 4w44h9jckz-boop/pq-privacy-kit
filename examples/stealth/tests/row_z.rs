//! Row Z's refusals. A designation opens its account for its own key alone, and every transaction needs
//! both the proof and the key's signature. Later transactions skip the deploy. The account takes ether
//! and refuses any other call.
use pqkit_carrier::frame::{Frame, Slot};
use pqkit_example_stealth::{
    DEPLOY_GAS, ETH, Form, PCS_FRAME_GAS, Report, VERIFY_GAS, World, account, row_z_call, row_z_paid,
};
use pqkit_interfaces::TxDigest;
use pqkit_spending::{eip8141::LEANSPHINCS_VERIFIER, row_z};
use pqkit_wallet::Signer;

#[test]
fn a_designation_opens_its_account_for_its_key_alone() {
    for form in [Form::Inline, Form::Aggregated] {
        let mut w = World::with_form(form);
        let paid = row_z_paid(&mut w, &mut Report::default()).unwrap();
        assert_eq!(paid.owned.len(), 1);
        let (row, root, o) = (paid.row(), &paid.root, &paid.owned[0]);
        let (acct, at) = row.account(root, o.secret()).unwrap();
        let (key, r) = row.key(root, o.secret()).unwrap();
        let thief = [0x7e; 20];

        // Dave's proof, as anyone sees it once he has sent it. It does not depend on the transaction.
        let proof = row.designate(root, o.secret()).unwrap();
        let other = Signer::lean_sphincs(&[0x7e; 32]);
        let (_, other_key) = other.key().unwrap();
        let designation = Slot::leanpcs(row_z::PIOP, &acct, &r, PCS_FRAME_GAS);
        let signs = |k: &[u8]| Slot::native(&LEANSPHINCS_VERIFIER, k).unwrap();
        let frames = |k: &[u8]| {
            vec![
                Frame::entry_point(row_z::FACTORY, DEPLOY_GAS, row_z::deploy_call(&row_z::initcode(&acct))),
                Frame::verify_code(VERIFY_GAS, k.to_vec()),
                Frame::call(thief, ETH / 2, 30_000, vec![]),
            ]
        };
        let none = || (vec![], vec![]);
        let refused = |w: &mut World, slots, k: &[u8], auths: &dyn Fn(&TxDigest) -> Vec<_>| {
            w.send(at, slots, frames(k), none(), |d| Ok(auths(d))).unwrap_err().0
        };
        let failed = "chain: a verify frame failed";
        let theirs = |d: &TxDigest| vec![proof.clone(), other.authorize(d).unwrap()];
        assert_eq!(refused(&mut w, vec![designation.clone(), signs(&other_key)], &other_key, &theirs), failed);
        let dave_signs = |d: &TxDigest| row.sign(root, o.secret(), d).unwrap();
        let only_proof = |_: &TxDigest| vec![proof.clone()];
        assert_eq!(refused(&mut w, vec![designation.clone()], &key, &only_proof), failed);
        let only_key = |d: &TxDigest| vec![dave_signs(d)];
        assert_eq!(refused(&mut w, vec![signs(&key)], &key, &only_key), failed);
        let both = |d: &TxDigest| vec![proof.clone(), dave_signs(d)];
        let slots = vec![designation.clone(), signs(&key)];
        assert_eq!(refused(&mut w, slots.clone(), &key[..39], &both), failed, "a key of 39 bytes");
        assert!(w.chain.code(at).is_empty() && w.chain.balance(at) == ETH, "nothing changed");

        // Dave sends from it twice with one proof: the first transaction deploys it, the second does not.
        for (i, deploys) in [(0, true), (1, false)] {
            let (slots, frames) = row_z_call(&w, &row, root, o, paid.dave_main, ETH / 4).unwrap();
            assert_eq!(frames.len(), if deploys { 3 } else { 2 }, "{i}");
            w.send(at, slots, frames, none(), |d| Ok(both(d))).unwrap();
        }
        assert_eq!(w.chain.nonce(at), 3, "1 from its creation, 1 from each approval");
        let mut code = row_z::runtime();
        code.extend(row_z::immutables(&acct));
        assert_eq!(w.chain.code(at), code);

        // It takes ether like any account; any other call reverts.
        let (alice, signer) = account(&mut w, 0xa9, ETH).unwrap();
        let before = w.chain.balance(at);
        w.send_as(alice, &signer, vec![Frame::call(at, 1_000, 30_000, vec![])], none()).unwrap();
        assert_eq!(w.chain.balance(at), before + 1_000);
        let e = w.send_as(alice, &signer, vec![Frame::call(at, 0, 30_000, key.to_vec())], none()).unwrap_err();
        assert!(e.0.contains("failed"), "{e:?}");
    }
}
