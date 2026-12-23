//! Each check the run relies on, with the case it refuses.
use pqkit_carrier::frame::{Frame, Slot};
use pqkit_devchain::{blob as chain_blob, contracts::REGISTRY};
use pqkit_example_stealth::{
    ETH, Failure, Server, World, account, claim, pay_and_announce, read_list, scan_erc8441, sweep,
};
use pqkit_interfaces::{
    Error,
    guard::Refusal,
    keys::{KeyTree, Published},
    pay::{self, Payment},
    spending::Account,
    viewing::Notification,
};
use pqkit_keys::{Erc8441, Wallet};
use pqkit_pir::directory;
use pqkit_spending::{Claimed, Eoa, PqStealth, eip8141};
use pqkit_viewing::{blob, hybrid, registry, suites};
use pqkit_wallet::{Changes, OsRandom, Rules, Signer};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn register(w: &mut World, who: &([u8; 20], Signer), scheme_id: u64, entry: &[u8]) {
    let frames = vec![Frame::call(REGISTRY, 0, 2_000_000, registry::register(scheme_id, entry))];
    w.send_as(who.0, &who.1, frames, (vec![], vec![])).unwrap();
}

/// Bob, registered; and his keys as Alice reads them through an honest directory.
fn bob(
    w: &mut World,
) -> (([u8; 20], Signer), Erc8441, Published<<hybrid::Hybrid as pqkit_interfaces::viewing::Viewing>::Receiver>) {
    let main = account(w, 0xb1, ETH).unwrap();
    let keys = Wallet::new(Zeroizing::new([0xb0; 64])).erc8441().unwrap();
    register(w, &main, hybrid::SCHEME_ID, &keys.publish().1);
    let rows = w.registrations();
    let (entry, _, _) = Server::build(&rows)
        .unwrap()
        .lookup(pqkit_pir::root(&rows), &directory::key(hybrid::SCHEME_ID, &main.0))
        .unwrap();
    let published = directory::published(&main.0, entry.unwrap(), hybrid::decode).unwrap();
    (main, keys, published)
}

fn pay(
    w: &mut World,
    alice: &([u8; 20], Signer),
    to: &Published<<hybrid::Hybrid as pqkit_interfaces::viewing::Viewing>::Receiver>,
    value: u128,
) -> Notification {
    let row = Claimed::<PqStealth>::NEW;
    let key = hybrid::spending(&to.keys);
    let payment = Payment { viewing: &hybrid::Hybrid, spending: &row, to, key: &key, terms: &() };
    let n = pay::send(&payment, &mut (), &Rules::new(Changes::Pause), &mut OsRandom)
        .unwrap()
        .release(|| Ok::<_, ()>(()))
        .unwrap();
    pay_and_announce(w, (alice.0, &alice.1), hybrid::SCHEME_ID, &n, value).unwrap();
    n
}

#[test]
fn a_lying_directory_is_caught() {
    let mut w = World::new();
    let (bob, _, _) = bob(&mut w);
    let mut rows = w.registrations();
    // The server swaps in keys of its own for Bob.
    let forged = Wallet::new(Zeroizing::new([0xee; 64])).erc8441().unwrap().publish().1;
    let honest_root = pqkit_pir::root(&rows);
    rows.insert(directory::key(hybrid::SCHEME_ID, &bob.0), forged);
    let liar = Server::build(&rows).unwrap();
    let got = liar.lookup(honest_root, &directory::key(hybrid::SCHEME_ID, &bob.0));
    assert_eq!(got.err(), Some(Failure::from(Error::WrongKey)));
}

#[test]
fn the_guard_pauses_a_changed_key_list() {
    let mut w = World::new();
    let (bob, _, published) = bob(&mut w);
    let mut rules = Rules::new(Changes::Pause);
    rules.trust(&bob.0, &published.bytes);
    // Someone with Bob's registry key publishes other keys.
    let other = Wallet::new(Zeroizing::new([0xee; 64])).erc8441().unwrap().publish().1;
    let changed = directory::published(&bob.0, other, hybrid::decode).unwrap();
    let row = Claimed::<PqStealth>::NEW;
    let key = hybrid::spending(&changed.keys);
    let payment = Payment { viewing: &hybrid::Hybrid, spending: &row, to: &changed, key: &key, terms: &() };
    let refused = pay::send(&payment, &mut (), &rules, &mut OsRandom).err();
    assert_eq!(refused, Some(Error::Refused(Refusal::Paused)));
    // The list it trusts still goes through.
    let payment = Payment { to: &published, key: &hybrid::spending(&published.keys), ..payment };
    assert!(pay::send(&payment, &mut (), &rules, &mut OsRandom).is_ok());
}

#[test]
fn a_key_list_that_does_not_match_its_commitment_is_refused() {
    let mut w = World::new();
    let carol = account(&mut w, 0xc1, ETH).unwrap();
    let list = Wallet::new(Zeroizing::new([0xc0; 64])).agile(&[1, 3]).publish().1;
    register(&mut w, &carol, suites::SCHEME_ID, &suites::commitment(&list));
    let forged = Wallet::new(Zeroizing::new([0xee; 64])).agile(&[1, 3]).publish().1;
    let rows = BTreeMap::from([(directory::key(suites::SCHEME_ID, &carol.0), forged)]);
    let server = Server::build(&rows).unwrap();
    assert_eq!(read_list(&w, &server, &carol.0).err(), Some(Failure::from("the list does not match the commitment")));
    let rows = BTreeMap::from([(directory::key(suites::SCHEME_ID, &carol.0), list)]);
    assert!(read_list(&w, &Server::build(&rows).unwrap(), &carol.0).is_ok());
}

#[test]
fn a_changed_stealth_address_is_not_found() {
    let mut w = World::new();
    let alice = account(&mut w, 0xa1, 10 * ETH).unwrap();
    let (_, keys, published) = bob(&mut w);
    let mut n = pay(&mut w, &alice, &published, ETH);
    n.target[0] ^= 1;
    let row = Claimed::<PqStealth>::NEW;
    assert!(pay::scan(&hybrid::Hybrid, &row, &keys.scan(), &hybrid::spending(&published.keys), &mut (), &n).is_none());
}

#[test]
fn an_account_is_swept_only_after_its_claim_and_then_never_by_its_classical_key() {
    let mut w = World::new();
    let alice = account(&mut w, 0xa1, 10 * ETH).unwrap();
    let (bob, keys, published) = bob(&mut w);
    pay(&mut w, &alice, &published, ETH);
    let found = scan_erc8441(&w, &keys, &hybrid::spending(&published.keys)).unwrap();
    let o = &found[0].owned;
    let (row, root) = (Claimed::<PqStealth>::NEW, keys.spend());
    // Before the claim, the account's key is still the secp256k1 one.
    let early = sweep(&mut w, &row, &root, o, bob.0).err().unwrap();
    assert_eq!(early, Failure("chain: a verify frame failed".into()));
    claim(&mut w, &row, &root, o).unwrap();
    // After it, the classical key alone is refused.
    let classical = Slot::native(&eip8141::SECP256K1_VERIFIER, &eip8141::address_key(&o.address)).unwrap();
    let frames = vec![Frame::verify(), Frame::call(bob.0, ETH / 2, 30_000, vec![])];
    let eoa = Eoa::<PqStealth>::NEW;
    let refused =
        w.send(o.address, vec![classical], frames, (vec![], vec![]), |d| eoa.spend(&root.spending, o.secret(), d));
    assert_eq!(refused.err(), Some(Failure("chain: a verify frame failed".into())));
    sweep(&mut w, &row, &root, o, bob.0).unwrap();
}

#[test]
fn a_pruned_blob_is_found_once_the_ciphertext_is_delivered_again() {
    let mut w = World::new();
    let alice = account(&mut w, 0xa1, 10 * ETH).unwrap();
    let (_, keys, published) = bob(&mut w);
    let row = Claimed::<PqStealth>::NEW;
    let key = hybrid::spending(&published.keys);
    let payment = Payment { viewing: &hybrid::Hybrid, spending: &row, to: &published, key: &key, terms: &() };
    let kept = pay::send(&payment, &mut (), &Rules::new(Changes::Pause), &mut OsRandom)
        .unwrap()
        .release(|| Ok::<_, ()>(()))
        .unwrap();
    let (data, named) = blob::pack(std::slice::from_ref(&kept), |b| chain_blob::commitment(b).unwrap()).unwrap();
    let (_, hash) = blob::named(&named[0]).unwrap();
    let frames = vec![
        Frame::call(named[0].target.as_slice().try_into().unwrap(), ETH, 30_000, vec![]),
        Frame::call(
            pqkit_devchain::contracts::ANNOUNCER,
            0,
            200_000,
            pqkit_viewing::announcer::call(hybrid::SCHEME_ID, &named[0]).unwrap(),
        ),
    ];
    w.send_as(alice.0, &alice.1, frames, (vec![hash], vec![data])).unwrap();
    w.chain.advance(chain_blob::SERVED_BLOCKS + 1);
    assert_eq!(scan_erc8441(&w, &keys, &key).err(), Some(Failure::from("a blob was pruned")));
    // Bob holds the announcement; Alice delivers epk ‖ ct again, from the calldata form she kept.
    let mut held = blob::Held::default();
    let (block, n) = w.announcements(hybrid::SCHEME_ID).pop().unwrap();
    assert!(held.hold(block, &n));
    let back = held.with_delivered(&kept.parts[0]);
    assert_eq!(back.len(), 1);
    assert!(pay::scan(&hybrid::Hybrid, &row, &keys.scan(), &key, &mut (), &back[0].1).is_some());
}
