//! Phase 1's check: four kinds of protocol, written with the interfaces alone.
//!
//! The modules are toys (`toy/mod.rs`). What these tests show is that no flow needs a step that has
//! no interface, and that the interfaces carry what each refusal needs.
mod toy;
use pqkit_interfaces::{
    Bytes32, Error, Family, Secret, TxDigest,
    authority::Authority,
    carrier::{Authorization, Carrier},
    guard::Refusal,
    keys::{KeyTree, Label, Published, collision},
    membership::{HeldSet, Ledger, Path, Set},
    pay::{Payment, Unsent, scan, send, send_with},
    proof::{ProofSystem, Statement, prove_private},
    spending::{Account, Notes, Spending},
    viewing::{Notification, Opens},
};
use toy::*;

fn saved(u: Unsent) -> Notification {
    u.release(|| Ok::<_, ()>(())).unwrap()
}

struct Person {
    view: Bytes32,
    msk: Bytes32,
    nk: Bytes32,
}
impl Person {
    fn new(name: &str) -> Self {
        let k = |t: &str| h(&[name.as_bytes(), t.as_bytes()]);
        Self { view: k("view"), msk: k("msk"), nk: k("nk") }
    }
    /// Lists suite 1, then suite 3.
    fn list(&self) -> Published<Vec<(u8, Bytes32)>> {
        let ((keys, _), bytes) = self.publish();
        published("registry entry", bytes, keys)
    }
    fn mpk(&self) -> Bytes32 {
        self.prove().mpk()
    }
}
impl KeyTree for Person {
    type Scan = Vec<(u8, Bytes32)>;
    type Prove = ProverKey;
    type Spend = Bytes32;
    type Public = (Vec<(u8, Bytes32)>, Bytes32);
    fn scan(&self) -> Self::Scan {
        vec![(1, self.view), (3, h(&[&self.view]))]
    }
    fn prove(&self) -> ProverKey {
        ProverKey { authority: OneSecret.value(&self.msk), nk: self.nk }
    }
    fn spend(&self) -> Bytes32 {
        self.msk
    }
    fn publish(&self) -> (Self::Public, Vec<u8>) {
        let keys = vec![(1, view_pk(&self.view)), (3, view_pk(&h(&[&self.view])))];
        let bytes = keys.iter().flat_map(|(s, k)| [&[*s][..], k].concat()).collect();
        ((keys, self.mpk()), bytes)
    }
}

// ---- stealth addresses -----------------------------------------------------------------------------

fn root(p: &Person) -> AccountRoot {
    AccountRoot { spend: p.msk, pq_master: h(&[b"pq", &p.msk]) }
}

#[test]
fn stealth_address_pay_scan_claim_sweep() {
    let (bob, eve) = (Person::new("bob"), Person::new("eve"));
    let (to, key) = (bob.list(), view_pk(&bob.spend()));
    let p = Payment { viewing: &Suites, spending: &ClaimedAccount, to: &to, key: &key, terms: &() };
    // The row rejects 3 of 4 secrets, so 20 payments draw again many times.
    for i in 0..20 {
        let n = saved(send(&p, &mut (), &Rules::default(), &mut Rng(1000 * i)).unwrap());
        let theirs = scan(&Suites, &ClaimedAccount, &eve.scan(), &view_pk(&eve.spend()), &mut (), &n);
        assert!(theirs.is_none());
        let f = scan(&Suites, &ClaimedAccount, &bob.scan(), &key, &mut (), &n).expect("Bob's payment");
        assert_eq!(f.target, n.target);

        // The first transaction installs a key and carries both signatures; later ones carry one.
        let s = f.candidate.as_ref();
        let pk = ClaimedAccount.installs(&root(&bob), s).unwrap().expect("this row is claimed");
        let claim = [&f.target[..], &pk].concat();
        let both = ClaimedAccount.claim(&root(&bob), s, &Carry::Inline.digest(&claim)).unwrap();
        assert_eq!((both.len(), &both[1].public), (2, &pk));
        assert!(both.iter().all(signature_ok));
        assert_eq!(both[0].public, f.target);
        let sweep = b"sweep".to_vec();
        let one = ClaimedAccount.spend(&root(&bob), s, &Carry::Inline.digest(&sweep)).unwrap();
        assert!(one.len() == 1 && one[0].public == pk && signature_ok(&one[0]));

        // The same authorizations travel by either carrier, and not with another transaction.
        for c in [Carry::Inline, Carry::Aggregated] {
            assert!(c.package(&claim, &both).is_ok());
            assert_eq!(c.package(&sweep, &both), Err(Error::Malformed));
        }
    }
}

#[test]
fn stealth_address_channel_opens_and_pays() {
    let bob = Person::new("bob");
    let (to, key) = (bob.list(), view_pk(&bob.spend()));
    let rules = Rules::default();
    let open = Payment { viewing: &Suites, spending: &ClaimedAccount, to: &to, key: &key, terms: &() };
    let take = |d: &mut SuiteDraft, _: &Secret| {
        let side = Suites.sender_side(d)?;
        // Two copies of one side would use every counter twice.
        assert!(Suites.sender_side(d).is_err());
        Ok(side)
    };
    let (unsent, mut side) = send_with(&open, &mut (), &rules, &mut Rng(7), take).unwrap();
    let n = saved(unsent);

    let mut channels = Windows::default();
    let f = scan(&Suites, &ClaimedAccount, &bob.scan(), &key, &mut (), &n).unwrap();
    assert!(Suites.admit(&f.candidate, &mut channels));
    assert!(!Suites.admit(&f.candidate, &mut channels), "a replayed opening opens nothing");

    let bob_side = published("registry entry", vec![], ());
    let memo = Payment { viewing: &Channel, spending: &ClaimedAccount, to: &bob_side, key: &key, terms: &() };
    let mut seen = vec![f.target];
    for _ in 0..40 {
        let before = side.next;
        let unsent = send(&memo, &mut side, &rules, &mut Rng(0)).unwrap();
        assert!(side.next > before, "the state moves before anything can be published");
        let n = saved(unsent);
        let f = scan(&Channel, &ClaimedAccount, &(), &key, &mut channels, &n).expect("found by the window");
        assert_eq!(f.candidate.counter, side.next);
        assert!(!seen.contains(&f.target));
        seen.push(f.target);
        side.included = side.next;
    }
    // Without a final payment the sender stops where the receiver's window would end.
    let stop = (0..=WINDOW).find_map(|_| send(&memo, &mut side, &rules, &mut Rng(0)).err());
    assert_eq!(stop, Some(Error::Wait));
    assert!(side.next <= side.included + WINDOW);
}

#[test]
fn a_notification_is_not_released_unless_the_state_is_saved() {
    let bob = Person::new("bob");
    let (to, key) = (bob.list(), view_pk(&bob.spend()));
    let p = Payment { viewing: &Suites, spending: &ClaimedAccount, to: &to, key: &key, terms: &() };
    let unsent = send(&p, &mut (), &Rules::default(), &mut Rng(1)).unwrap();
    assert_eq!(unsent.release(|| Err("disk full")), Err("disk full"));
}

#[test]
fn the_guard_moves_a_payment_to_the_next_suite_or_stops_it() {
    let bob = Person::new("bob");
    let (to, key) = (bob.list(), view_pk(&bob.spend()));
    let p = Payment { viewing: &Suites, spending: &ClaimedAccount, to: &to, key: &key, terms: &() };
    let mut rules = Rules::default();
    let suite = |r: &Rules| send(&p, &mut (), r, &mut Rng(5)).map(|u| saved(u).parts[0][0]);
    assert_eq!(suite(&rules), Ok(1));
    rules.denied_suites.insert(vec![1]);
    assert_eq!(suite(&rules), Ok(3));
    rules.denied_suites.insert(vec![3]);
    assert_eq!(suite(&rules), Err(Error::NoUsableKey));

    let mut rules = Rules::default();
    rules.pinned.insert(to.owner.clone(), b"the list as last trusted".to_vec());
    assert_eq!(suite(&rules), Err(Error::Refused(Refusal::Paused)));
    let mut rules = Rules::default();
    rules.retired_rows.insert(ClaimedAccount::ROW);
    assert_eq!(suite(&rules), Err(Error::Refused(Refusal::Retired)));
}

#[test]
fn a_broken_note_does_not_hide_an_account_payment() {
    let bob = Person::new("bob");
    let (to, key) = (bob.list(), view_pk(&bob.spend()));
    let p = Payment { viewing: &Suites, spending: &ClaimedAccount, to: &to, key: &key, terms: &() };
    let mut n = saved(send(&p, &mut (), &Rules::default(), &mut Rng(1)).unwrap());
    n.parts[0].extend_from_slice(&[9; 40]);
    let f = scan(&Suites, &ClaimedAccount, &bob.scan(), &key, &mut (), &n).unwrap();
    assert_eq!(f.note, pqkit_interfaces::viewing::Note::Invalid);
}

#[test]
fn a_secret_of_another_family_gives_no_address() {
    let other = Secret::new(Family("another/v1"), zeroize::Zeroizing::new([1; 32]));
    assert_eq!(ClaimedAccount.target(&[2; 32], &other, &()), Err(Error::WrongFamily));
}

#[test]
fn stealth_address_under_an_authority_needs_no_claim() {
    let bob = Person::new("bob");
    let (to, a) = (bob.list(), OneSecret.value(&bob.spend()));
    let p = Payment { viewing: &Suites, spending: &AuthorityAccount, to: &to, key: &a, terms: &() };
    let mut accounts = vec![];
    for i in 0..2 {
        let n = saved(send(&p, &mut (), &Rules::default(), &mut Rng(50 + i)).unwrap());
        let f = scan(&Suites, &AuthorityAccount, &bob.scan(), &a, &mut (), &n).unwrap();
        let s = f.candidate.as_ref();
        assert_eq!(AuthorityAccount.installs(&bob.msk, s), Ok(None));
        let tx = TxDigest([i as u8; 40]);
        let auth = AuthorityAccount.spend(&bob.msk, s, &tx).unwrap();
        assert!(approves(&auth[0], &tx));
        accounts.push((f.target, auth[0].public.clone()));
    }
    // One authority, two accounts, and nothing public in common.
    assert!(accounts[0].0 != accounts[1].0 && accounts[0].1 != accounts[1].1);
}

fn approves(a: &Authorization, tx: &TxDigest) -> bool {
    let Ok(auth) = Bytes32::try_from(&a.public[..]) else { return false };
    a.tx == *tx && Ideal::<Approves>::NEW.verify(&auth, tx, &a.data)
}

// ---- pools: one statement shape, three protocols ------------------------------------------------------

/// Spends notes of one owner and creates new ones. `list` is the second set of an association-set pool.
struct Transfer;
#[derive(Clone)]
struct Public {
    auth: Bytes32,
    root: Bytes32,
    list: Option<Bytes32>,
    nullifiers: Vec<Bytes32>,
    outputs: Vec<Bytes32>,
}
struct Witness {
    prover: ProverKey,
    salt: Bytes32,
    inputs: Vec<Input>,
    /// One path per input in the second set, if there is one.
    listed: Vec<Path>,
    outputs: Vec<(Bytes32, Value)>,
}
impl PublicBytes for Public {
    fn bytes(&self) -> Vec<u8> {
        let list = self.list.unwrap_or_default();
        [&[self.auth, self.root, list][..], &self.nullifiers, &self.outputs].concat().concat()
    }
}
fn sum(amounts: impl Iterator<Item = u128>) -> Option<u128> {
    amounts.into_iter().try_fold(0u128, u128::checked_add)
}
impl Statement for Transfer {
    type Public = Public;
    type Witness = Witness;
    fn holds(p: &Public, w: &Witness) -> bool {
        let mpk = w.prover.mpk();
        let v0 = w.inputs[0].value;
        let same = |v: &Value| (v.token, v.tag) == (v0.token, v0.tag);
        let total = sum(w.inputs.iter().map(|i| i.value.amount));
        let listed = match p.list {
            None => w.listed.is_empty(),
            Some(root) => {
                w.listed.len() == w.inputs.len()
                    && w.inputs.iter().zip(&w.listed).all(|(i, at)| Tree4::default().root_of(&i.value.tag, at) == root)
            }
        };
        p.auth == OneSecret.commit(&w.prover.authority, &w.salt)
            && p.nullifiers.len() == w.inputs.len()
            && p.outputs.len() == w.outputs.len()
            && listed
            && w.inputs.iter().zip(&p.nullifiers).all(|(i, n)| {
                same(&i.value)
                    && Tree4::default().root_of(&note(&npk(&mpk, &i.random), &i.value), &i.path) == p.root
                    && PoolNote.nullifier(&w.prover, i.path.index) == *n
            })
            && w.outputs.iter().zip(&p.outputs).all(|((k, v), c)| same(v) && note(k, v) == *c)
            && total.is_some()
            && total == sum(w.outputs.iter().map(|o| o.1.amount))
    }
}

/// The pool contract. It recomputes what is public and checks both proofs against one transaction.
#[derive(Default)]
struct Pool {
    notes: Tree4,
    book: Book,
}
/// The last output leaves the pool, to an address, in the open.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Exit {
    to: [u8; 20],
    value: Value,
}
impl Exit {
    /// The address stands where a note's key would. No one knows an opening of it as a key.
    fn output(&self) -> (Bytes32, Value) {
        let mut key = [0; 32];
        key[12..].copy_from_slice(&self.to);
        (key, self.value)
    }
}
#[derive(Clone)]
struct Tx {
    public: Public,
    exit: Option<Exit>,
    envelopes: Vec<Vec<u8>>,
    proof: Vec<u8>,
    approval: Authorization,
}
impl Pool {
    fn append(&mut self, c: Bytes32) {
        self.notes.append(c).unwrap();
        self.book.roots.insert(("notes".into(), self.notes.root()));
    }
    /// A shield: token and amount are public, so the contract computes the note and needs no proof.
    fn shield(&mut self, key: &Bytes32, v: &Value) -> Bytes32 {
        let c = note(key, v);
        self.append(c);
        c
    }
    fn transact(&mut self, t: &Tx) -> Result<Option<Exit>, &'static str> {
        let p = &t.public;
        let tx = digest(p, &t.envelopes);
        if !self.book.knows_root("notes", &p.root) {
            return Err("unknown root");
        }
        if p.list.is_some_and(|r| !self.book.knows_root("list", &r)) {
            return Err("unknown list");
        }
        let mut stay = &p.outputs[..];
        if let Some(e) = &t.exit {
            let (key, v) = e.output();
            let Some((_, rest)) = stay.split_last().filter(|(last, _)| **last == note(&key, &v)) else {
                return Err("exit");
            };
            stay = rest;
        }
        if t.approval.public != p.auth || !approves(&t.approval, &tx) {
            return Err("not approved");
        }
        if !Ideal::<Transfer>::NEW.verify(p, &tx, &t.proof) {
            return Err("proof");
        }
        if !self.book.spend(&p.nullifiers) {
            return Err("spent");
        }
        stay.iter().for_each(|c| self.append(*c));
        Ok(t.exit)
    }
}
/// The outputs commit to the exit, so binding the public values binds the recipient too.
fn digest(p: &Public, envelopes: &[Vec<u8>]) -> TxDigest {
    Carry::Inline.digest(&[p.bytes(), envelopes.concat()].concat())
}

/// A note its owner can spend: the delivered secret, the terms, and where the note sits.
struct Owned {
    secret: Box<dyn AsRef<Secret>>,
    value: Value,
    index: u64,
}
/// Scans one notification and looks its note up in the tree.
fn receive(who: &Person, n: &Notification, notes: &Tree4) -> Option<Owned> {
    let f = scan(&Suites, &PoolNote, &who.scan(), &who.mpk(), &mut (), n)?;
    let index = notes.0.iter().position(|c| c[..] == f.target)? as u64;
    Some(Owned { secret: Box::new(f.candidate), value: f.terms, index })
}
/// A new note for the holder of `mpk`: its envelope, and what the sender's proof needs. The sender uses
/// published keys only.
fn deliver(to: &Published<Vec<(u8, Bytes32)>>, mpk: &Bytes32, v: Value, seed: u64) -> (Notification, (Bytes32, Value)) {
    let p = Payment { viewing: &Suites, spending: &PoolNote, to, key: mpk, terms: &v };
    let created = |_: &mut SuiteDraft, s: &Secret| PoolNote.created(mpk, s, &v);
    let (unsent, created) = send_with(&p, &mut (), &Rules::default(), &mut Rng(seed), created).unwrap();
    (saved(unsent), created)
}
struct Plan<'a> {
    prover: ProverKey,
    salt: Bytes32,
    inputs: &'a [&'a Owned],
    outputs: Vec<(Bytes32, Value)>,
    exit: Option<Exit>,
    list: Option<&'a Tree4>,
    envelopes: Vec<Vec<u8>>,
}
/// The proving device: it has the prover's key and never sees the holder's secret.
fn build(pool: &Pool, plan: &Plan<'_>) -> Result<(Public, Vec<u8>, TxDigest), Error> {
    let mut outputs = plan.outputs.clone();
    outputs.extend(plan.exit.map(|e| e.output()));
    let public = Public {
        auth: OneSecret.commit(&plan.prover.authority, &plan.salt),
        root: pool.notes.root(),
        list: plan.list.map(HeldSet::root),
        nullifiers: plan.inputs.iter().map(|i| PoolNote.nullifier(&plan.prover, i.index)).collect(),
        outputs: outputs.iter().map(|(k, v)| note(k, v)).collect(),
    };
    let spent = |i: &&Owned| PoolNote.spent((*i.secret).as_ref(), &i.value, pool.notes.path(i.index).unwrap());
    let on_list = |l: &Tree4, i: &Owned| l.path(l.0.iter().position(|t| *t == i.value.tag).unwrap_or(0) as u64);
    let w = Witness {
        prover: plan.prover,
        salt: plan.salt,
        inputs: plan.inputs.iter().map(spent).collect::<Result<_, _>>()?,
        listed: plan.list.iter().flat_map(|l| plan.inputs.iter().filter_map(|i| on_list(l, i))).collect(),
        outputs,
    };
    let tx = digest(&public, &plan.envelopes);
    let proof = prove_private::<Transfer, _>(&Ideal::NEW, &public, &w, &tx)?;
    Ok((public, proof, tx))
}
/// The approving device: it sees the transaction and the salt, not the notes.
fn transaction(pool: &Pool, plan: &Plan<'_>, msk: &Bytes32) -> Result<Tx, Error> {
    let (public, proof, tx) = build(pool, plan)?;
    let approval = OneSecret.approve(msk, &plan.salt, &tx)?;
    Ok(Tx { public, exit: plan.exit, envelopes: plan.envelopes.clone(), proof, approval })
}
fn value(amount: u128) -> Value {
    Value { token: label("DAI"), amount, tag: NO_TAG }
}
fn exit(to: u8, value: Value) -> Option<Exit> {
    Some(Exit { to: [to; 20], value })
}

#[test]
fn pool_shield_transfer_unshield() {
    let (bob, carol, eve) = (Person::new("bob"), Person::new("carol"), Person::new("eve"));
    let mut pool = Pool::default();
    // Alice shields 70 and 50 to Bob. She needs only his published keys.
    let mut bobs = vec![];
    for (i, amount) in [70, 50].into_iter().enumerate() {
        let (n, (key, v)) = deliver(&bob.list(), &bob.mpk(), value(amount), 100 * (i as u64 + 1));
        assert_eq!(pool.shield(&key, &v)[..], n.target);
        assert!(receive(&eve, &n, &pool.notes).is_none());
        bobs.push(receive(&bob, &n, &pool.notes).unwrap());
    }
    let inputs = [&bobs[0], &bobs[1]];
    // Bob pays Carol 90 and keeps 30.
    let (to_carol, for_carol) = deliver(&carol.list(), &carol.mpk(), value(90), 300);
    let (to_bob, for_bob) = deliver(&bob.list(), &bob.mpk(), value(30), 400);
    let plan = |outputs| Plan {
        prover: bob.prove(),
        salt: [7; 32],
        inputs: &inputs,
        outputs,
        exit: None,
        list: None,
        envelopes: vec![to_carol.parts[0].clone(), to_bob.parts[0].clone()],
    };
    let good = transaction(&pool, &plan(vec![for_carol, for_bob]), &bob.spend()).unwrap();

    // Refusals, each with everything else honest.
    let mut t = good.clone();
    t.envelopes[0][40] ^= 1;
    assert_eq!(pool.transact(&t), Err("not approved"), "another envelope");
    let mut t = good.clone();
    t.public.root = [1; 32];
    assert_eq!(pool.transact(&t), Err("unknown root"));
    let mut t = good.clone();
    t.public.outputs[0] = [1; 32];
    assert_eq!(pool.transact(&t), Err("not approved"), "another output");
    // A proof for another transaction, with an approval for this one.
    let mut t = good.clone();
    t.envelopes[0][40] ^= 1;
    t.approval = OneSecret.approve(&bob.msk, &[7; 32], &digest(&t.public, &t.envelopes)).unwrap();
    assert_eq!(pool.transact(&t), Err("proof"));
    // A proving device that names its own authority for Bob's notes has no proof.
    let mut stolen = plan(vec![for_carol, for_bob]);
    stolen.prover = ProverKey { authority: OneSecret.value(&eve.spend()), nk: bob.nk };
    assert_eq!(transaction(&pool, &stolen, &eve.spend()).err(), Some(Error::Unsatisfied));
    // With Bob's proof and its own approval, the two do not carry the same `auth`.
    let mut t = good.clone();
    t.approval = OneSecret.approve(&eve.msk, &[7; 32], &digest(&t.public, &t.envelopes)).unwrap();
    assert_eq!(pool.transact(&t), Err("not approved"));
    // Outputs that exceed the inputs, and a sum that wraps around.
    for amounts in [[91, 30], [u128::MAX, 121]] {
        let more = plan(vec![(for_carol.0, value(amounts[0])), (for_bob.0, value(amounts[1]))]);
        assert_eq!(transaction(&pool, &more, &bob.spend()).err(), Some(Error::Unsatisfied));
    }
    // The same note twice.
    let double = Plan { inputs: &[&bobs[0], &bobs[0]], ..plan(vec![(for_carol.0, value(140))]) };
    let t = transaction(&pool, &double, &bob.spend()).unwrap();
    assert_eq!(pool.transact(&t), Err("spent"));

    pool.transact(&good).unwrap();
    assert_eq!(pool.transact(&good), Err("spent"));
    let carols = receive(&carol, &to_carol, &pool.notes).unwrap();
    assert_eq!((carols.value.amount, receive(&bob, &to_bob, &pool.notes).unwrap().value.amount), (90, 30));

    // Carol withdraws 90. The contract knows address, token and amount, and recomputes the output.
    let out = Plan {
        prover: carol.prove(),
        salt: [8; 32],
        inputs: &[&carols],
        outputs: vec![],
        exit: exit(0xca, value(90)),
        list: None,
        envelopes: vec![],
    };
    let good = transaction(&pool, &out, &carol.spend()).unwrap();
    for wrong in [exit(0xee, value(90)), exit(0xca, value(91))] {
        assert_eq!(pool.transact(&Tx { exit: wrong, ..good.clone() }), Err("exit"));
    }
    let size = pool.notes.0.len();
    assert_eq!(pool.transact(&good), Ok(exit(0xca, value(90))));
    assert_eq!(pool.notes.0.len(), size, "money that left is not in the tree");
}

#[test]
fn pool_authority_with_two_replaceable_keys() {
    let bob = Person::new("bob");
    let mut pool = Pool::default();
    let keys = |t: &str| (h(&[t.as_bytes(), b"1"]), h(&[t.as_bytes(), b"2"]));
    let public = |k: (Bytes32, Bytes32)| (view_pk(&k.0), view_pk(&k.1));
    let mut policy = TwoKeys { location: [0x11; 32], current: public(keys("old")) };
    let prover = ProverKey { authority: policy.value(&keys("old")), nk: bob.nk };
    let (n, (key, v)) = deliver(&bob.list(), &prover.mpk(), value(5), 1);
    pool.shield(&key, &v);
    let f = scan(&Suites, &PoolNote, &bob.scan(), &prover.mpk(), &mut (), &n).unwrap();
    let owned = Owned { secret: Box::new(f.candidate), value: f.terms, index: 0 };
    // The keys change after the note was made. The note, the statement and the pool do not.
    policy.current = public(keys("new"));
    let plan = Plan {
        prover,
        salt: [9; 32],
        inputs: &[&owned],
        outputs: vec![],
        exit: exit(1, value(5)),
        list: None,
        envelopes: vec![],
    };
    let (public, proof, tx) = build(&pool, &plan).unwrap();
    assert_eq!(policy.approve(&keys("old"), &plan.salt, &tx), Err(Error::Unsatisfied));
    let approval = policy.approve(&keys("new"), &plan.salt, &tx).unwrap();
    pool.transact(&Tx { public, exit: plan.exit, envelopes: vec![], proof, approval }).unwrap();
}

#[test]
fn association_set_pool_withdraws_only_with_an_approved_deposit() {
    let (bob, mal) = (Person::new("bob"), Person::new("mal"));
    let mut pool = Pool::default();
    let mut owned = vec![];
    for (i, who) in [&bob, &mal].into_iter().enumerate() {
        // The contract gives every deposit its own tag, and change inherits it.
        let v = Value { tag: h(&[b"deposit", &[i as u8]]), ..value(100) };
        let (n, (key, v)) = deliver(&who.list(), &who.mpk(), v, 100 * (i as u64 + 1));
        pool.shield(&key, &v);
        owned.push(receive(who, &n, &pool.notes).unwrap());
    }
    let mut list = Tree4::default();
    list.append(owned[0].value.tag);
    pool.book.roots.insert(("list".into(), list.root()));
    let withdraw = |pool: &Pool, who: &Person, i: usize, list: Option<&Tree4>, tag: Bytes32| {
        let v = |amount| Value { tag, ..value(amount) };
        let (n, change) = deliver(&who.list(), &who.mpk(), v(40), 900);
        let plan = Plan {
            prover: who.prove(),
            salt: [i as u8; 32],
            inputs: &[&owned[i]],
            outputs: vec![change],
            exit: exit(1, v(60)),
            list,
            envelopes: n.parts,
        };
        transaction(pool, &plan, &who.spend())
    };
    let (tag0, tag1) = (owned[0].value.tag, owned[1].value.tag);
    let t = withdraw(&pool, &bob, 0, Some(&list), tag0).unwrap();
    pool.transact(&t).unwrap();
    // Mal's deposit is not on the list, and its change cannot take an approved tag.
    assert_eq!(withdraw(&pool, &mal, 1, Some(&list), tag1).err(), Some(Error::Unsatisfied));
    assert_eq!(withdraw(&pool, &mal, 1, Some(&list), tag0).err(), Some(Error::Unsatisfied));
    // A list of Mal's own making proves, and the contract does not know it.
    let mut own = Tree4::default();
    own.append(tag1);
    let t = withdraw(&pool, &mal, 1, Some(&own), tag1).unwrap();
    assert_eq!(pool.transact(&t), Err("unknown list"));
    // Leaving in public needs no list. The statement is the same without the second set.
    let t = withdraw(&pool, &mal, 1, None, tag1).unwrap();
    pool.transact(&t).unwrap();
}

#[test]
fn fixed_amount_pool_needs_no_viewing_module() {
    let bob = Person::new("bob");
    let mut pool = Pool::default();
    // Nothing is delivered: the depositor makes the note's secret and keeps it.
    struct Kept(Secret);
    impl AsRef<Secret> for Kept {
        fn as_ref(&self) -> &Secret {
            &self.0
        }
    }
    let kept = secret(h(&[b"kept by the depositor"]));
    let (key, v) = PoolNote.created(&bob.mpk(), &kept, &value(1)).unwrap();
    pool.shield(&key, &v);
    pool.shield(&[2; 32], &v);
    let owned = Owned { secret: Box::new(Kept(kept)), value: v, index: 0 };
    let plan = Plan {
        prover: bob.prove(),
        salt: [4; 32],
        inputs: &[&owned],
        outputs: vec![],
        exit: exit(1, value(1)),
        list: None,
        envelopes: vec![],
    };
    let good = transaction(&pool, &plan, &bob.spend()).unwrap();
    // A relayer cannot send the money elsewhere.
    assert_eq!(pool.transact(&Tx { exit: exit(2, value(1)), ..good.clone() }), Err("exit"));
    pool.transact(&good).unwrap();
    assert_eq!(pool.transact(&good), Err("spent"));
}

// ---- rules of the crate itself --------------------------------------------------------------------------

#[test]
fn labels_that_are_prefixes_of_each_other_are_found() {
    assert_eq!(collision(&[Label("kit/a/v1"), Label("kit/b/v1")]), None);
    assert!(collision(&[Label("kit/a"), Label("kit/b"), Label("kit/a/v1")]).is_some());
}

#[test]
fn no_module_names_a_protocol() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for f in std::fs::read_dir(src).unwrap() {
        let path = f.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap().to_lowercase();
        for name in ["stealth", "railgun", "tornado", "privacy pool", "erc-", "kohaku", "leanvm", "leanpcs"] {
            assert!(!text.contains(name), "{} names {name}", path.display());
        }
    }
}
