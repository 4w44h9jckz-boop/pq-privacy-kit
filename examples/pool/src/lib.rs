//! The pool end to end, on a local chain with EIP-8141 frame transactions and the leanPCS verifier.
//!
//! Alice shields one ether to Bob. Bob finds the note, and pays Carol 0.6 of it with 0.4 back to himself,
//! in a transfer that carries two leanPCS proofs: the transfer's, made where the notes are known, and the
//! approval of Bob's one secret. Carol finds her note and withdraws it to an ordinary account.
//!
//! Who pays the gas of a transfer is open (plan, Q15): here each owner sends from an ordinary account kept
//! for gas alone, which the chain shows. The pool holds ether only.
pub use pqkit_carrier::frame::Form;
use pqkit_carrier::frame::{Aggregated, Call, Frame, FrameTx, Slot};
use pqkit_devchain::{Chain, Invalid, Receipt, Wrapper};
use pqkit_interfaces::{
    Bytes32, Error, Random, TxDigest,
    authority::Authority,
    carrier::{Authorization, Carrier},
    keys::{KeyTree, Published},
    membership::HeldSet,
    pay::{self, Payment},
    proof::prove_private,
    spending::Notes,
    viewing::Notification,
};
use pqkit_keys::Wallet;
use pqkit_pool::{
    contract,
    note::address_word,
    prover::{self, Approvals, Transfers},
    statement::{Created, Shape, Spent, TransferPublic, TransferWitness},
    tree::Tree,
    wallet::{ETHER, OneSecret, PoolAddress, PoolKeys, PoolNote, Value, authorization, note_random},
};
use pqkit_viewing::suites::{self, Suites, ViewKey};
use pqkit_wallet::{Changes, OsRandom, Rules, Signer};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

/// The local chain's id.
pub const CHAIN_ID: u64 = 31_337;
/// One ether, in wei.
pub const ETH: u128 = 1_000_000_000_000_000_000;
/// The code that answers `HASCLAIM` for the pool.
pub const CLAIMS: [u8; 20] = short(0x0510);
/// The PIOP contract of approvals.
pub const APPROVALS: [u8; 20] = short(0x0511);
/// The PIOP contract of transfers with one input.
pub const TRANSFERS_ONE: [u8; 20] = short(0x0512);
/// The PIOP contract of transfers with two inputs.
pub const TRANSFERS_TWO: [u8; 20] = short(0x0513);
/// A leanPCS frame's gas: its PIOP contract's run, about 15,000 here, which the chain charges as used.
pub const PCS_FRAME_GAS: u64 = 30_000;
/// The pool call's gas.
pub const TRANSFER_GAS: u64 = 1_000_000;

const fn short(n: u16) -> [u8; 20] {
    let mut a = [0; 20];
    a[18] = (n >> 8) as u8;
    a[19] = n as u8;
    a
}

/// Why the run stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure(pub String);

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self(format!("kit: {e:?}"))
    }
}
impl From<Invalid> for Failure {
    fn from(e: Invalid) -> Self {
        Self(format!("chain: {}", e.0))
    }
}
impl From<&str> for Failure {
    fn from(e: &str) -> Self {
        Self(e.to_owned())
    }
}

/// The three circuits, indexed once. Proving a transfer takes about 3 GB, so transfers are proved one at
/// a time.
pub struct Systems {
    /// Approvals by one secret.
    pub approvals: Approvals,
    one: Transfers,
    two: Transfers,
    proving: Mutex<()>,
}

impl Default for Systems {
    fn default() -> Self {
        Self::new()
    }
}

impl Systems {
    /// Builds and indexes the circuits, for the PIOP contracts at their addresses.
    #[must_use]
    pub fn new() -> Self {
        Self {
            approvals: Approvals::new(APPROVALS),
            one: Transfers::new(Shape { inputs: 1, outputs: 2 }, TRANSFERS_ONE),
            two: Transfers::new(Shape { inputs: 2, outputs: 2 }, TRANSFERS_TWO),
            proving: Mutex::new(()),
        }
    }

    /// The transfers with `inputs` inputs.
    ///
    /// # Panics
    ///
    /// Unless `inputs` is 1 or 2.
    #[must_use]
    pub fn transfers(&self, inputs: usize) -> &Transfers {
        match inputs {
            1 => &self.one,
            2 => &self.two,
            _ => panic!("one or two inputs"),
        }
    }

    /// Proves a transfer, as the authorization its leanPCS frame takes.
    ///
    /// # Errors
    ///
    /// [`Error::Unsatisfied`] if the witness does not satisfy the statement.
    pub fn prove(
        &self,
        public: &TransferPublic,
        witness: &TransferWitness,
        tx: &TxDigest,
    ) -> Result<Authorization, Error> {
        let transfers = self.transfers(witness.inputs.len());
        let _one_at_a_time = self.proving.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let proof = prove_private(transfers, public, witness, tx)?;
        authorization(transfers.system().piop(), &public.digest(), tx, &proof)
    }
}

/// The chain with the pool, and the circuits its proofs are made for.
pub struct World {
    /// The chain.
    pub chain: Chain,
    /// How transactions reach it. Aggregated, each transaction is a block of its own, its statement
    /// files in its wrapper.
    pub form: Form,
    /// The pool contract.
    pub pool: [u8; 20],
    /// The circuits.
    pub systems: Arc<Systems>,
}

/// What a transaction looked like.
#[derive(Debug, Clone)]
pub struct Sent {
    /// The receipt.
    pub receipt: Receipt,
    /// Its encoded length.
    pub bytes: usize,
    /// The statement files that went with it.
    pub files: Vec<usize>,
}

/// An ordinary account and its signer.
pub struct Account {
    /// Its address.
    pub address: [u8; 20],
    /// Its signer.
    pub signer: Signer,
}

/// The reason in a revert's `Error(string)`, or its bytes in hex.
#[must_use]
pub fn reason(revert: &[u8]) -> String {
    let text = revert.strip_prefix(&[0x08, 0xc3, 0x79, 0xa0][..]).and_then(|r| {
        let len = usize::try_from(u64::from_be_bytes(r.get(56..64)?.try_into().ok()?)).ok()?;
        String::from_utf8(r.get(64..64 + len)?.to_vec()).ok()
    });
    text.unwrap_or_else(|| revert.iter().map(|b| format!("{b:02x}")).collect())
}

impl World {
    /// A chain with the leanPCS verifier, the PIOP contracts, the `HASCLAIM` helper and the pool, with
    /// every proof inline.
    #[must_use]
    pub fn new(systems: Arc<Systems>) -> Self {
        Self::with_form(systems, Form::Inline)
    }

    /// [`Self::new`], with transactions carried as `form` says.
    #[must_use]
    pub fn with_form(systems: Arc<Systems>, form: Form) -> Self {
        let mut chain = Chain::new(CHAIN_ID);
        chain.set_pcs(Arc::new(|file: &[u8]| prover::proven(file)));
        chain.install(CLAIMS, &contract::claims_code());
        chain.install(APPROVALS, &systems.approvals.system().piop_code());
        chain.install(TRANSFERS_ONE, &systems.one.system().piop_code());
        chain.install(TRANSFERS_TWO, &systems.two.system().piop_code());
        let args = contract::constructor(&CLAIMS, &APPROVALS, &TRANSFERS_ONE, &TRANSFERS_TWO);
        let pool = chain.deploy(&[contract::creation_code(), args].concat());
        Self { chain, form, pool, systems }
    }

    /// An ordinary account from a fixed key, funded.
    ///
    /// # Errors
    ///
    /// If the key is not a valid scalar.
    pub fn account(&mut self, seed: u8, wei: u128) -> Result<Account, Failure> {
        let sk = [seed; 32];
        let address = Signer::address(&sk)?;
        self.chain.fund(address, wei);
        Ok(Account { address, signer: Signer::Secp256k1(Zeroizing::new(sk)) })
    }

    /// The transaction from `from` that proves `slots` with `authorizations` and its own signature, then
    /// validates and runs `frames`, with the statement files of its leanPCS frames. Aggregated, the bytes
    /// are the wrapper, which holds the files.
    ///
    /// # Errors
    ///
    /// What the kit refused.
    pub fn package(
        &self,
        from: &Account,
        slots: Vec<Slot>,
        mut authorizations: Vec<Authorization>,
        frames: Vec<Frame>,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), Failure> {
        let (verifier, key) = from.signer.key()?;
        let mut slots = slots;
        slots.push(Slot::native(&verifier, &key).ok_or("not a protocol verifier's key")?);
        let mut call = Call {
            chain_id: CHAIN_ID,
            nonce: self.chain.nonce(from.address),
            sender: from.address,
            slots,
            frames: [vec![Frame::verify()], frames].concat(),
            max_fee: 0,
            max_priority_fee_per_gas: 0,
            blob_hashes: vec![],
        };
        call.max_fee = self.form.max_cost(&call, self.chain.base_fee, self.chain.blob_base_fee);
        authorizations.push(from.signer.authorize(&FrameTx.digest(&call))?);
        Ok(match self.form {
            Form::Inline => FrameTx.package_with_files(&call, &authorizations)?,
            Form::Aggregated => (Aggregated.package(&call, &authorizations)?, vec![]),
        })
    }

    /// Submits a packaged transaction. A frame that fails is a failure, with its reason.
    ///
    /// # Errors
    ///
    /// What the chain refused, or the first frame that failed.
    pub fn submit(&mut self, bytes: &[u8], files: &[Vec<u8>]) -> Result<Sent, Failure> {
        let (receipt, length, files) = match self.form {
            Form::Inline => (self.chain.submit_raw_with(bytes, &[], files)?, bytes.len(), files.to_vec()),
            Form::Aggregated => {
                let mut block = self.chain.include(&[(bytes, &[])])?;
                let files = Wrapper::decode(bytes).map(|w| w.proofs.into_iter().map(|(_, f)| f).collect());
                (block.receipts.remove(0), block.bytes[0], files.unwrap_or_default())
            }
        };
        if let Some((i, f)) = receipt.frames.iter().enumerate().find(|(_, f)| f.status != 1) {
            return Err(Failure(format!("frame {i}: {}", reason(&f.revert))));
        }
        Ok(Sent { receipt, bytes: length, files: files.iter().map(Vec::len).collect() })
    }

    /// Every note the pool has put in its tree: index, note and envelope.
    #[must_use]
    pub fn notes(&self) -> Vec<(u64, Bytes32, Vec<u8>)> {
        let logs = self.chain.logs().iter().filter(|l| l.address == self.pool);
        logs.filter_map(|l| contract::read_note(&l.topics, &l.data)).collect()
    }

    /// Every nullifier the pool has seen.
    #[must_use]
    pub fn nullified(&self) -> BTreeSet<Bytes32> {
        let logs = self.chain.logs().iter().filter(|l| l.address == self.pool);
        logs.filter_map(|l| contract::read_nullified(&l.topics, &l.data)).flatten().collect()
    }

    /// The tree as an indexer holds it, from the pool's events.
    ///
    /// # Errors
    ///
    /// If the events skip an index.
    pub fn tree(&self) -> Result<Tree, Failure> {
        let mut tree = Tree::new();
        for (index, leaf, _) in self.notes() {
            if tree.append(leaf) != Some(index) {
                return Err("the pool's events skip a leaf".into());
            }
        }
        Ok(tree)
    }

    /// The pool's root, as the contract reports it.
    #[must_use]
    pub fn root(&self) -> Bytes32 {
        self.chain.view(self.pool, &contract::root()).output[..32].try_into().unwrap_or_default()
    }
}

/// A note an owner found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owned {
    /// Its leaf.
    pub index: u64,
    /// What it holds.
    pub value: Value,
    /// Its randomness, from the payment's secret.
    pub random: Bytes32,
}

/// Someone with pool keys.
pub struct Person {
    /// For the report.
    pub name: &'static str,
    /// The pool keys.
    pub keys: PoolKeys,
    /// What senders pay to.
    pub address: PoolAddress,
    /// The address as published.
    pub published: Published<Vec<ViewKey>>,
    /// The notes found so far.
    pub notes: Vec<Owned>,
    seen: usize,
}

impl Person {
    /// The pool keys of the wallet with root `[seed; 64]`, under the first two agile suites.
    #[must_use]
    pub fn new(name: &'static str, seed: u8) -> Self {
        let keys = PoolKeys(Wallet::new(Zeroizing::new([seed; 64])).pool(&[0x01, 0x03]));
        let (address, bytes) = keys.publish();
        let published = Published { owner: name.as_bytes().to_vec(), bytes, keys: address.view.clone() };
        Self { name, keys, address, published, notes: vec![], seen: 0 }
    }

    /// Scans the pool's events since the last scan, and returns the notes found.
    ///
    /// # Errors
    ///
    /// If a found secret is of another family, which a sound viewing module never gives.
    pub fn scan(&mut self, w: &World) -> Result<Vec<Owned>, Failure> {
        let scan = self.keys.scan();
        let mut found = vec![];
        for (index, leaf, envelope) in w.notes().into_iter().skip(self.seen) {
            self.seen += 1;
            let Some(parts) = suites::split(&envelope) else { continue };
            let n = Notification { target: leaf.to_vec(), parts };
            if let Some(f) = pay::scan(&Suites, &PoolNote, &scan, &self.address.mpk, &mut (), &n) {
                found.push(Owned { index, value: f.terms, random: note_random(f.candidate.as_ref())? });
            }
        }
        self.notes.extend(found.iter().cloned());
        Ok(found)
    }

    /// The notes found whose nullifiers the pool has not seen: what the prover key tells.
    #[must_use]
    pub fn unspent(&self, w: &World) -> Vec<Owned> {
        let (prover, seen) = (self.keys.prove(), w.nullified());
        self.notes.iter().filter(|o| !seen.contains(&PoolNote.nullifier(&prover, o.index))).cloned().collect()
    }

    /// The sum of [`Self::unspent`].
    #[must_use]
    pub fn balance(&self, w: &World) -> u128 {
        self.unspent(w).iter().map(|o| o.value.amount).sum()
    }
}

/// Pays `amount` of ether to `to` as a new note: what the transfer's witness needs, and the envelope.
///
/// # Errors
///
/// What the kit refused.
pub fn output(to: &Person, amount: u128) -> Result<(Created, Vec<u8>), Failure> {
    let value = Value { token: ETHER, amount };
    let payment =
        Payment { viewing: &Suites, spending: &PoolNote, to: &to.published, key: &to.address.mpk, terms: &value };
    let rules = Rules::new(Changes::Accept);
    let (unsent, created) =
        pay::send_with(&payment, &mut (), &rules, &mut OsRandom, |_, s| PoolNote.created(&to.address.mpk, s, &value))?;
    let n = unsent.release(|| Ok::<_, Failure>(()))?;
    Ok((created, suites::join(&n)))
}

/// Shields `amount` from `from` to `to`.
///
/// # Errors
///
/// What the kit or the chain refused.
pub fn shield(w: &mut World, from: &Account, to: &Person, amount: u128) -> Result<Sent, Failure> {
    let (created, envelope) = output(to, amount)?;
    let frames = vec![Frame::call(w.pool, amount, 400_000, contract::shield(&created.npk, &envelope))];
    let (bytes, files) = w.package(from, vec![], vec![], frames)?;
    w.submit(&bytes, &files)
}

/// One of a transfer's two outputs.
pub enum Out {
    /// A note in the tree, with its envelope.
    Note(Created, Vec<u8>),
    /// A withdrawal of an amount to an address.
    Withdraw([u8; 20], u128),
}

/// A transfer, proved: the call, and the two leanPCS frames with their authorizations.
pub struct Proved {
    /// The pool call.
    pub call: contract::Transfer,
    /// The transfer's frame, then the approval's.
    pub slots: Vec<Slot>,
    /// Their authorizations, in the same order.
    pub authorizations: Vec<Authorization>,
}

/// Proves `from`'s transfer of `inputs` into `outputs` under a fresh salt.
///
/// # Errors
///
/// What the kit refused, or an input the tree does not hold.
pub fn prove(w: &World, from: &Person, inputs: &[Owned], outputs: [Out; 2]) -> Result<Proved, Failure> {
    let mut salt = [0; 32];
    OsRandom.fill(&mut salt)?;
    prove_with(w, &w.tree()?, from, inputs, outputs, &salt)
}

/// [`prove`], with the tree the paths come from and the salt.
///
/// # Errors
///
/// As [`prove`].
pub fn prove_with(
    w: &World,
    tree: &Tree,
    from: &Person,
    inputs: &[Owned],
    outputs: [Out; 2],
    salt: &Bytes32,
) -> Result<Proved, Failure> {
    let prover = from.keys.prove();
    let spent = inputs
        .iter()
        .map(|o| {
            Ok(Spent { random: o.random, amount: o.value.amount, path: tree.path(o.index).ok_or("no such leaf")? })
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    let (mut to, mut amount, mut envelopes, mut created) = ([0; 20], 0, [vec![], vec![]], vec![]);
    for (i, out) in outputs.into_iter().enumerate() {
        match out {
            Out::Note(c, envelope) => {
                created.push(c);
                envelopes[i] = envelope;
            }
            Out::Withdraw(recipient, wei) => {
                created.push(Created { npk: address_word(&recipient), amount: wei });
                (to, amount) = (recipient, wei);
            }
        }
    }
    let witness = TransferWitness {
        authority: prover.authority,
        nk: *prover.nk,
        salt: *salt,
        token: ETHER,
        inputs: spent,
        outputs: created,
    };
    let call = contract::Transfer { public: witness.public(), to, amount, envelopes };
    prove_call(w, from, &witness, call)
}

/// Proves `witness` for `call`, whose public values it must give, and has `from` approve it: the step
/// under [`prove_with`], for a call made by hand.
///
/// # Errors
///
/// What the kit refused.
pub fn prove_call(
    w: &World,
    from: &Person,
    witness: &TransferWitness,
    call: contract::Transfer,
) -> Result<Proved, Failure> {
    let bound = call.bound(CHAIN_ID, &w.pool);
    let tx = TxDigest::from(bound);
    let transfer = w.systems.prove(&call.public, witness, &tx)?;
    let approval = OneSecret(&w.systems.approvals).approve(&from.keys.spend(), &witness.salt, &tx)?;
    let piop = w.systems.transfers(witness.inputs.len()).system().piop();
    let slots = vec![
        Slot::leanpcs(piop, &call.public.digest(), &bound, PCS_FRAME_GAS),
        Slot::leanpcs(APPROVALS, &call.public.auth, &bound, PCS_FRAME_GAS),
    ];
    Ok(Proved { call, slots, authorizations: vec![transfer, approval] })
}

/// Sends a proved transfer from `gas`, an account kept for paying gas.
///
/// # Errors
///
/// What the kit or the chain refused.
pub fn send(w: &mut World, p: &Proved, gas: &Account) -> Result<Sent, Failure> {
    let frames = vec![Frame::call(w.pool, 0, TRANSFER_GAS, p.call.calldata())];
    let (bytes, files) = w.package(gas, p.slots.clone(), p.authorizations.clone(), frames)?;
    w.submit(&bytes, &files)
}

/// One transaction of the run, for the records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// What it did.
    pub name: String,
    /// The gas it paid for.
    pub gas: u64,
    /// Its length as the block holds it.
    pub bytes: usize,
}

/// What the run did.
#[derive(Debug, Default)]
pub struct Report {
    /// One line per step.
    pub lines: Vec<String>,
    /// Each transaction, in order.
    pub steps: Vec<Step>,
    /// Who found which amounts.
    pub found: Vec<(&'static str, u128)>,
    /// What each holds at the end: in the pool for Bob and Carol, and Carol's withdrawal.
    pub balances: Vec<(&'static str, u128)>,
    /// The code of each contract the run used, as its chain holds it.
    pub code: Vec<(&'static str, Vec<u8>)>,
}

fn line(r: &mut Report, name: &str, step: &str, s: &Sent) {
    r.steps.push(Step { name: name.to_owned(), gas: s.receipt.gas_used, bytes: s.bytes });
    let frames: Vec<String> = s.receipt.frames.iter().map(|f| f.gas.to_string()).collect();
    let files: Vec<String> = s.files.iter().map(ToString::to_string).collect();
    r.lines.push(format!(
        "{step}: {} gas, {} bytes; frames {}; statement files {}",
        s.receipt.gas_used,
        s.bytes,
        frames.join(" "),
        if files.is_empty() { "none".into() } else { files.join(" ") + " bytes" },
    ));
}

fn at(step: &'static str) -> impl Fn(Failure) -> Failure {
    move |e| Failure(format!("{step}: {}", e.0))
}

/// The whole run.
///
/// # Errors
///
/// The first step that failed.
pub fn run(systems: Arc<Systems>) -> Result<Report, Failure> {
    run_as(systems, Form::Inline)
}

/// [`run`], with transactions carried as `form` says.
///
/// # Errors
///
/// The first step that failed.
pub fn run_as(systems: Arc<Systems>, form: Form) -> Result<Report, Failure> {
    let mut w = World::with_form(systems, form);
    let mut r = Report::default();
    let alice = w.account(0xa1, 10 * ETH)?;
    let (mut bob, mut carol) = (Person::new("Bob", 0xb0), Person::new("Carol", 0xc0));
    let (bob_gas, carol_gas) = (w.account(0xb1, ETH)?, w.account(0xc1, ETH)?);
    let carol_main = w.account(0xc2, 0)?;

    let sent = shield(&mut w, &alice, &bob, ETH).map_err(at("the shield"))?;
    line(&mut r, "pool/shield", "Alice shields 1 ether to Bob", &sent);
    let first = bob.scan(&w)?;
    r.found.extend(first.iter().map(|o| ("Bob", o.value.amount)));
    let [note] = &first[..] else { return Err("Bob finds one note".into()) };

    let (to_carol, to_bob) = (output(&carol, 6 * ETH / 10)?, output(&bob, 4 * ETH / 10)?);
    let proved = prove(
        &w,
        &bob,
        std::slice::from_ref(note),
        [Out::Note(to_carol.0, to_carol.1), Out::Note(to_bob.0, to_bob.1)],
    )?;
    let sent = send(&mut w, &proved, &bob_gas).map_err(at("Bob's transfer"))?;
    line(&mut r, "pool/transfer", "Bob pays Carol 0.6, 0.4 back to himself", &sent);
    r.found.extend(carol.scan(&w)?.iter().map(|o| ("Carol", o.value.amount)));
    r.found.extend(bob.scan(&w)?.iter().map(|o| ("Bob", o.value.amount)));

    let [mine] = &carol.unspent(&w)[..] else { return Err("Carol holds one note".into()) };
    let change = output(&carol, 0)?;
    let proved = prove(
        &w,
        &carol,
        std::slice::from_ref(mine),
        [Out::Note(change.0, change.1), Out::Withdraw(carol_main.address, mine.value.amount)],
    )?;
    let sent = send(&mut w, &proved, &carol_gas).map_err(at("Carol's withdrawal"))?;
    line(&mut r, "pool/withdraw", "Carol withdraws 0.6 to an ordinary account", &sent);
    r.found.extend(carol.scan(&w)?.iter().map(|o| ("Carol", o.value.amount)));

    r.balances = vec![
        ("Bob in the pool", bob.balance(&w)),
        ("Carol in the pool", carol.balance(&w)),
        ("Carol's account", w.chain.balance(carol_main.address)),
        ("the pool", w.chain.balance(w.pool)),
    ];
    for (who, wei) in &r.balances {
        r.lines.push(format!("{who}: {wei} wei"));
    }
    for (name, at) in [
        ("pool", w.pool),
        ("pool HASCLAIM helper", CLAIMS),
        ("pool approval PIOP", APPROVALS),
        ("pool transfer PIOP, one input", TRANSFERS_ONE),
        ("pool transfer PIOP, two inputs", TRANSFERS_TWO),
    ] {
        r.code.push((name, w.chain.code(at)));
    }
    Ok(r)
}
