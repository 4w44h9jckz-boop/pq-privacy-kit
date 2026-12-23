//! Stealth payments end to end, on a local chain with EIP-8141 frame transactions.
//!
//! ERC-8441 first: Bob registers his keys; Alice reads them with a private lookup, pays him, which
//! opens a channel, pays him again on the channel, and once more with the ciphertext in a blob. Bob
//! finds the first and third payments by scanning, and the second by looking up his channel's next
//! addresses privately. Every account is claimed under Row M, which installs a leanSPHINCS key and
//! turns the secp256k1 key off, and then swept with the leanSPHINCS key alone. Then the agile suites:
//! Carol registers a 31-byte commitment, and Alice reads her key list from a server and checks it
//! against the commitment. Last, Row Z: Dave lists a commitment `C` before his other rows; Alice pays
//! the account contract of her payment's `acct_commit`, which no one has deployed yet; and Dave opens it
//! in one transaction. That transaction carries a leanPCS proof that designates a leanSPHINCS key for
//! the account, that key's signature, the factory's deploy, the account's validation and the sweep.
//!
//! Alice's and Bob's main accounts are ordinary secp256k1 accounts: what is post-quantum here is the
//! delivery and the stealth accounts, not the accounts the money comes from or goes to.
pub use pqkit_carrier::frame::Form;
use pqkit_carrier::frame::{Aggregated, Call, Frame, FrameTx, Slot};
use pqkit_devchain::{
    Chain, Invalid, Receipt, blob as chain_blob,
    contracts::{ANNOUNCER, FACTORY, REGISTRY},
};
use pqkit_interfaces::{
    Error, Random, Secret, TxDigest,
    carrier::{Authorization, Carrier},
    keys::{KeyTree, Published},
    pay::{self, Payment},
    retrieval::{LookupServer, PrivateLookup},
    spending::Account,
    viewing::{Notification, Opens, Viewing},
};
use pqkit_keys::Wallet;
use pqkit_pir::{Client, Public, SEED_BYTE_LEN, Table, directory, memos};
use pqkit_spending::{
    Claimed, PqStealth, Pqsap, Root, eip8141,
    row_z::{self, Designations, RowZ},
};
use pqkit_viewing::{
    announcer, blob,
    channel::{self, Channel},
    hybrid::{self, Hybrid},
    registry,
    suites::{self, SPEND_CLAIMED, Suites},
};
use pqkit_wallet::{Changes, OsRandom, Rules, Signer};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

/// The local chain's id.
pub const CHAIN_ID: u64 = 31_337;
/// One ether, in wei.
pub const ETH: u128 = 1_000_000_000_000_000_000;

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

/// The chain, and the servers that answer private lookups from what it holds.
pub struct World {
    /// The chain.
    pub chain: Chain,
    /// How transactions reach it. Aggregated, each transaction is a block of its own with its aggregate.
    pub form: Form,
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

/// What a transaction looked like.
#[derive(Debug, Clone)]
pub struct Sent {
    /// The receipt.
    pub receipt: Receipt,
    /// Its encoded length, as the block holds it.
    pub bytes: usize,
}

impl World {
    /// A chain with the announcer and the registry, with every proof inline.
    #[must_use]
    pub fn new() -> Self {
        Self::with_form(Form::Inline)
    }

    /// [`Self::new`], with transactions carried as `form` says.
    #[must_use]
    pub fn with_form(form: Form) -> Self {
        let mut chain = Chain::with_stealth_contracts(CHAIN_ID);
        chain.set_pcs(Arc::new(|file: &[u8]| pqkit_leanpcs::prover::proven(file)));
        Self { chain, form }
    }

    fn call(&self, sender: [u8; 20], slots: Vec<Slot>, frames: Vec<Frame>, blob_hashes: Vec<[u8; 32]>) -> Call {
        let mut call = Call {
            chain_id: CHAIN_ID,
            nonce: self.chain.nonce(sender),
            sender,
            slots,
            frames,
            max_fee: 0,
            max_priority_fee_per_gas: 0,
            blob_hashes,
        };
        call.max_fee = self.form.max_cost(&call, self.chain.base_fee, self.chain.blob_base_fee);
        call
    }

    /// Sends a frame transaction from `sender` that proves `slots`, authorized by `authorize`.
    ///
    /// # Errors
    ///
    /// What the kit or the chain refused.
    pub fn send(
        &mut self,
        sender: [u8; 20],
        slots: Vec<Slot>,
        frames: Vec<Frame>,
        blobs: (Vec<[u8; 32]>, Vec<Vec<u8>>),
        authorize: impl FnOnce(&TxDigest) -> Result<Vec<Authorization>, Error>,
    ) -> Result<Sent, Failure> {
        let call = self.call(sender, slots, frames, blobs.0);
        let authorizations = authorize(&FrameTx.digest(&call))?;
        let (receipt, bytes) = match self.form {
            Form::Inline => {
                let (bytes, files) = FrameTx.package_with_files(&call, &authorizations)?;
                (self.chain.submit_raw_with(&bytes, &blobs.1, &files)?, bytes.len())
            }
            Form::Aggregated => {
                let wrapper = Aggregated.package(&call, &authorizations)?;
                let mut block = self.chain.include(&[(&wrapper, &blobs.1)])?;
                (block.receipts.remove(0), block.bytes[0])
            }
        };
        if let Some(i) = receipt.frames.iter().position(|f| f.status != 1) {
            return Err(Failure(format!("frame {i} failed")));
        }
        Ok(Sent { receipt, bytes })
    }

    /// Sends from an ordinary account: its proof, its validation, then `frames`.
    ///
    /// # Errors
    ///
    /// As [`Self::send`].
    pub fn send_as(
        &mut self,
        sender: [u8; 20],
        signer: &Signer,
        frames: Vec<Frame>,
        blobs: (Vec<[u8; 32]>, Vec<Vec<u8>>),
    ) -> Result<Sent, Failure> {
        let (verifier, key) = signer.key()?;
        let slot = Slot::native(&verifier, &key).ok_or("not a protocol verifier's key")?;
        let frames = [vec![Frame::verify()], frames].concat();
        self.send(sender, vec![slot], frames, blobs, |d| Ok(vec![signer.authorize(d)?]))
    }

    /// The announcements under `scheme_id`, with their blocks.
    #[must_use]
    pub fn announcements(&self, scheme_id: u64) -> Vec<(u64, Notification)> {
        let logs = self.chain.logs().iter().filter(|l| l.address == ANNOUNCER);
        logs.filter_map(|l| Some((l.block, announcer::read(scheme_id, &l.topics, &l.data)?))).collect()
    }

    /// Every registry entry as it stands, keyed as the directory keys it.
    #[must_use]
    pub fn registrations(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let logs = self.chain.logs().iter().filter(|l| l.address == REGISTRY);
        let entries = logs.filter_map(|l| registry::read(&l.topics, &l.data));
        entries.map(|(who, scheme, entry)| (directory::key(scheme, &who), entry)).collect()
    }

    /// `registrant`'s entry under `scheme_id`, read from the wallet's own node.
    #[must_use]
    pub fn entry(&self, registrant: &[u8; 20], scheme_id: u64) -> Option<Vec<u8>> {
        let out = self.chain.view(REGISTRY, &registry::entry_of(registrant, scheme_id));
        out.ok.then(|| registry::bytes(&out.output)).flatten()
    }

    /// The channel payments announced so far, keyed by address.
    #[must_use]
    pub fn memos(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.announcements(channel::SCHEME_ID).iter().filter_map(|(b, n)| memos::row(*b, n)).collect()
    }

    /// Gives `who` `wei`.
    pub fn fund(&mut self, who: [u8; 20], wei: u128) {
        self.chain.fund(who, wei);
    }
}

/// A private lookup server over a table of rows.
pub struct Server {
    table: Table,
    /// What its clients download.
    pub public: Public,
}

impl Server {
    /// Builds the table.
    ///
    /// # Errors
    ///
    /// If the table cannot be built.
    pub fn build(rows: &BTreeMap<Vec<u8>, Vec<u8>>) -> Result<Self, Failure> {
        let mut seed = [0; SEED_BYTE_LEN];
        OsRandom.fill(&mut seed)?;
        let (table, public) = Table::build(rows, seed)?;
        Ok(Self { table, public })
    }

    /// Looks `key` up without telling the server which, against `root`. Also the sizes that crossed.
    ///
    /// # Errors
    ///
    /// [`Error::WrongKey`] in the failure if the answer does not match `root`.
    pub fn lookup(&self, root: [u8; 32], key: &[u8]) -> Result<(Option<Vec<u8>>, usize, usize), Failure> {
        let mut client = Client::new(&self.public, root)?;
        let query = client.query(key)?;
        let response = self.table.respond(&query)?;
        Ok((client.answer(key, &response)?, query.len(), response.len()))
    }
}

/// A stealth account found by its owner.
pub struct Owned {
    /// The account.
    pub address: [u8; 20],
    /// How it was delivered.
    pub how: &'static str,
    secret: Box<dyn AsRef<Secret>>,
}

impl Owned {
    /// The payment's secret.
    #[must_use]
    pub fn secret(&self) -> &Secret {
        (*self.secret).as_ref()
    }
}

fn address(target: &[u8]) -> Result<[u8; 20], Failure> {
    target.try_into().map_err(|_| Failure("not an address".into()))
}

/// The slot of the key that `installs` names.
fn installed(installs: &[u8]) -> Result<Slot, Failure> {
    Slot::native(&installs[..20], &installs[20..]).ok_or_else(|| "an installed key no protocol verifier takes".into())
}

/// Claims `o` under Row M: the account's secp256k1 key and the key it installs both prove the
/// transaction, which sets the key.
///
/// # Errors
///
/// What the kit or the chain refused.
pub fn claim<A: Account<Root = Root>>(w: &mut World, row: &A, root: &Root, o: &Owned) -> Result<Sent, Failure> {
    let installs = row.installs(root, o.secret())?.ok_or("nothing to install")?;
    let classical = Slot::native(&eip8141::SECP256K1_VERIFIER, &eip8141::address_key(&o.address)).ok_or("secp256k1")?;
    let slots = vec![classical, installed(&installs)?];
    let frames = vec![Frame::verify(), Frame::set_key(&installs)];
    w.send(o.address, slots, frames, (vec![], vec![]), |d| row.claim(root, o.secret(), d))
}

/// Moves everything out of a claimed account to `to`, with its installed key alone.
///
/// # Errors
///
/// What the kit or the chain refused.
pub fn sweep<A: Account<Root = Root>>(
    w: &mut World,
    row: &A,
    root: &Root,
    o: &Owned,
    to: [u8; 20],
) -> Result<Sent, Failure> {
    let installs = row.installs(root, o.secret())?.ok_or("nothing installed")?;
    let slots = vec![installed(&installs)?];
    let balance = w.chain.balance(o.address);
    let frames = |value| vec![Frame::verify(), Frame::call(to, value, 30_000, vec![])];
    let cost = w.call(o.address, slots.clone(), frames(balance), vec![]).max_fee;
    let value = balance.checked_sub(cost).ok_or("too little to pay for the sweep")?;
    w.send(o.address, slots, frames(value), (vec![], vec![]), |d| row.spend(root, o.secret(), d))
}

/// An ordinary account from a fixed key, funded.
///
/// # Errors
///
/// If the key is not a valid scalar.
pub fn account(w: &mut World, seed: u8, wei: u128) -> Result<([u8; 20], Signer), Failure> {
    let sk = [seed; 32];
    let a = Signer::address(&sk)?;
    w.fund(a, wei);
    Ok((a, Signer::Secp256k1(Zeroizing::new(sk))))
}

/// Accounts that registered something else, so that a lookup is one among several rows.
///
/// # Errors
///
/// If a registration fails.
pub fn decoys(w: &mut World, scheme_id: u64, n: u8, len: usize) -> Result<(), Failure> {
    for i in 0..n {
        let (who, signer) = account(w, 0x40 + i, ETH)?;
        let mut entry = vec![0; len];
        OsRandom.fill(&mut entry)?;
        let frames = vec![Frame::call(REGISTRY, 0, 2_000_000, registry::register(scheme_id, &entry))];
        w.send_as(who, &signer, frames, (vec![], vec![]))?;
    }
    Ok(())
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

/// What the run did, line by line, and its figures.
#[derive(Debug, Default)]
pub struct Report {
    /// One line per step.
    pub lines: Vec<String>,
    /// Each transaction reported, in order.
    pub steps: Vec<Step>,
    /// The payments each receiver found, by how they were delivered.
    pub found: Vec<(&'static str, &'static str)>,
    /// What each receiver swept to its main account, in wei.
    pub swept: Vec<(&'static str, u128)>,
    /// The code of each contract the run used, as its chain holds it.
    pub code: Vec<(&'static str, Vec<u8>)>,
}

impl Report {
    fn say(&mut self, line: String) {
        self.lines.push(line);
    }

    /// Records `s` as the step `name`, and says what it cost.
    fn gas(&mut self, name: &str, s: &Sent) -> String {
        self.steps.push(Step { name: name.to_owned(), gas: s.receipt.gas_used, bytes: s.bytes });
        format!("{} gas, {} bytes", s.receipt.gas_used, s.bytes)
    }
}

/// Pays `value` to the notification's target and announces it.
///
/// # Errors
///
/// What the chain refused.
pub fn pay_and_announce(
    w: &mut World,
    from: ([u8; 20], &Signer),
    scheme_id: u64,
    n: &Notification,
    value: u128,
) -> Result<Sent, Failure> {
    let frames = vec![
        Frame::call(address(&n.target)?, value, 30_000, vec![]),
        Frame::call(ANNOUNCER, 0, 200_000, announcer::call(scheme_id, n).ok_or("not an announcement")?),
    ];
    w.send_as(from.0, from.1, frames, (vec![], vec![]))
}

/// The ERC-8441 run, with its channel and the blob form.
///
/// # Errors
///
/// The first step that failed.
pub fn erc8441(w: &mut World, report: &mut Report) -> Result<(), Failure> {
    let (alice, alice_signer) = account(w, 0xa1, 10 * ETH)?;
    let (bob_main, bob_signer) = account(w, 0xb1, ETH)?;
    let bob = Wallet::new(Zeroizing::new([0xb0; 64]));
    let bob_keys = bob.erc8441()?;

    // Bob publishes his meta-address, among other registrants.
    decoys(w, hybrid::SCHEME_ID, 6, 1_634)?;
    let (_, entry) = bob_keys.publish();
    let frames = vec![Frame::call(REGISTRY, 0, 2_000_000, registry::register(hybrid::SCHEME_ID, &entry))];
    let s = w.send_as(bob_main, &bob_signer, frames, (vec![], vec![]))?;
    let g = report.gas("erc8441/register", &s);
    report.say(format!("Bob registers his 1,634-byte ERC-8441 meta-address: {g}"));

    // Alice reads it without telling the directory whose it is, against the root her node computes.
    let rows = w.registrations();
    let directory_server = Server::build(&rows)?;
    let (entry, up, down) =
        directory_server.lookup(pqkit_pir::root(&rows), &directory::key(hybrid::SCHEME_ID, &bob_main))?;
    let published = directory::published(&bob_main, entry.ok_or("Bob has no entry")?, hybrid::decode)
        .ok_or("not a meta-address")?;
    report.say(format!(
        "Alice looks Bob's keys up privately among {} rows: {} bytes of hint once, {up} up, {down} down",
        rows.len(),
        directory_server.public.hint.len()
    ));

    // The first payment opens a channel. Alice saves her side before the notification goes out.
    let rules = Rules::new(Changes::Pause);
    let row = Claimed::<PqStealth>::NEW;
    let key = hybrid::spending(&published.keys);
    let payment = Payment { viewing: &Hybrid, spending: &row, to: &published, key: &key, terms: &() };
    let (unsent, mut side) = pay::send_with(&payment, &mut (), &rules, &mut OsRandom, |d, _| Hybrid.sender_side(d))?;
    let mut saved = Zeroizing::new(vec![]);
    let n = unsent.release(|| {
        saved = side.record();
        Ok::<_, Failure>(())
    })?;
    let s = pay_and_announce(w, (alice, &alice_signer), hybrid::SCHEME_ID, &n, ETH)?;
    let g = report.gas("erc8441/pay", &s);
    report.say(format!("Alice pays 1 ETH to a stealth address and announces it, opening a channel: {g}"));

    // The second payment is a memo on the channel.
    let to = Published { owner: published.owner.clone(), bytes: published.bytes.clone(), keys: () };
    let payment = Payment { viewing: &Channel, spending: &row, to: &to, key: &key, terms: &() };
    let unsent = pay::send(&payment, &mut side, &rules, &mut OsRandom)?;
    let n = unsent.release(|| {
        saved = side.record();
        Ok::<_, Failure>(())
    })?;
    let s = pay_and_announce(w, (alice, &alice_signer), channel::SCHEME_ID, &n, ETH / 2)?;
    side.included = side.next() - 1;
    let g = report.gas("erc8441/pay-on-channel", &s);
    report.say(format!("Alice pays 0.5 ETH on the channel, with a {}-byte announcement: {g}", n.parts.concat().len()));

    // The third goes in a blob.
    let payment = Payment { viewing: &Hybrid, spending: &row, to: &published, key: &key, terms: &() };
    let n = pay::send(&payment, &mut (), &rules, &mut OsRandom)?.release(|| Ok::<_, Failure>(()))?;
    let (blob_bytes, named) = blob::pack(&[n], |b| chain_blob::commitment(b).expect("a blob"))?;
    let (_, hash) = blob::named(&named[0]).ok_or("not in the blob form")?;
    let frames = vec![
        Frame::call(address(&named[0].target)?, ETH / 4, 30_000, vec![]),
        Frame::call(ANNOUNCER, 0, 200_000, announcer::call(hybrid::SCHEME_ID, &named[0]).ok_or("announcement")?),
    ];
    let s = w.send_as(alice, &alice_signer, frames, (vec![hash], vec![blob_bytes]))?;
    let g = report.gas("erc8441/pay-in-blob", &s);
    report.say(format!("Alice pays 0.25 ETH with the ciphertext in a blob: {g}"));

    // Bob scans the announcements, reading the blob for the one that names it.
    let mut owned = scan_erc8441(w, &bob_keys, &key)?;
    let mut book = channel::book();
    for o in &owned {
        if let Some(c) = &o.channel {
            Hybrid.admit(c, &mut book);
        }
    }
    report.say(format!("Bob finds {} payments by scanning, and holds {} channel", owned.len(), book.iter().count()));

    // He finds the channel's payment by looking up its next addresses, privately.
    let rows = w.memos();
    let memo_server = Server::build(&rows)?;
    let root = pqkit_pir::root(&rows);
    let upcoming = channel::upcoming(&book);
    for a in &upcoming {
        let (Some(value), _, _) = memo_server.lookup(root, a)? else { continue };
        let (_, n) = memos::notification(a, &value).ok_or("not a memo")?;
        if let Some(f) = pay::scan(&Channel, &row, &(), &key, &mut book, &n) {
            owned.push(Found {
                owned: Owned { address: address(&f.target)?, how: "channel memo", secret: Box::new(f.candidate) },
                channel: None,
            });
        }
    }
    report.say(format!("Bob looks up {} upcoming channel addresses privately and finds the memo", upcoming.len()));

    // Claim each account under Row M, then sweep it with the leanSPHINCS key alone.
    let root_key = bob_keys.spend();
    let before = w.chain.balance(bob_main);
    for f in &owned {
        let c = claim(w, &row, &root_key, &f.owned)?;
        let s = sweep(w, &row, &root_key, &f.owned, bob_main)?;
        report.found.push(("Bob", f.owned.how));
        let (c, s) = (
            report.gas(&format!("erc8441/claim/{}", f.owned.how), &c),
            report.gas(&format!("erc8441/sweep/{}", f.owned.how), &s),
        );
        report.say(format!("Bob claims the {} account: {c}; sweeps it: {s}", f.owned.how));
    }
    report.swept.push(("Bob", w.chain.balance(bob_main) - before));
    Ok(())
}

/// A payment found by scanning, and the channel it opens.
pub struct Found {
    /// The account.
    pub owned: Owned,
    channel: Option<<Hybrid as Viewing>::Candidate>,
}

/// Bob's scan of the ERC-8441 announcements, blobs included.
///
/// # Errors
///
/// If a named blob is no longer served.
pub fn scan_erc8441(
    w: &World,
    keys: &pqkit_keys::Erc8441,
    key: &<Claimed<PqStealth> as pqkit_interfaces::spending::Spending>::Key,
) -> Result<Vec<Found>, Failure> {
    let scanner = keys.scan();
    let row = Claimed::<PqStealth>::NEW;
    let mut out = vec![];
    for (_, n) in w.announcements(hybrid::SCHEME_ID) {
        let (n, how) = match blob::named(&n) {
            Some((_, hash)) => {
                (blob::unpack(&n, w.chain.blob(&hash).ok_or("a blob was pruned")?).ok_or("blob")?, "blob")
            }
            None => (n, "ERC-8441"),
        };
        if let Some(f) = pay::scan(&Hybrid, &row, &scanner, key, &mut (), &n) {
            let again = Hybrid.candidates(&scanner, &(), &n).into_iter().next();
            let owned = Owned { address: address(&f.target)?, how, secret: Box::new(f.candidate) };
            out.push(Found { owned, channel: if how == "ERC-8441" { again } else { None } });
        }
    }
    Ok(out)
}

/// Reads `registrant`'s agile key list from `server` without saying whose, and accepts it only if it
/// matches the commitment the wallet's own node reads from the registry.
///
/// # Errors
///
/// If there is no list, no commitment, or they do not match.
pub fn read_list(w: &World, server: &Server, registrant: &[u8; 20]) -> Result<(suites::MetaAddress, Vec<u8>), Failure> {
    let (got, _, _) = server.lookup(server.public.root, &directory::key(suites::SCHEME_ID, registrant))?;
    let got = got.ok_or("no list")?;
    let on_chain = w.entry(registrant, suites::SCHEME_ID).ok_or("no commitment")?;
    if suites::commitment(&got)[..] != on_chain[..] {
        return Err("the list does not match the commitment".into());
    }
    Ok((suites::MetaAddress::from_bytes(&got)?, got))
}

/// The agile-suites run: a commitment on chain, the key list from a server.
///
/// # Errors
///
/// The first step that failed.
pub fn agile(w: &mut World, report: &mut Report) -> Result<(), Failure> {
    let (alice, alice_signer) = account(w, 0xa2, 10 * ETH)?;
    let (carol_main, carol_signer) = account(w, 0xc1, ETH)?;
    let carol = Wallet::new(Zeroizing::new([0xc0; 64])).agile(&[0x01, 0x03]);

    // Carol registers a commitment to her list, and hands the list to a key-list server.
    let (_, list) = carol.publish();
    let commitment = suites::commitment(&list);
    let frames = vec![Frame::call(REGISTRY, 0, 200_000, registry::register(suites::SCHEME_ID, &commitment))];
    let s = w.send_as(carol_main, &carol_signer, frames, (vec![], vec![]))?;
    let g = report.gas("agile/register", &s);
    report.say(format!(
        "Carol registers a {}-byte commitment to her {}-byte key list: {g}",
        commitment.len(),
        list.len()
    ));
    let mut rows = BTreeMap::new();
    rows.insert(directory::key(suites::SCHEME_ID, &carol_main), list.clone());
    for i in 0..6u8 {
        let mut other = vec![0; list.len()];
        OsRandom.fill(&mut other)?;
        rows.insert(directory::key(suites::SCHEME_ID, &[i; 20]), other);
    }
    let server = Server::build(&rows)?;

    // Alice reads the list privately; the commitment her node reads decides whether to trust it.
    let (meta, got) = read_list(w, &server, &carol_main)?;
    let key = meta.spending(SPEND_CLAIMED).ok_or("Carol lists no Row M key")?;
    let published = directory::published(&carol_main, got, |_| Some(meta.suites.clone())).ok_or("list")?;
    report.say("Alice reads Carol's list privately and checks it against the commitment".into());

    let rules = Rules::new(Changes::Pause);
    let row = Claimed::<Pqsap>::NEW;
    let payment = Payment { viewing: &Suites, spending: &row, to: &published, key: &key, terms: &() };
    let n = pay::send(&payment, &mut (), &rules, &mut OsRandom)?.release(|| Ok::<_, Failure>(()))?;
    let s = pay_and_announce(w, (alice, &alice_signer), suites::SCHEME_ID, &n, ETH)?;
    let g = report.gas("agile/pay", &s);
    report.say(format!("Alice pays Carol 1 ETH under the first suite her list offers: {g}"));

    let scan = carol.scan();
    let mut owned = vec![];
    for (_, n) in w.announcements(suites::SCHEME_ID) {
        if let Some(f) = pay::scan(&Suites, &row, &scan, &key, &mut (), &n) {
            owned.push(Owned { address: address(&f.target)?, how: "agile suites", secret: Box::new(f.candidate) });
        }
    }
    let root_key = carol.spend();
    let before = w.chain.balance(carol_main);
    for o in &owned {
        let c = claim(w, &row, &root_key, o)?;
        let s = sweep(w, &row, &root_key, o, carol_main)?;
        report.found.push(("Carol", o.how));
        let (c, s) = (report.gas("agile/claim", &c), report.gas("agile/sweep", &s));
        report.say(format!("Carol claims her account: {c}; sweeps it: {s}"));
    }
    report.swept.push(("Carol", w.chain.balance(carol_main) - before));
    Ok(())
}

/// The gas of a leanPCS proof frame: the PIOP contract's run, which the chain charges as used.
pub const PCS_FRAME_GAS: u64 = 30_000;
/// The gas of the factory's deploy of a Row Z account.
pub const DEPLOY_GAS: u64 = 150_000;
/// The gas of a Row Z account's validation.
pub const VERIFY_GAS: u64 = 30_000;

/// Dave's Row Z payment, found and not yet opened.
pub struct RowZPaid {
    /// The proof system, indexed once.
    pub designations: Designations,
    /// Dave's main account.
    pub dave_main: [u8; 20],
    /// What opens his Row Z accounts.
    pub root: row_z::Root,
    /// The accounts he found.
    pub owned: Vec<Owned>,
}

impl RowZPaid {
    /// The row on this chain.
    #[must_use]
    pub fn row(&self) -> RowZ<'_> {
        RowZ { designations: &self.designations, chain_id: CHAIN_ID }
    }
}

/// Row Z up to the payment found. Alice deploys the PIOP contract through the factory, once for the
/// chain. She reads Dave's meta-address and pays under Row Z, the row he lists first, and Dave finds the
/// payment by scanning.
///
/// # Errors
///
/// The first step that failed.
pub fn row_z_paid(w: &mut World, report: &mut Report) -> Result<RowZPaid, Failure> {
    let (alice, alice_signer) = account(w, 0xa4, 10 * ETH)?;
    let (dave_main, _) = account(w, 0xd1, ETH)?;
    let wallet = Wallet::new(Zeroizing::new([0xd0; 64]));
    let dave = wallet.agile_with_row_z(&[0x01, 0x03]);
    let designations = Designations::new();

    let code = designations.system().piop_code();
    let deploy = row_z::deploy_call(&[row_z::constructor(), code.clone()].concat());
    let frames = vec![Frame::entry_point(FACTORY, 1_500_000, deploy)];
    let s = w.send_as(alice, &alice_signer, frames, (vec![], vec![]))?;
    if w.chain.code(row_z::PIOP) != code {
        return Err("the PIOP contract is not where Row Z expects it".into());
    }
    let g = report.gas("row-z/deploy-piop", &s);
    report.say(format!(
        "Alice deploys Row Z's PIOP contract ({} bytes) through EIP-7997's factory, once for the chain: {g}",
        code.len()
    ));

    let (meta, bytes) = dave.publish();
    let c = meta.row_z.ok_or("Dave lists no Row Z")?;
    let published = directory::published(&dave_main, bytes, |_| Some(meta.suites.clone())).ok_or("list")?;
    let row = RowZ { designations: &designations, chain_id: CHAIN_ID };
    let payment = Payment { viewing: &Suites, spending: &row, to: &published, key: &c, terms: &() };
    let rules = Rules::new(Changes::Pause);
    let n = pay::send(&payment, &mut (), &rules, &mut OsRandom)?.release(|| Ok::<_, Failure>(()))?;
    let s = pay_and_announce(w, (alice, &alice_signer), suites::SCHEME_ID, &n, ETH)?;
    let g = report.gas("row-z/pay", &s);
    report.say(format!("Alice pays Dave 1 ETH under Row Z, to an account with no code yet: {g}"));

    let scan = dave.scan();
    let mut owned = vec![];
    for (_, n) in w.announcements(suites::SCHEME_ID) {
        if let Some(f) = pay::scan(&Suites, &row, &scan, &c, &mut (), &n) {
            owned.push(Owned { address: address(&f.target)?, how: "Row Z", secret: Box::new(f.candidate) });
        }
    }
    let root = dave.row_z().ok_or("Dave has no Row Z root")?.clone();
    Ok(RowZPaid { designations, dave_main, root, owned })
}

/// The slots and frames of a transaction from the Row Z account of `o` that sends `value` to `to`. It
/// deploys the account first if it has no code.
///
/// # Errors
///
/// If `o` is not an account of `root`'s.
pub fn row_z_call(
    w: &World,
    row: &RowZ<'_>,
    root: &row_z::Root,
    o: &Owned,
    to: [u8; 20],
    value: u128,
) -> Result<(Vec<Slot>, Vec<Frame>), Failure> {
    let (acct, account) = row.account(root, o.secret())?;
    if account != o.address {
        return Err("not this owner's account".into());
    }
    let (key, r) = row.key(root, o.secret())?;
    let slots = vec![
        Slot::leanpcs(row_z::PIOP, &acct, &r, PCS_FRAME_GAS),
        Slot::native(&eip8141::LEANSPHINCS_VERIFIER, &key).ok_or("leanSPHINCS")?,
    ];
    let mut frames = vec![];
    if w.chain.code(account).is_empty() {
        frames.push(Frame::entry_point(FACTORY, DEPLOY_GAS, row_z::deploy_call(&row_z::initcode(&acct))));
    }
    frames.push(Frame::verify_code(VERIFY_GAS, key.to_vec()));
    frames.push(Frame::call(to, value, 30_000, vec![]));
    Ok((slots, frames))
}

/// Opens the Row Z account of `o` and moves everything out of it to `to`, in one transaction.
///
/// # Errors
///
/// What the kit or the chain refused.
pub fn open_row_z(w: &mut World, row: &RowZ<'_>, root: &row_z::Root, o: &Owned, to: [u8; 20]) -> Result<Sent, Failure> {
    let balance = w.chain.balance(o.address);
    let (slots, frames) = row_z_call(w, row, root, o, to, balance)?;
    let cost = w.call(o.address, slots, frames, vec![]).max_fee;
    let value = balance.checked_sub(cost).ok_or("too little to pay for opening the account")?;
    let (slots, frames) = row_z_call(w, row, root, o, to, value)?;
    w.send(o.address, slots, frames, (vec![], vec![]), |d| row.claim(root, o.secret(), d))
}

/// The Row Z run.
///
/// # Errors
///
/// The first step that failed.
pub fn row_z(w: &mut World, report: &mut Report) -> Result<(), Failure> {
    let paid = row_z_paid(w, report)?;
    let before = w.chain.balance(paid.dave_main);
    for o in &paid.owned {
        let s = open_row_z(w, &paid.row(), &paid.root, o, paid.dave_main)?;
        report.found.push(("Dave", o.how));
        let code = w.chain.code(o.address);
        let runtime = code.get(..code.len().saturating_sub(66)).unwrap_or_default().to_vec();
        report.code.push(("Row Z account, without its 66 bytes of immutables", runtime));
        let g = report.gas("row-z/open", &s);
        let frames: Vec<String> = s.receipt.frames.iter().map(|f| f.gas.to_string()).collect();
        report.say(format!(
            "Dave opens his account with a proof that designates its key, deploys it and sweeps it: {g}; frames {}",
            frames.join(" ")
        ));
    }
    report.swept.push(("Dave", w.chain.balance(paid.dave_main) - before));
    Ok(())
}

/// The three runs on one chain.
///
/// # Errors
///
/// The first step that failed.
pub fn run() -> Result<Report, Failure> {
    run_as(Form::Inline)
}

/// [`run`], with transactions carried as `form` says.
///
/// # Errors
///
/// The first step that failed.
pub fn run_as(form: Form) -> Result<Report, Failure> {
    let mut w = World::with_form(form);
    let mut report = Report::default();
    erc8441(&mut w, &mut report)?;
    agile(&mut w, &mut report)?;
    row_z(&mut w, &mut report)?;
    for (name, at) in [
        ("ERC-5564 announcer", ANNOUNCER),
        ("ERC-6538 registry", REGISTRY),
        ("EIP-7997 factory", FACTORY),
        ("Row Z PIOP", row_z::PIOP),
    ] {
        report.code.push((name, w.chain.code(at)));
    }
    Ok(report)
}
