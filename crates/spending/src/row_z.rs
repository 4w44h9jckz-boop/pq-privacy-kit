//! Row Z (`0xf4`): an account that a zero-knowledge proof opens. No key of the receiver's is on chain.
//!
//! The receiver publishes `C = keccak256(label("pqsap/spend/zk-c/v1") ‖ msk)`. A payment's secret `ss`
//! gives `acct_commit = keccak256(label("pqsap/spend/zk-acct/v1") ‖ C ‖ ss)`, as the vendored Row Z
//! defines it. The sender pays the address of an account contract that holds `acct_commit`:
//!
//! ```text
//! initcode = constructor ‖ runtime ‖ 0x20 0x40 ‖ PIOP ‖ 0^12 ‖ acct_commit
//! address  = keccak256(0xff ‖ FACTORY ‖ 0^32 ‖ keccak256(initcode))[12:]      (EIP-7997, salt 0)
//! ```
//!
//! The account's code is in `contracts/build/RowZAccount.json`, assembled from its listing. In a `VERIFY`
//! frame whose data is a 40-byte leanSPHINCS key `K`, the code approves execution and payment if the
//! transaction proves two claims:
//!
//! - under leanPCS, through the PIOP contract at [`PIOP`]: the prover knows `msk` and `ss` behind
//!   `acct_commit`. The proof is bound to the [`designation`]
//!   `R = keccak256(label("pqkit/row-z/key/v1") ‖ chain id ‖ account ‖ K)`;
//! - under leanSPHINCS: `K`'s signature of the signature hash.
//!
//! So the proof designates `K` for one account on one chain, and `K` signs each transaction. `msk`,
//! `ss` and `C` never appear on chain. The sender and a scanner both know `C` and `ss`, but neither
//! can make the proof. `K` comes from the owner's post-quantum master and `ss` ([`DesignatedKey`]).
//! Every transaction needs both proofs. The first one also deploys the account through the factory
//! ([`initcode`]).
//!
//! **Where this departs from the drafts.**
//!
//! - The vendored Row Z proves a claim digest that holds the transaction's signature hash. It installs
//!   the key at a codeless address, in EIP-26508's form. EIP-8141's draft has no codeless accounts.
//! - Code cannot read the signature hash: `TXPARAM` does not return it. So an account cannot ask
//!   for a proof bound to the hash. Nor can leanPCS's v5z statement carry the 40-byte hash, since
//!   its public values are two 32-byte words.
//! - The account therefore takes the draft's other route: a candidate key from the `VERIFY`
//!   frame's data, which the signature hash covers.
//! - A form with no second key would need a leanPCS statement that takes the signature hash as its
//!   message.
use crate::{
    LeanSphincs, Pqsap, Tweak,
    eip8141::{LEANPCS_VERIFIER, LEANSPHINCS_VERIFIER},
};
use pqkit_interfaces::{
    Bytes32, Error, Family, Secret, TxDigest,
    carrier::Authorization,
    proof::{ProofSystem, Statement, ZeroKnowledge, prove_private},
    spending::{Account, Spending},
    viewing::Note,
};
use pqkit_leanpcs::{
    circuit::{self, Builder, bits, constant, zeros},
    prover::{CLAIM_BYTES, split},
};
use pqsa_spending::{pq::PqScheme, row_m, wallet::PqMaster};
use sha3::{Digest, Keccak256};
use zeroize::Zeroizing;

/// The row's id in a meta-address.
pub const ROW: u8 = pqsa_spending::SPEND_ID_ROW_Z;

/// EIP-7997's deterministic `CREATE2` factory, which deploys both the accounts and the PIOP contract.
pub const FACTORY: [u8; 20] = [
    0x4e, 0x59, 0xb4, 0x48, 0x47, 0xb3, 0x79, 0x57, 0x85, 0x88, 0x92, 0x0c, 0xa7, 0x8f, 0xbf, 0x26, 0xc0, 0xb4, 0x95,
    0x6c,
];

/// The PIOP contract that checks this row's proofs. The factory deploys it with salt 0 from
/// [`constructor`] followed by its code (`Designations::new().system().piop_code()`). A test builds the
/// circuit and checks that address.
pub const PIOP: [u8; 20] = [
    0xb2, 0xbe, 0x8e, 0x5f, 0xf9, 0x50, 0xa0, 0x07, 0xae, 0x68, 0x9d, 0x00, 0x09, 0x66, 0x41, 0xb7, 0xc9, 0xfd, 0x26,
    0x26,
];

const fn label32(text: &[u8]) -> Bytes32 {
    let mut out = [0; 32];
    let mut i = 0;
    while i < text.len() {
        out[i] = text[i];
        i += 1;
    }
    out
}

const DS_C: Bytes32 = label32(b"pqsap/spend/zk-c/v1");
const DS_ACCT: Bytes32 = label32(b"pqsap/spend/zk-acct/v1");
/// The label of a designation, as the account's code holds it.
pub const DS_KEY: Bytes32 = label32(b"pqkit/row-z/key/v1");

fn keccak(parts: &[&[u8]]) -> Bytes32 {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// `C`, the receiver's key for this row.
#[must_use]
pub fn commitment(msk: &Bytes32) -> Bytes32 {
    keccak(&[&DS_C, msk])
}

/// `acct_commit` of the payment with secret `ss` to `C`, by the vendored code.
#[must_use]
pub fn acct_commit(c: &Bytes32, ss: &Bytes32) -> Bytes32 {
    pqsa_spending::row_z::acct_commit(c, ss)
}

const ACCOUNT_BUILD: &str = include_str!("../../../contracts/build/RowZAccount.json");

fn field(name: &str) -> Vec<u8> {
    let key = format!("\"{name}\": \"0x");
    let at = ACCOUNT_BUILD.find(&key).expect("a build file") + key.len();
    let end = at + ACCOUNT_BUILD[at..].find('"').expect("a string");
    hex::decode(&ACCOUNT_BUILD[at..end]).expect("hex")
}

/// Code that returns the rest of its initcode after its own 12 bytes, as `contracts/build/RowZAccount.json`
/// records it (`tools/contracts.py` assembles it from its listing).
#[must_use]
pub fn constructor() -> Vec<u8> {
    field("constructor")
}

/// The account's code, before its 66 bytes of [`immutables`].
#[must_use]
pub fn runtime() -> Vec<u8> {
    field("runtime")
}

/// What the account's code reads from its end: the leanPCS claim's lengths, the PIOP's key and
/// `acct_commit`.
#[must_use]
pub fn immutables(acct_commit: &Bytes32) -> Vec<u8> {
    [&[0x20, 0x40][..], &PIOP, &[0; 12], acct_commit].concat()
}

/// The initcode that the factory deploys for `acct_commit`.
#[must_use]
pub fn initcode(acct_commit: &Bytes32) -> Vec<u8> {
    [constructor(), runtime(), immutables(acct_commit)].concat()
}

/// Where the factory deploys `initcode` with salt 0.
#[must_use]
pub fn create2(initcode: &[u8]) -> [u8; 20] {
    let h = keccak(&[&[0xff], &FACTORY, &[0; 32], &Keccak256::digest(initcode)]);
    h[12..].try_into().expect("20 bytes")
}

/// The account of `acct_commit`.
#[must_use]
pub fn address(acct_commit: &Bytes32) -> [u8; 20] {
    create2(&initcode(acct_commit))
}

/// The factory's calldata for `initcode`: salt 0, then the code.
#[must_use]
pub fn deploy_call(initcode: &[u8]) -> Vec<u8> {
    [&[0; 32][..], initcode].concat()
}

/// `R`, what a proof designating `key` for `account` on chain `chain_id` is bound to, as the account's
/// code computes it: `keccak256(label("pqkit/row-z/key/v1") ‖ chain id ‖ account ‖ key)`, the chain id
/// and the account as words.
#[must_use]
pub fn designation(chain_id: u64, account: &[u8; 20], key: &[u8; 40]) -> Bytes32 {
    let mut chain = [0; 32];
    chain[24..].copy_from_slice(&chain_id.to_be_bytes());
    let mut at = [0; 32];
    at[12..].copy_from_slice(account);
    keccak(&[&DS_KEY, &chain, &at, key])
}

/// The circuit's groups of free inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The designation `R`.
    Bound,
    /// `msk`.
    Msk,
    /// The payment's secret.
    Ss,
    /// A value that only a planted fault reads.
    Loose,
}

/// One wrong constraint, planted to show that the tests catch it.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// `C` is a free value, not the hash of `msk`.
    CommitmentFree,
    /// `acct_commit` leaves out `ss`.
    WithoutSs,
}

/// Every fault.
#[doc(hidden)]
pub const FAULTS: [Fault; 2] = [Fault::CommitmentFree, Fault::WithoutSs];

/// The circuit, with a fault planted if `fault` names one. Its public words are `acct_commit` and the
/// designation, which it takes as 256 free bits.
#[must_use]
pub fn circuit(fault: Option<Fault>) -> circuit::Built<Field> {
    let is = |f: Fault| fault == Some(f);
    let mut c = Builder::new();
    let bound = c.input(Field::Bound, 256);
    let msk = c.input(Field::Msk, 256);
    let ss = c.input(Field::Ss, 256);
    let commitment =
        if is(Fault::CommitmentFree) { c.input(Field::Loose, 256) } else { c.keccak(&[&constant(&DS_C), &msk]) };
    let ss = if is(Fault::WithoutSs) { zeros(256) } else { ss };
    let acct = c.keccak(&[&constant(&DS_ACCT), &commitment, &ss]);
    c.finish(acct, bound)
}

/// The circuit's free inputs. A fault's loose value is `loose`, or nothing.
#[must_use]
pub fn inputs(
    built: &circuit::Built<Field>,
    msk: &Bytes32,
    ss: &Bytes32,
    bound: &Bytes32,
    loose: &[bool],
) -> Vec<bool> {
    built.inputs(|f| match f {
        Field::Bound => bits(bound),
        Field::Msk => bits(msk),
        Field::Ss => bits(ss),
        Field::Loose => loose.to_vec(),
    })
}

/// The relation: `acct_commit` is the hash of `C`, the hash of `msk`, and `ss`.
#[derive(Debug, Clone, Copy)]
pub struct Opens;

impl Statement for Opens {
    /// `acct_commit`.
    type Public = Bytes32;
    /// `msk` and `ss`.
    type Witness = (Bytes32, Bytes32);
    fn holds(acct: &Bytes32, (msk, ss): &(Bytes32, Bytes32)) -> bool {
        acct_commit(&commitment(msk), ss) == *acct
    }
}

/// The circuit, indexed for leanPCS, and the PIOP contract its proofs are for.
pub type LeanPcs = pqkit_leanpcs::prover::LeanPcs<Field>;

/// Proofs of [`Opens`] on leanPCS (v5z), as leanPCS proof frames for the PIOP contract at [`PIOP`]. A proof
/// is bound to the first 32 bytes of its digest, which a wallet sets to the designation:
/// `TxDigest::from(designation(..))`.
pub struct Designations {
    system: LeanPcs,
}

impl Default for Designations {
    fn default() -> Self {
        Self::new()
    }
}

impl Designations {
    /// Builds and indexes the circuit.
    #[must_use]
    pub fn new() -> Self {
        Self { system: LeanPcs::new(circuit(None), PIOP) }
    }

    /// The circuit and its contract.
    #[must_use]
    pub fn system(&self) -> &LeanPcs {
        &self.system
    }
}

impl ProofSystem<Opens> for Designations {
    const NAME: &'static str = "leanPCS v5z (membership-v5d), pqkit Row Z v1";

    fn prove(&self, acct: &Bytes32, (msk, ss): &(Bytes32, Bytes32), bound: &TxDigest) -> Result<Vec<u8>, Error> {
        if !Opens::holds(acct, &(*msk, *ss)) {
            return Err(Error::Unsatisfied);
        }
        let inputs = Zeroizing::new(inputs(self.system.built(), msk, ss, &bound.word(), &[]));
        self.system.prove(&inputs, acct, &bound.word())
    }

    fn verify(&self, acct: &Bytes32, bound: &TxDigest, proof: &[u8]) -> bool {
        self.system.verify(acct, &bound.word(), proof)
    }
}

/// leanPCS's v5z is zero knowledge to about `Q · 2^-119` for `Q` calls to its hash. The source is
/// leanPCS, `docs/membership/V5Z160.md` §5, which says the figure is asserted, not proved, and is checked
/// in code (`crates/membership/quotient/tests/v5z_hiding.rs`).
impl ZeroKnowledge for Designations {}

/// The leanSPHINCS key that a proof designates for one account. It is leanSPHINCS under a label of its
/// own, so it is unrelated to Row M's key for the same secret.
#[derive(Debug, Clone, Copy, Default)]
pub struct DesignatedKey;

impl PqScheme for DesignatedKey {
    const LABEL: &'static [u8] = b"pqkit/row-z/leanSPHINCS/v1";
    const SEED_BYTES: usize = LeanSphincs::SEED_BYTES;
    type SigningKey = <LeanSphincs as PqScheme>::SigningKey;

    fn keygen(seed: &[u8]) -> Self::SigningKey {
        LeanSphincs::keygen(seed)
    }
    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        LeanSphincs::public_key(sk)
    }
    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
        LeanSphincs::sign(sk, msg)
    }
    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        LeanSphincs::verify(pk, msg, sig)
    }
}

/// What opens a receiver's Row Z accounts. Never delegated.
#[derive(Clone)]
pub struct Root {
    /// `msk`.
    pub msk: Zeroizing<Bytes32>,
    /// The root of the designated keys.
    pub pq: PqMaster,
}

impl Root {
    /// `C`, which the receiver publishes.
    #[must_use]
    pub fn commitment(&self) -> Bytes32 {
        commitment(&self.msk)
    }
}

/// Row Z on one chain, proving with `designations`.
#[derive(Clone, Copy)]
pub struct RowZ<'a> {
    /// The proof system.
    pub designations: &'a Designations,
    /// The chain the designations are for.
    pub chain_id: u64,
}

const FAMILY: Family = Pqsap::FAMILY;

impl RowZ<'_> {
    /// The account's `acct_commit` and address.
    ///
    /// # Errors
    ///
    /// [`Error::WrongFamily`].
    pub fn account(&self, root: &Root, s: &Secret) -> Result<(Bytes32, [u8; 20]), Error> {
        let acct = acct_commit(&root.commitment(), s.expose(FAMILY)?);
        Ok((acct, address(&acct)))
    }

    /// The key `K` that the owner designates for the account, its public half, and `R`.
    fn designated(
        &self,
        root: &Root,
        s: &Secret,
    ) -> Result<(<DesignatedKey as PqScheme>::SigningKey, [u8; 40], Bytes32), Error> {
        let (_, account) = self.account(root, s)?;
        let sk = DesignatedKey::keygen(&row_m::account_seed::<DesignatedKey>(&root.pq, s.expose(FAMILY)?));
        let key: [u8; 40] = DesignatedKey::public_key(&sk).try_into().map_err(|_| Error::Malformed)?;
        let r = designation(self.chain_id, &account, &key);
        Ok((sk, key, r))
    }

    /// `K`, which a transaction from the account carries as its `VERIFY` frame's data, and `R`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongFamily`].
    pub fn key(&self, root: &Root, s: &Secret) -> Result<([u8; 40], Bytes32), Error> {
        self.designated(root, s).map(|(_, k, r)| (k, r))
    }

    /// The proof that designates `K` for the account, as the leanPCS frame's authorization. It is bound to
    /// `R`, not to a transaction, so a wallet can prove it once and send it with every transaction from
    /// the account. Anyone who has seen it can send it too, but only with `K`'s signature.
    ///
    /// # Errors
    ///
    /// [`Error::WrongFamily`], or [`Error::Unsatisfied`] if `root` does not open the account.
    pub fn designate(&self, root: &Root, s: &Secret) -> Result<Authorization, Error> {
        let (acct, _) = self.account(root, s)?;
        let (_, _, r) = self.designated(root, s)?;
        let bound = TxDigest::from(r);
        let witness = Zeroizing::new([*root.msk, *s.expose(FAMILY)?]);
        let proof = prove_private(self.designations, &acct, &(witness[0], witness[1]), &bound)?;
        let (frame, file) = split(&proof).ok_or(Error::Malformed)?;
        Ok(Authorization {
            verifier: LEANPCS_VERIFIER.to_vec(),
            public: [&PIOP[..], &[0; 12], &acct, &r].concat(),
            tx: bound,
            data: [&frame[CLAIM_BYTES..], file].concat(),
        })
    }

    /// `K`'s signature of `tx`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongFamily`].
    pub fn sign(&self, root: &Root, s: &Secret, tx: &TxDigest) -> Result<Authorization, Error> {
        let (sk, key, _) = self.designated(root, s)?;
        Ok(Authorization {
            verifier: LEANSPHINCS_VERIFIER.to_vec(),
            public: key.to_vec(),
            tx: *tx,
            data: DesignatedKey::sign(&sk, &tx.0),
        })
    }
}

impl Spending for RowZ<'_> {
    const FAMILY: Family = FAMILY;
    const ROW: u8 = ROW;
    /// `C`.
    type Key = Bytes32;
    type Terms = ();
    fn target(&self, c: &Bytes32, s: &Secret, (): &()) -> Result<Vec<u8>, Error> {
        Ok(address(&acct_commit(c, s.expose(FAMILY)?)).to_vec())
    }
    /// The address as the chain shows it.
    fn bind(&self, _: &Bytes32, s: &Secret, shown: &[u8]) -> Result<Vec<u8>, Error> {
        s.expose(FAMILY).map(|_| shown.to_vec())
    }
    fn write_terms(&self, (): &()) -> Vec<u8> {
        vec![]
    }
    /// A payment to an account counts whatever its note says.
    fn read_terms(&self, _: &Note) -> Option<()> {
        Some(())
    }
}

impl Account for RowZ<'_> {
    type Root = Root;
    /// Nothing. The first transaction deploys the account's code ([`initcode`]), and every transaction
    /// is authorized alike.
    fn installs(&self, _: &Root, s: &Secret) -> Result<Option<Vec<u8>>, Error> {
        s.expose(FAMILY).map(|_| None)
    }
    fn claim(&self, root: &Root, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        self.spend(root, s, tx)
    }
    /// [`RowZ::designate`], then [`RowZ::sign`].
    fn spend(&self, root: &Root, s: &Secret, tx: &TxDigest) -> Result<Vec<Authorization>, Error> {
        Ok(vec![self.designate(root, s)?, self.sign(root, s, tx)?])
    }
}
