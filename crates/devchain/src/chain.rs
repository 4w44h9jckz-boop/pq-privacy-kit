//! The chain: accounts, frame transactions run by the draft's rules, logs and blobs.
use crate::{
    blob, contracts,
    evm::{self, Block, Call, Frames, Run},
    tx::{
        APPROVE_EXECUTION, APPROVE_PAYMENT, APPROVE_SCOPE_MASK, ATOMIC_BATCH_FLAG, Address, COLD_ACCOUNT_ACCESS,
        DEFAULT_ACCOUNT, ENTRY_POINT, FrameTx, LEANPCS_SCHEME, LEANPCS_VERIFIER, LEANSPHINCS_VERIFIER, Mode,
        PCS_VK_HASH, SECP256K1_VERIFIER, STRIPPABLE, address_key, claim_length, proof_start, resolve_claim,
    },
    verifiers,
};
use revm::{
    database::{CacheDB, EmptyDB},
    primitives::U256,
    state::{AccountInfo, Bytecode},
};
use sha3::{Digest, Keccak256};
use std::{collections::HashMap, sync::Arc};

/// A protocol verifier: its gas, and its check of `claim ‖ proof`. It may run contract code in the
/// pure context through [`Chain::pure_call`].
pub type Native = Arc<dyn Fn(&Chain, &[u8]) -> bool + Send + Sync>;

/// The block's proof of leanPCS statements: the statement that one sidecar file proves, if it does. It
/// stands for the PCS circuit that EIP-8288's aggregation proves; the chain does not know the PCS.
pub type Pcs = Arc<dyn Fn(&[u8]) -> Option<[u8; 40]> + Send + Sync>;

/// Why a transaction is not included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

/// A log, with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    /// The block.
    pub block: u64,
    /// The transaction's hash.
    pub tx: [u8; 32],
    /// The frame.
    pub frame: usize,
    /// The contract that emitted it.
    pub address: Address,
    /// Its topics.
    pub topics: Vec<[u8; 32]>,
    /// Its data.
    pub data: Vec<u8>,
}

/// A block's transactions, their receipts, and what its aggregate proved for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReceipt {
    /// The block.
    pub number: u64,
    /// Each transaction's receipt, in order.
    pub receipts: Vec<Receipt>,
    /// Each transaction's length as the block holds it, its stripped proofs elided.
    pub bytes: Vec<usize>,
    /// The dependency records, sorted, each once.
    pub dependencies: Vec<Vec<u8>>,
    /// Their digest, for the block's header: Keccak-256 of the records in order. EIP-8288 leaves its
    /// `DEPS_HASH` open.
    pub dependencies_hash: [u8; 32],
}

/// What a sender hands to whoever builds a block: the transaction as the block will hold it, and a proof
/// for each of its dependencies. This is the content of EIP-8288's wrapper in its mode `0`, one proof per
/// dependency, and nothing else of the wrapper: `rlp([tx, [[record, proof], ...]])`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrapper {
    /// The transaction.
    pub tx: FrameTx,
    /// Each dependency record with its proof: a stripped proof's bytes, or a statement's file.
    pub proofs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Wrapper {
    /// Reads a wrapper. [`None`] if the bytes are not one.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        use crate::rlp::Item;
        let Item::List(top) = crate::rlp::decode(b)? else { return None };
        let [Item::Bytes(tx), Item::List(proofs)] = top.as_slice() else { return None };
        let proofs = proofs
            .iter()
            .map(|p| match p {
                Item::List(pair) => match pair.as_slice() {
                    [Item::Bytes(r), Item::Bytes(p)] => Some((r.clone(), p.clone())),
                    _ => None,
                },
                Item::Bytes(_) => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self { tx: FrameTx::decode(tx)?, proofs })
    }
}

/// A frame's receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameReceipt {
    /// 0 failed, 1 succeeded, 2 skipped with its atomic batch.
    pub status: u8,
    /// Execution gas used.
    pub gas: u64,
    /// What a failed call returned.
    pub revert: Vec<u8>,
}

/// An included transaction's receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The transaction's hash.
    pub hash: [u8; 32],
    /// The block.
    pub block: u64,
    /// Who paid.
    pub payer: Address,
    /// Each frame.
    pub frames: Vec<FrameReceipt>,
    /// The gas the payer paid for.
    pub gas_used: u64,
    /// What the payer paid, in wei.
    pub fee: u128,
    /// The logs.
    pub logs: Vec<Logged>,
}

#[derive(Clone, Default)]
struct State {
    db: CacheDB<EmptyDB>,
    /// Keyed accounts: the verifier and key the default code holds for them at `KEY_SLOT`.
    keys: HashMap<Address, (Address, Vec<u8>)>,
}

impl State {
    fn account(&mut self, a: Address) -> &mut AccountInfo {
        let a = a.into();
        if !self.db.cache.accounts.contains_key(&a) {
            self.db.insert_account_info(a, AccountInfo::default());
        }
        &mut self.db.cache.accounts.get_mut(&a).expect("inserted").info
    }

    fn balance(&self, a: Address) -> u128 {
        self.db.cache.accounts.get(&revm::primitives::Address::from(a)).map_or(0, |x| x.info.balance.to::<u128>())
    }

    fn has_code(&self, a: Address) -> bool {
        self.db
            .cache
            .accounts
            .get(&revm::primitives::Address::from(a))
            .and_then(|x| x.info.code.as_ref())
            .is_some_and(|c| !c.is_empty())
    }
}

/// A local chain with frame transactions.
#[derive(Clone)]
pub struct Chain {
    /// `CHAINID`.
    pub chain_id: u64,
    /// The base fee per gas, in wei.
    pub base_fee: u128,
    /// The blob base fee per blob gas, in wei.
    pub blob_base_fee: u128,
    state: State,
    block: u64,
    logs: Vec<Logged>,
    blobs: HashMap<[u8; 32], (u64, Vec<u8>)>,
    verifiers: Vec<(Address, u64, Native)>,
    pcs: Option<Pcs>,
}

impl Chain {
    /// A chain with the draft's two protocol verifiers and EIP-7997's factory, a base fee of 1 gwei and a
    /// blob base fee of 1 wei.
    #[must_use]
    pub fn new(chain_id: u64) -> Self {
        let mut c = Self {
            chain_id,
            base_fee: 1_000_000_000,
            blob_base_fee: 1,
            state: State::default(),
            block: 1,
            logs: vec![],
            blobs: HashMap::new(),
            verifiers: vec![],
            pcs: None,
        };
        c.add_verifier(SECP256K1_VERIFIER, 3_000, Arc::new(|_, i| verifiers::secp256k1(i)));
        c.add_verifier(LEANSPHINCS_VERIFIER, 23_500, Arc::new(|_, i| verifiers::leansphincs(i)));
        c.install(contracts::FACTORY, &hex::decode(contracts::FACTORY_CODE).expect("hex"));
        c.state.account(contracts::FACTORY).nonce = 1;
        c
    }

    /// Turns on `LEANPCS_VERIFIER`, with `pcs` as the block's proof of statements.
    pub fn set_pcs(&mut self, pcs: Pcs) {
        self.pcs = Some(pcs);
    }

    /// Adds a protocol verifier at `address`, as another EIP would.
    pub fn add_verifier(&mut self, address: Address, gas: u64, verify: Native) {
        self.verifiers.push((address, gas, verify));
    }

    fn block_env(&self) -> Block {
        Block { number: self.block, timestamp: 1_700_000_000 + 12 * self.block, chain_id: self.chain_id }
    }

    /// The current block number: the next transaction's.
    #[must_use]
    pub fn block(&self) -> u64 {
        self.block
    }

    /// Moves on by `n` empty blocks.
    pub fn advance(&mut self, n: u64) {
        self.block += n;
    }

    /// Gives `a` `wei` out of nowhere.
    pub fn fund(&mut self, a: Address, wei: u128) {
        let info = self.state.account(a);
        info.balance += U256::from(wei);
    }

    /// `a`'s balance.
    #[must_use]
    pub fn balance(&self, a: Address) -> u128 {
        self.state.balance(a)
    }

    /// `a`'s nonce.
    #[must_use]
    pub fn nonce(&self, a: Address) -> u64 {
        self.state.db.cache.accounts.get(&revm::primitives::Address::from(a)).map_or(0, |x| x.info.nonce)
    }

    /// `a`'s code: a keyed account's is the indicator `0xef0101 ‖ DEFAULT_ACCOUNT`.
    #[must_use]
    pub fn code(&self, a: Address) -> Vec<u8> {
        if self.state.keys.contains_key(&a) {
            return [&[0xef, 0x01, 0x01][..], &DEFAULT_ACCOUNT].concat();
        }
        let info = self.state.db.cache.accounts.get(&revm::primitives::Address::from(a));
        info.and_then(|x| x.info.code.as_ref()).map_or_else(Vec::new, |c| c.original_byte_slice().to_vec())
    }

    /// The key the default code authenticates `a` with: `(verifier, key)`.
    #[must_use]
    pub fn account_key(&self, a: Address) -> (Address, Vec<u8>) {
        self.state.keys.get(&a).cloned().unwrap_or((SECP256K1_VERIFIER, address_key(&a).to_vec()))
    }

    /// Puts `code` at `a`, as genesis would.
    pub fn install(&mut self, a: Address, code: &[u8]) {
        let info = self.state.account(a);
        info.code = Some(Bytecode::new_raw(code.to_vec().into()));
        info.code_hash = info.code.as_ref().expect("set").hash_slow();
    }

    /// Deploys `init_code` from a genesis account, outside any frame transaction.
    ///
    /// # Panics
    ///
    /// If the creation fails.
    pub fn deploy(&mut self, init_code: &[u8]) -> Address {
        let deployer = [0xde; 20];
        let block = self.block_env();
        let nonce = self.nonce(deployer);
        let c = evm::call(&mut self.state.db, block, deployer, None, 0, init_code, 30_000_000, Run::Plain);
        assert!(c.ok, "deployment failed: {}", hex(&c.output));
        self.state.account(deployer).nonce = nonce + 1;
        c.created.expect("an address")
    }

    /// A call that changes nothing, as `eth_call`.
    #[must_use]
    pub fn view(&self, to: Address, data: &[u8]) -> Call {
        let mut db = self.state.db.clone();
        evm::call(&mut db, self.block_env(), [0xca; 20], Some(to), 0, data, 30_000_000, Run::Plain)
    }

    /// Runs `to`'s code on `input` in the pure context, changing nothing.
    #[must_use]
    pub fn pure_call(&self, to: Address, input: &[u8], gas: u64) -> Call {
        let mut db = self.state.db.clone();
        evm::call(&mut db, self.block_env(), ENTRY_POINT, Some(to), 0, input, gas, Run::Pure)
    }

    /// Every log so far.
    #[must_use]
    pub fn logs(&self) -> &[Logged] {
        &self.logs
    }

    /// A blob by its versioned hash, while it is served.
    #[must_use]
    pub fn blob(&self, versioned_hash: &[u8; 32]) -> Option<&[u8]> {
        let (block, b) = self.blobs.get(versioned_hash)?;
        (self.block <= block + blob::SERVED_BLOCKS).then_some(b.as_slice())
    }

    /// Includes the transaction encoded as `bytes`, as a node takes it from the network.
    ///
    /// # Errors
    ///
    /// [`Invalid`] if the bytes are not a frame transaction, or as [`Self::submit_with_blobs`].
    pub fn submit_raw(&mut self, bytes: &[u8], blobs: &[Vec<u8>]) -> Result<Receipt, Invalid> {
        self.submit_raw_with(bytes, blobs, &[])
    }

    /// [`Self::submit_raw`], with the statement files that prove its leanPCS statements, as the
    /// sender's EIP-8288 wrapper brings them.
    ///
    /// # Errors
    ///
    /// As [`Self::submit_with`].
    pub fn submit_raw_with(&mut self, bytes: &[u8], blobs: &[Vec<u8>], files: &[Vec<u8>]) -> Result<Receipt, Invalid> {
        let tx = FrameTx::decode(bytes).ok_or(Invalid("encoding"))?;
        self.submit_with(&tx, blobs, files)
    }

    /// Includes `tx` in a block of its own, or says why it is invalid and changes nothing.
    ///
    /// # Errors
    ///
    /// [`Invalid`] with the rule it breaks.
    pub fn submit(&mut self, tx: &FrameTx) -> Result<Receipt, Invalid> {
        self.submit_with_blobs(tx, &[])
    }

    /// Includes `tx` with its blobs, in the order of its versioned hashes.
    ///
    /// # Errors
    ///
    /// [`Invalid`] with the rule it breaks.
    pub fn submit_with_blobs(&mut self, tx: &FrameTx, blobs: &[Vec<u8>]) -> Result<Receipt, Invalid> {
        self.submit_with(tx, blobs, &[])
    }

    /// Includes `tx` with its blobs and the statement files of its leanPCS proof frames. A statement that
    /// no file proves keeps the transaction out, as a block with a false statement is invalid.
    ///
    /// # Errors
    ///
    /// [`Invalid`] with the rule it breaks.
    pub fn submit_with(&mut self, tx: &FrameTx, blobs: &[Vec<u8>], files: &[Vec<u8>]) -> Result<Receipt, Invalid> {
        tx.check().map_err(Invalid)?;
        let statements = tx.statements();
        if !statements.is_empty() {
            let pcs = self.pcs.as_ref().ok_or(Invalid("no leanPCS verifier on this chain"))?;
            let proven: Vec<[u8; 40]> = files.iter().filter_map(|f| pcs(f)).collect();
            if statements.iter().any(|s| !proven.contains(s)) {
                return Err(Invalid("a statement is not proven"));
            }
        }
        let receipt = self.apply(tx, blobs)?;
        self.block += 1;
        Ok(receipt)
    }

    /// Includes a block of the transactions that `wrappers` bring, each with its blobs, in order. The
    /// block's aggregate is every proof the wrappers carry: each is checked once, and together they must
    /// prove the block's dependencies and nothing else, as EIP-8288's union check asks. The block holds
    /// each transaction with its stripped proofs elided, so the aggregate stands in for them. If any
    /// transaction is invalid, so is the block, and nothing changes.
    ///
    /// # Errors
    ///
    /// [`Invalid`] with the rule a wrapper, the aggregate or a transaction breaks.
    pub fn include(&mut self, wrappers: &[(&[u8], &[Vec<u8>])]) -> Result<BlockReceipt, Invalid> {
        let wrapped = wrappers
            .iter()
            .map(|(w, _)| Wrapper::decode(w).ok_or(Invalid("encoding")))
            .collect::<Result<Vec<_>, _>>()?;
        let mut needed = Vec::new();
        for w in &wrapped {
            w.tx.check_stripped().map_err(Invalid)?;
            needed.extend(w.tx.dependencies(&w.tx.sig_hash_40().ok_or(Invalid("claim"))?));
        }
        let mut proven = Vec::new();
        for (record, proof) in wrapped.iter().flat_map(|w| &w.proofs) {
            if !self.proves(record, proof) {
                return Err(Invalid("a dependency's proof does not verify"));
            }
            proven.push(record.clone());
        }
        needed.sort();
        needed.dedup();
        proven.sort();
        proven.dedup();
        if needed.iter().any(|r| proven.binary_search(r).is_err()) {
            return Err(Invalid("a dependency is not proven"));
        }
        if proven.len() != needed.len() {
            return Err(Invalid("the aggregate proves what no transaction depends on"));
        }
        let before = (self.state.clone(), self.logs.len(), self.blobs.clone());
        let mut receipts = Vec::with_capacity(wrapped.len());
        for (w, (_, blobs)) in wrapped.iter().zip(wrappers) {
            match self.apply(&w.tx, blobs) {
                Ok(r) => receipts.push(r),
                Err(e) => {
                    (self.state, self.blobs) = (before.0, before.2);
                    self.logs.truncate(before.1);
                    return Err(e);
                }
            }
        }
        let dependencies_hash = Keccak256::digest(needed.concat()).into();
        let bytes = wrapped.iter().map(|w| w.tx.encode().len()).collect();
        let block = BlockReceipt { number: self.block, receipts, bytes, dependencies: needed, dependencies_hash };
        self.block += 1;
        Ok(block)
    }

    /// Whether `proof` proves the dependency `record`: a statement file its statement, or a stripped proof
    /// its claim, at the length the record gives, by the claim's verifier.
    fn proves(&self, record: &[u8], proof: &[u8]) -> bool {
        let (scheme, rest) = record.split_at(32.min(record.len()));
        let mut leanpcs = [0; 32];
        leanpcs[31] = LEANPCS_SCHEME;
        if scheme == leanpcs {
            let Some(pcs) = self.pcs.as_ref() else { return false };
            return rest.len() == 72 && rest[40..] == PCS_VK_HASH && pcs(proof).is_some_and(|s| s[..] == rest[..40]);
        }
        let Some((claim, length)) = rest.split_last_chunk::<4>() else { return false };
        let Ok(verifier) = Address::try_from(&scheme[12..]) else { return false };
        let native = self.native(&verifier);
        scheme[..12] == [0; 12]
            && STRIPPABLE.contains(&verifier)
            && claim_length(claim) == Some(claim.len())
            && u32::from_be_bytes(*length) as usize == proof.len()
            && native.is_some_and(|(_, _, verify)| verify(self, &[claim, proof].concat()))
    }

    /// Runs `tx` in the current block, after its dependencies were proven.
    fn apply(&mut self, tx: &FrameTx, blobs: &[Vec<u8>]) -> Result<Receipt, Invalid> {
        if tx.chain_id != self.chain_id {
            return Err(Invalid("chain id"));
        }
        if tx.nonce != self.nonce(tx.sender) {
            return Err(Invalid("nonce"));
        }
        if blobs.len() != tx.blob_hashes.len() {
            return Err(Invalid("blob count"));
        }
        for (b, h) in blobs.iter().zip(&tx.blob_hashes) {
            if blob::commitment(b).map(|c| blob::versioned_hash(&c)) != Some(*h) {
                return Err(Invalid("blob does not match its versioned hash"));
            }
        }
        let h = tx.sig_hash_40().ok_or(Invalid("claim"))?;
        let max_gas = u128::from(tx.max_gas());
        let blob_fee = tx.blob_hashes.len() as u128 * 131_072 * self.blob_base_fee;
        let required = max_gas * self.base_fee + blob_fee;
        if tx.max_fee < required {
            return Err(Invalid("max fee below the base fees"));
        }
        let tip = (tx.max_priority_fee_per_gas * max_gas).min(tx.max_fee - required);
        let max_cost = required + tip;

        let before = self.state.clone();
        let frames = Frames { tx: tx.clone(), sig_hash_40: h, claims: tx.claims(&h), index: 0, approvals: vec![] };
        let (run, _) = evm::with_frames(frames, || self.run(tx, &h, max_cost));
        let (receipts, payer, logs) = match run {
            Ok(r) => r,
            Err(e) => {
                self.state = before;
                return Err(e);
            }
        };
        let hash = tx.hash().expect("hashed above");
        let executed: u64 = receipts.iter().map(|r| r.gas).sum();
        let gas_used = (tx.intrinsic_gas() + executed).max(tx.floor_gas()) + tx.dependency_gas();
        let fee = u128::from(gas_used) * (self.base_fee + tip / max_gas) + blob_fee;
        self.state.account(payer).balance += U256::from(max_cost - fee);
        let logs: Vec<Logged> = logs
            .into_iter()
            .map(|(frame, l)| Logged {
                block: self.block,
                tx: hash,
                frame,
                address: l.address.0.0,
                topics: l.data.topics().iter().map(|t| t.0).collect(),
                data: l.data.data.to_vec(),
            })
            .collect();
        self.logs.extend(logs.iter().cloned());
        for (b, h) in blobs.iter().zip(&tx.blob_hashes) {
            self.blobs.insert(*h, (self.block, b.clone()));
        }
        Ok(Receipt { hash, block: self.block, payer, frames: receipts, gas_used, fee, logs })
    }

    fn native(&self, a: &Address) -> Option<&(Address, u64, Native)> {
        self.verifiers.iter().find(|v| v.0 == *a)
    }

    fn is_protocol_verifier(&self, a: &Address) -> bool {
        self.native(a).is_some() || (*a == LEANPCS_VERIFIER && self.pcs.is_some())
    }

    /// The leanPCS draft's `leanpcs_verifier` on a proof frame's resolved input: the PIOP contract named in
    /// the key, run in the pure context on the claim and the transcript, must return the statement. The
    /// statement itself was proven before the run. `Ok` with the gas it spent.
    fn leanpcs(&self, input: &[u8], gas: u64) -> Result<u64, u64> {
        let end = proof_start(input).ok_or(0u64)?;
        let piop: Address = input[2..22].try_into().expect("20 bytes");
        let (statement, transcript) = (&input[end..end + 40], &input[end + 40..]);
        let precompile = piop[..19] == [0; 19] && piop[19] <= 0x11;
        let code = self.code(piop);
        if precompile
            || self.is_protocol_verifier(&piop)
            || gas < COLD_ACCOUNT_ACCESS
            || code.is_empty()
            || code.starts_with(&[0xef, 0x01])
        {
            return Err(gas.min(COLD_ACCOUNT_ACCESS));
        }
        let call = self.pure_call(piop, &[&input[..end], transcript].concat(), gas - COLD_ACCOUNT_ACCESS);
        let spent = COLD_ACCOUNT_ACCESS + call.gas;
        if call.ok && call.output == statement { Ok(spent) } else { Err(spent) }
    }

    /// The frames, in order. On success: the frames' receipts, the payer, and the logs by frame.
    #[allow(clippy::type_complexity)]
    fn run(
        &mut self,
        tx: &FrameTx,
        h: &[u8; 40],
        max_cost: u128,
    ) -> Result<(Vec<FrameReceipt>, Address, Vec<(usize, revm::primitives::Log)>), Invalid> {
        let mut approved = false;
        let mut payer: Option<Address> = None;
        let mut warm = vec![tx.sender];
        let mut receipts: Vec<FrameReceipt> = vec![];
        let mut logs: Vec<(usize, revm::primitives::Log)> = vec![];
        let mut batch: Option<(State, usize, usize)> = None; // state, first frame, logs before
        let mut skip = false;
        for (i, f) in tx.frames.iter().enumerate() {
            evm::set_index(i);
            let in_batch =
                f.flags & ATOMIC_BATCH_FLAG != 0 || (i > 0 && tx.frames[i - 1].flags & ATOMIC_BATCH_FLAG != 0);
            if in_batch && batch.is_none() {
                batch = Some((self.state.clone(), i, logs.len()));
            }
            if skip {
                receipts.push(FrameReceipt { status: 2, gas: 0, revert: vec![] });
            } else {
                let target = tx.target(f);
                let entry = if f.mode == Mode::Proof {
                    if self.is_protocol_verifier(&target) { 100 } else { 2_600 }
                } else if warm.contains(&target) {
                    100
                } else {
                    warm.push(target);
                    2_600
                };
                let frame_state = self.state.clone();
                let outcome = if f.gas < entry {
                    Err((f.gas, vec![]))
                } else {
                    self.frame(tx, i, h, entry, max_cost, &mut approved, &mut payer)
                };
                match outcome {
                    Ok((gas, frame_logs)) => {
                        logs.extend(frame_logs.into_iter().map(|l| (i, l)));
                        receipts.push(FrameReceipt { status: 1, gas: gas.min(f.gas), revert: vec![] });
                    }
                    Err((gas, revert)) => {
                        match f.mode {
                            Mode::Proof => return Err(Invalid("a claim does not hold")),
                            Mode::Verify => return Err(Invalid("a verify frame failed")),
                            _ => {}
                        }
                        self.state = frame_state;
                        receipts.push(FrameReceipt { status: 0, gas: gas.min(f.gas), revert });
                        if let Some((state, first, logs_before)) = batch.take() {
                            self.state = state;
                            logs.truncate(logs_before);
                            skip = f.flags & ATOMIC_BATCH_FLAG != 0;
                            batch = Some((self.state.clone(), first, logs.len()));
                        }
                    }
                }
            }
            if f.flags & ATOMIC_BATCH_FLAG == 0 {
                batch = None;
                skip = false;
            }
        }
        let payer = payer.ok_or(Invalid("no frame approved payment"))?;
        Ok((receipts, payer, logs))
    }

    /// One frame. `Ok` with its gas and logs, or `Err` with its gas and revert data.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn frame(
        &mut self,
        tx: &FrameTx,
        i: usize,
        h: &[u8; 40],
        entry: u64,
        max_cost: u128,
        approved: &mut bool,
        payer: &mut Option<Address>,
    ) -> Result<(u64, Vec<revm::primitives::Log>), (u64, Vec<u8>)> {
        let f = &tx.frames[i];
        let target = tx.target(f);
        let fail = |gas: u64| Err((gas, vec![]));
        let native = self.native(&target).cloned();
        match f.mode {
            // Its proof is in the block's aggregate, which was checked; the frame's limit must cover the
            // verification the aggregate stands in for.
            Mode::Proof if f.elided() => match native {
                Some((_, gas, _)) if f.gas >= entry + gas => Ok((f.gas, vec![])),
                _ => fail(f.gas),
            },
            Mode::Proof if target == LEANPCS_VERIFIER && self.pcs.is_some() => {
                let end = claim_length(&f.data).expect("checked");
                let input = [resolve_claim(&f.data, h).expect("checked"), f.data[end..].to_vec()].concat();
                match self.leanpcs(&input, f.gas - entry) {
                    Ok(gas) => Ok((entry + gas, vec![])),
                    Err(gas) => fail(entry + gas),
                }
            }
            Mode::Proof => {
                let end = claim_length(&f.data).expect("checked");
                let input = [resolve_claim(&f.data, h).expect("checked"), f.data[end..].to_vec()].concat();
                let holds = match native {
                    Some((_, gas, verify)) => f.gas >= entry + gas && verify(self, &input),
                    None if self.state.has_code(target) && !self.state.keys.contains_key(&target) => {
                        self.pure_call(target, &input, f.gas - entry).ok
                    }
                    None => false,
                };
                if holds { Ok((f.gas, vec![])) } else { fail(f.gas) }
            }
            _ if self.is_protocol_verifier(&target) => fail(f.gas),
            Mode::Verify if self.state.has_code(target) && !self.state.keys.contains_key(&target) => {
                // The account's code, as a static call from `ENTRY_POINT` on a copy of the state: only
                // `APPROVE` has an effect, applied here once the call has succeeded.
                let mut db = self.state.db.clone();
                let block = self.block_env();
                evm::take_approvals();
                let c = evm::call(&mut db, block, ENTRY_POINT, Some(target), 0, &f.data, f.gas - entry, Run::Verify);
                let approvals = evm::take_approvals();
                let gas = entry + c.gas;
                if !c.ok {
                    return Err((gas, c.output));
                }
                match approvals.last() {
                    None => Ok((gas, vec![])),
                    Some(&(by, scope))
                        if by == target && self.approve(tx, f.flags, target, scope, max_cost, approved, payer) =>
                    {
                        Ok((gas, vec![]))
                    }
                    Some(_) => fail(gas),
                }
            }
            Mode::Verify => {
                let scope = f.flags & APPROVE_SCOPE_MASK;
                let (verifier, key) = self.account_key(target);
                let reads = if self.state.keys.contains_key(&target) { 2 * 2_100 } else { 0 };
                let gas = entry + reads;
                if scope == 0 || !f.data.is_empty() || f.gas < gas || !tx.proves_key(h, &verifier, &key) {
                    return fail(gas);
                }
                if self.approve(tx, f.flags, target, scope, max_cost, approved, payer) {
                    Ok((gas, vec![]))
                } else {
                    fail(gas)
                }
            }
            Mode::Sender | Mode::Default => {
                if f.mode == Mode::Sender && !*approved {
                    return fail(f.gas);
                }
                let from = if f.mode == Mode::Sender { tx.sender } else { ENTRY_POINT };
                if f.mode == Mode::Sender
                    && target == tx.sender
                    && !self.state.has_code(target)
                    && f.data.first() == Some(&0x01)
                {
                    return self.set_key(tx, h, entry);
                }
                if f.mode == Mode::Sender
                    && target == tx.sender
                    && !self.state.has_code(target)
                    && matches!(f.data.first(), Some(0x00 | 0x02))
                {
                    // Set-delegate and vouch: not modelled here.
                    return fail(entry);
                }
                let block = self.block_env();
                let c = evm::call(
                    &mut self.state.db,
                    block,
                    from,
                    Some(target),
                    f.value,
                    &f.data,
                    f.gas - entry,
                    Run::Plain,
                );
                if c.ok { Ok((entry + c.gas, c.logs)) } else { Err((entry + c.gas, c.output)) }
            }
        }
    }

    /// `APPROVE(scope)` by `target` in a `VERIFY` frame with `flags`, as the draft's instruction behaves:
    /// whether it took effect.
    #[allow(clippy::too_many_arguments)]
    fn approve(
        &mut self,
        tx: &FrameTx,
        flags: u8,
        target: Address,
        scope: u8,
        max_cost: u128,
        approved: &mut bool,
        payer: &mut Option<Address>,
    ) -> bool {
        if scope == 0 || scope & !(flags & APPROVE_SCOPE_MASK) != 0 {
            return false;
        }
        let execution = scope & APPROVE_EXECUTION != 0;
        let payment = scope & APPROVE_PAYMENT != 0;
        if execution && (*approved || target != tx.sender) {
            return false;
        }
        if payment && (payer.is_some() || self.balance(target) < max_cost || !(*approved || execution)) {
            return false;
        }
        if execution {
            *approved = true;
        }
        if payment {
            self.state.account(tx.sender).nonce += 1;
            self.state.account(target).balance -= U256::from(max_cost);
            *payer = Some(target);
        }
        true
    }

    /// "Set-key operation".
    fn set_key(
        &mut self,
        tx: &FrameTx,
        h: &[u8; 40],
        entry: u64,
    ) -> Result<(u64, Vec<revm::primitives::Log>), (u64, Vec<u8>)> {
        let data = &tx.frames[evm::index()].data;
        let keyed = self.state.keys.contains_key(&tx.sender);
        let gas = entry + if keyed { 2 * 2_100 + 2 * 5_000 } else { 9_000 + 2 * 22_100 };
        if !(53..=85).contains(&data.len()) {
            return Err((entry, vec![]));
        }
        let (old_verifier, old_key) = self.account_key(tx.sender);
        let verifier: Address = data[1..21].try_into().expect("20 bytes");
        let key = &data[21..];
        if !tx.proves_key(h, &old_verifier, &old_key) || !tx.proves_key(h, &verifier, key) {
            return Err((entry, vec![]));
        }
        self.state.keys.insert(tx.sender, (verifier, key.to_vec()));
        Ok((gas, vec![]))
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
