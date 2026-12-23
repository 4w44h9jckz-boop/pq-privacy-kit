//! revm with what frames need: `HASCLAIM`, `TXPARAM` and `APPROVE`, the pure and static contexts, and
//! the frame's context held where the instructions can read it.
use crate::tx::{Address, FrameTx, claim_length, resolve_claim};
use revm::{
    ExecuteCommitEvm, MainBuilder, MainContext,
    context::{
        Context, TxEnv,
        result::{ExecutionResult, Output},
    },
    database::{CacheDB, EmptyDB},
    interpreter::{
        InstructionContext, InstructionResult,
        instructions::control,
        interpreter_types::{InputsTr, InterpreterTypes, MemoryTr, StackTr},
    },
    primitives::{Bytes, Log, TxKind, U256, hardfork::SpecId},
};
use std::cell::RefCell;

/// What the new instructions read.
pub(crate) struct Frames {
    pub tx: FrameTx,
    pub sig_hash_40: [u8; 40],
    pub claims: Vec<(Address, Vec<u8>)>,
    pub index: usize,
    /// Each `APPROVE` of the frame being run: who called it, and the scope.
    pub approvals: Vec<(Address, u8)>,
}

thread_local! {
    static FRAMES: RefCell<Option<Frames>> = const { RefCell::new(None) };
}

/// The frame being run.
pub(crate) fn set_index(i: usize) {
    FRAMES.with(|c| {
        if let Some(f) = c.borrow_mut().as_mut() {
            f.index = i;
        }
    });
}

/// The `APPROVE`s of the frame being run, which are cleared.
pub(crate) fn take_approvals() -> Vec<(Address, u8)> {
    FRAMES.with(|c| c.borrow_mut().as_mut().map(|f| std::mem::take(&mut f.approvals)).unwrap_or_default())
}

/// The index of the frame being run.
pub(crate) fn index() -> usize {
    FRAMES.with(|c| c.borrow().as_ref().map_or(0, |f| f.index))
}

/// Runs `f` with the frame context set.
pub(crate) fn with_frames<T>(frames: Frames, f: impl FnOnce() -> T) -> (T, Frames) {
    FRAMES.with(|c| *c.borrow_mut() = Some(frames));
    let out = f();
    let frames = FRAMES.with(|c| c.borrow_mut().take()).expect("set above");
    (out, frames)
}

fn charge<W: InterpreterTypes, H: ?Sized>(c: &mut InstructionContext<'_, H, W>, gas: u64) -> bool {
    if c.interpreter.gas.record_cost(gas) {
        return true;
    }
    c.interpreter.halt(InstructionResult::OutOfGas);
    false
}

/// `HASCLAIM(verifier, offset, length)`.
fn has_claim<W: InterpreterTypes, H: ?Sized>(mut c: InstructionContext<'_, H, W>) {
    let Some([verifier, offset, length]) = c.interpreter.stack.popn() else {
        c.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let found = (|| {
        let len = usize::try_from(length).ok().filter(|l| (66..=130).contains(l));
        let Some(len) = len else { return Some(charge(&mut c, 3).then_some(false)) };
        let at = usize::try_from(offset).ok()?;
        if !charge(&mut c, 3 + 3 * len.div_ceil(32) as u64) {
            return Some(None);
        }
        if !c.interpreter.resize_memory(at, len) {
            return None;
        }
        let slice = c.interpreter.memory.slice_len(at, len).to_vec();
        let verifier = verifier.to_be_bytes::<32>();
        Some(Some(FRAMES.with(|f| {
            let f = f.borrow();
            let Some(f) = f.as_ref() else { return false };
            let ok = claim_length(&slice) == Some(len) && verifier[..12] == [0; 12];
            let wanted = resolve_claim(&slice, &f.sig_hash_40);
            ok && f.claims.iter().any(|(v, c)| v[..] == verifier[12..] && Some(c) == wanted.as_ref())
        })))
    })();
    match found {
        Some(Some(found)) => {
            let _ = c.interpreter.stack.push(U256::from(u8::from(found)));
        }
        Some(None) => {}
        None => c.interpreter.halt(InstructionResult::MemoryOOG),
    }
}

/// `TXPARAM(param)`, for the parameters this chain has.
fn tx_param<W: InterpreterTypes, H: ?Sized>(mut c: InstructionContext<'_, H, W>) {
    if !charge(&mut c, 2) {
        return;
    }
    let Some([param]) = c.interpreter.stack.popn() else {
        c.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let param = u64::try_from(param).unwrap_or(u64::MAX);
    let value = FRAMES.with(|f| {
        let f = f.borrow();
        let f = f.as_ref()?;
        let mut sender = [0; 32];
        sender[12..].copy_from_slice(&f.tx.sender);
        Some(match param {
            0x00 => U256::from(0x06),
            0x01 => U256::from(f.tx.nonce),
            0x02 => U256::from_be_bytes(sender),
            0x03 => U256::from(f.tx.max_priority_fee_per_gas),
            0x04 => U256::from(f.tx.max_fee),
            0x07 => U256::from(f.tx.blob_hashes.len()),
            0x09 => U256::from(f.tx.frames.len()),
            0x0a => U256::from(f.index),
            _ => return None,
        })
    });
    match value {
        Some(v) => {
            let _ = c.interpreter.stack.push(v);
        }
        None => c.interpreter.halt(InstructionResult::InvalidFEOpcode),
    }
}

/// `APPROVE(offset, length, scope)`, `offset` on top: records who approved which scope, for the chain to
/// apply once the `VERIFY` frame has succeeded, and returns as `RETURN` does. Outside a `VERIFY` frame's
/// call it reverts. The chain refuses an approval by anyone but the frame's target, or of a scope its
/// flags do not allow, by failing the frame, which a revert of `APPROVE` would also do.
fn approve<W: InterpreterTypes, H: ?Sized>(c: InstructionContext<'_, H, W>) {
    let Some([offset, length, scope]) = c.interpreter.stack.popn() else {
        c.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let verifying = VERIFYING.with(std::cell::Cell::get);
    let _ = c.interpreter.stack.push(length);
    let _ = c.interpreter.stack.push(offset);
    if !verifying {
        control::revert(c);
        return;
    }
    let caller: Address = c.interpreter.input.target_address().0.0;
    let scope = u8::try_from(scope).unwrap_or(u8::MAX);
    FRAMES.with(|f| {
        if let Some(f) = f.borrow_mut().as_mut() {
            f.approvals.push((caller, scope));
        }
    });
    control::ret(c);
}

thread_local! {
    static VERIFYING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `MULFIELD(a, b)`, `a` on top: the product in `GF(2^192)` ([`crate::field`]), 10 gas. Allowed in the
/// pure context.
fn mul_field<W: InterpreterTypes, H: ?Sized>(mut c: InstructionContext<'_, H, W>) {
    if !charge(&mut c, 10) {
        return;
    }
    let Some([a, b]) = c.interpreter.stack.popn() else {
        c.interpreter.halt(InstructionResult::StackUnderflow);
        return;
    };
    let p = crate::field::mul_words(&a.to_be_bytes::<32>(), &b.to_be_bytes::<32>());
    let _ = c.interpreter.stack.push(U256::from_be_bytes(p));
}

fn halt<W: InterpreterTypes, H: ?Sized>(c: InstructionContext<'_, H, W>) {
    c.interpreter.halt(InstructionResult::InvalidFEOpcode);
}

/// The instructions that halt in a static context: those that change state, as EIP-214 lists them, but
/// `CALL` with a value, which this chain lets through.
const STATIC_HALTS: &[u8] = &[0x55, 0x5d, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xf0, 0xf5, 0xff];

/// Where a call runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Run {
    /// As any call.
    Plain,
    /// A `VERIFY` frame's: static, and `APPROVE` allowed.
    Verify,
    /// EIP-8141's pure context.
    Pure,
}

/// The instructions that halt in the pure context, `STATICCALL` among them even to a precompile.
const PURE_HALTS: &[u8] = &[
    0x30, 0x31, 0x32, 0x33, 0x3a, 0x3b, 0x3c, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a,
    0x4b, 0x54, 0x5c, 0xaa, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xf1, 0xf2, 0xf4, 0xfa, 0x55, 0x5d, 0xa0, 0xa1, 0xa2, 0xa3,
    0xa4, 0xf0, 0xf5, 0xff,
];

/// What one call did.
#[derive(Debug, Clone)]
pub struct Call {
    /// Whether it succeeded.
    pub ok: bool,
    /// What it returned, or the revert data.
    pub output: Vec<u8>,
    /// The execution gas it spent: the call's, without a transaction's base cost or calldata.
    pub gas: u64,
    /// Its logs.
    pub logs: Vec<Log>,
    /// A created contract.
    pub created: Option<Address>,
}

fn calldata_gas(data: &[u8]) -> u64 {
    data.iter().map(|b| if *b == 0 { 4 } else { 16 }).sum()
}

/// The block a call runs in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Block {
    pub number: u64,
    pub timestamp: u64,
    pub chain_id: u64,
}

/// Runs one call on `db` and keeps its changes, except the caller's nonce, which only `APPROVE` moves.
#[allow(clippy::too_many_arguments)]
pub(crate) fn call(
    db: &mut CacheDB<EmptyDB>,
    block: Block,
    from: Address,
    to: Option<Address>,
    value: u128,
    data: &[u8],
    gas: u64,
    context: Run,
) -> Call {
    let from = revm::primitives::Address::from(from);
    let nonce = db.cache.accounts.get(&from).map_or(0, |a| a.info.nonce);
    let base =
        21_000 + calldata_gas(data) + if to.is_none() { 32_000 + 2 * (data.len() as u64).div_ceil(32) } else { 0 };
    let tx = TxEnv::builder()
        .caller(from)
        .nonce(nonce)
        .kind(to.map_or(TxKind::Create, |t| TxKind::Call(t.into())))
        .value(U256::from(value))
        .data(Bytes::copy_from_slice(data))
        .gas_limit(base + gas)
        .gas_price(0)
        .chain_id(Some(block.chain_id))
        .build()
        .expect("a transaction");
    let mut evm = Context::mainnet()
        .with_db(&mut *db)
        .modify_cfg_chained(|cfg| {
            cfg.spec = SpecId::CANCUN;
            cfg.chain_id = block.chain_id;
            cfg.disable_nonce_check = true;
            // A `SENDER` frame's caller is the sender, which may have code.
            cfg.disable_eip3607 = true;
        })
        .modify_block_chained(|b| {
            b.gas_limit = u64::MAX;
            b.basefee = 0;
            b.number = U256::from(block.number);
            b.timestamp = U256::from(block.timestamp);
        })
        .build_mainnet();
    evm.instruction.insert_instruction(0xb0, tx_param);
    evm.instruction.insert_instruction(0xb4, has_claim);
    evm.instruction.insert_instruction(0x1f, mul_field);
    evm.instruction.insert_instruction(0xaa, approve);
    let halts = match context {
        Run::Plain => &[][..],
        Run::Verify => STATIC_HALTS,
        Run::Pure => PURE_HALTS,
    };
    for &op in halts {
        evm.instruction.insert_instruction(op, halt);
    }
    VERIFYING.with(|v| v.set(context == Run::Verify));
    let result = evm.transact_commit(tx);
    VERIFYING.with(|v| v.set(false));
    if let Some(a) = db.cache.accounts.get_mut(&from) {
        a.info.nonce = nonce;
    }
    let Ok(result) = result else {
        return Call { ok: false, output: vec![], gas, logs: vec![], created: None };
    };
    let spent = result.gas_used().saturating_sub(base);
    match result {
        ExecutionResult::Success { output, logs, .. } => {
            let (output, created) = match output {
                Output::Call(o) => (o.to_vec(), None),
                Output::Create(o, a) => (o.to_vec(), a.map(|a| a.0.0)),
            };
            Call { ok: true, output, gas: spent, logs, created }
        }
        ExecutionResult::Revert { output, .. } => {
            Call { ok: false, output: output.to_vec(), gas: spent, logs: vec![], created: None }
        }
        ExecutionResult::Halt { .. } => Call { ok: false, output: vec![], gas, logs: vec![], created: None },
    }
}
