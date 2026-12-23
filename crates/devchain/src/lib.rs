//! A local chain for the kit's end-to-end runs.
//!
//! It runs EIP-8141 frame transactions as the draft of 2026-12-23 describes them, on revm 27.1 with
//! Cancun's rules for everything else:
//!
//! - encoding, the 40-byte signature hash with proofs elided, claims and `resolve_claim`;
//! - proof frames first, each claim checked by a protocol verifier (secp256k1 and leanSPHINCS,
//!   natively) or by a contract in the pure context, and any failing claim makes the transaction
//!   invalid;
//! - the default code: `VERIFY` with the account key proved, then `APPROVE`; the set-key operation;
//! - `SENDER` frames only after approval of execution, value transfers, atomic batches;
//! - `HASCLAIM` and `TXPARAM`;
//! - intrinsic gas, the calldata floor, the fee budget and the refund;
//! - blobs, checked against their versioned hashes with Ethereum's KZG setup, and served for 18 days.
//!
//! Not modelled: state gas (wallets set it to zero), `APPROVE` in contract code and so accounts with
//! code that validate, `FRAMEDATALOAD`, `FRAMEDATACOPY`, `FRAMEPARAM`, `BLOBHASH` in frames, set-delegate,
//! vouch, the halting of ordinary calls to a protocol verifier's address, and exact access gas. Gas
//! figures from this chain are a model's, not a client's.
pub mod blob;
pub mod chain;
pub mod contracts;
mod evm;
pub mod field;
pub mod rlp;
pub mod tx;
pub mod verifiers;

pub use chain::{BlockReceipt, Chain, Invalid, Logged, Receipt, Wrapper};
pub use evm::Call;
pub use tx::{Frame, FrameTx, Mode};
