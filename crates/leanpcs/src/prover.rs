//! Proofs on leanPCS (v5z, transcript `membership-v5d`), as leanPCS proof frames.
//!
//! A proof is the frame's data, 386 bytes (`claim ‖ statement ‖ transcript`, the claim
//! `32 ‖ 64 ‖ piop ‖ 12 zero bytes ‖ y ‖ bound`), then the statement's file: leanPCS's `statement_file`,
//! the statement and each PCS claim with its opening. The frame goes on chain; the file goes to whoever
//! aggregates the block, which [`proven`] stands for. [`LeanPcs::verify`] checks both, as the PIOP contract
//! and the block would.
//!
//! The frame's key names the PIOP contract, and the transcript absorbs it: a proof is made for one
//! contract address.
use crate::circuit::Built;
use core::fmt::Debug;
use pqkit_interfaces::{Bytes32, Error};
use quotient::opening::Commitment;
use quotient::statement::{Statement as Claim, key_of};
use quotient::v5z::{
    circuit::HalfCircuit,
    index::Index,
    prover,
    verifier::{open, verify},
};

/// The bytes of a frame's data.
pub const FRAME_BYTES: usize = 386;
/// The bytes of a frame's claim.
pub const CLAIM_BYTES: usize = 98;
const STATEMENT_BYTES: usize = 40;

/// One circuit, indexed for leanPCS, and the contract its proofs are for.
pub struct LeanPcs<F> {
    built: Built<F>,
    half: HalfCircuit,
    index: Index,
    commitment: Commitment,
    piop: [u8; 20],
}

impl<F: Copy + Debug> LeanPcs<F> {
    /// Indexes `built` for the PIOP contract at `piop`.
    #[must_use]
    pub fn new(built: Built<F>, piop: [u8; 20]) -> Self {
        let half = HalfCircuit::of(&built.circuit);
        let index = Index::new(&half);
        let commitment = index.commitment();
        Self { built, half, index, commitment, piop }
    }

    /// The circuit.
    #[must_use]
    pub fn built(&self) -> &Built<F> {
        &self.built
    }

    /// The PIOP contract's address.
    #[must_use]
    pub fn piop(&self) -> [u8; 20] {
        self.piop
    }

    /// The PIOP contract's runtime code: the verifier with this circuit's commitment in it.
    #[must_use]
    pub fn piop_code(&self) -> Vec<u8> {
        piop_code(self.built.log_rows, &self.commitment)
    }

    /// The frame's claim for these public words, as `HASCLAIM` looks for it.
    #[must_use]
    pub fn claim(&self, y: &Bytes32, bound: &Bytes32) -> Vec<u8> {
        self.statement(y, bound).resolved_claim().to_vec()
    }

    fn statement(&self, y: &Bytes32, bound: &Bytes32) -> Claim {
        Claim { y: *y, root: *bound, piop: key_of(self.piop) }
    }

    /// A proof that `inputs` satisfy the circuit with public words `y` and `bound`: the frame's data, then
    /// the statement's file.
    ///
    /// # Errors
    ///
    /// [`Error::Unsatisfied`] if the inputs give other public words.
    pub fn prove(&self, inputs: &[bool], y: &Bytes32, bound: &Bytes32) -> Result<Vec<u8>, Error> {
        if self.built.evaluate(inputs) != (*y, *bound) {
            return Err(Error::Unsatisfied);
        }
        let st = self.statement(y, bound);
        let cells = self.built.circuit.cells(inputs);
        let p = prover::prove(&self.half, &self.index, &self.commitment, &st, &cells);
        let openings = open(p.tables, &p.claims, &self.index);
        let pcs = evm::v5z::statement(&self.commitment, &p.commitments, &p.claims);
        let mut out = evm::v5z::frame(&st, &p.proof, &pcs).map_err(|_| Error::Unsatisfied)?;
        debug_assert_eq!(out.len(), FRAME_BYTES);
        let opened: Vec<_> =
            evm::v5z::pcs_claims(&self.commitment, &p.commitments, &p.claims).into_iter().zip(openings.0).collect();
        out.extend(pcs_claim::lean_pcs::statement_file(&pcs, &opened));
        Ok(out)
    }

    /// Whether `proof` is a frame for `y` and `bound` that the PIOP contract accepts, with a file that
    /// proves its statement.
    #[must_use]
    pub fn verify(&self, y: &Bytes32, bound: &Bytes32, proof: &[u8]) -> bool {
        let Some((frame, file)) = split(proof) else {
            return false;
        };
        let (claim, rest) = frame.split_at(CLAIM_BYTES);
        let (statement, transcript) = rest.split_at(STATEMENT_BYTES);
        if claim != self.claim(y, bound) {
            return false;
        }
        let (st, parsed) = evm::v5z::parse(&[claim, transcript].concat());
        let Ok((commitments, claims)) = verify(&self.commitment, &st, &parsed, self.built.log_rows) else {
            return false;
        };
        let pcs = evm::v5z::statement(&self.commitment, &commitments, &claims);
        pcs[..] == *statement && proven(file) == Some(pcs)
    }
}

fn piop_code(log_rows: usize, commitment: &Commitment) -> Vec<u8> {
    evm::v5z::contract(log_rows, commitment).code
}

/// A proof's frame data and its statement's file.
#[must_use]
pub fn split(proof: &[u8]) -> Option<(&[u8], &[u8])> {
    proof.split_at_checked(FRAME_BYTES)
}

/// The statement a statement file proves: each PCS claim's opening verifies, and the claims hash to the
/// statement. This is the PCS circuit of the leanPCS draft, which a block's aggregation proves, checked
/// here directly. The file is leanPCS's `statement_file`: the statement, the number of claims, then each
/// claim's bytes and its opening's, each after its length; numbers are little-endian `u32`.
#[must_use]
pub fn proven(file: &[u8]) -> Option<[u8; 40]> {
    let (statement, mut rest) = file.split_first_chunk::<40>()?;
    let count = u32::from_le_bytes(take(&mut rest, 4)?.try_into().ok()?) as usize;
    let mut opened = Vec::with_capacity(count.min(16));
    for _ in 0..count {
        let n = u32::from_le_bytes(take(&mut rest, 4)?.try_into().ok()?) as usize;
        let claim = pcs_claim::lean_pcs::PcsClaim::decode(take(&mut rest, n)?)?;
        let n = u32::from_le_bytes(take(&mut rest, 4)?.try_into().ok()?) as usize;
        opened.push((claim, take(&mut rest, n)?.to_vec()));
    }
    (rest.is_empty() && pcs_claim::lean_pcs::block_proves(statement, &opened)).then_some(*statement)
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (part, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(part)
}
