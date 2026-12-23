//! Proofs of the two statements on leanPCS (v5z, transcript `membership-v5d`), as leanPCS proof frames.
//!
//! A proof is the frame's data, 386 bytes (`claim ‖ statement ‖ transcript`, the claim
//! `32 ‖ 64 ‖ piop ‖ 12 zero bytes ‖ y ‖ bound`), then the statement's file: leanPCS's `statement_file`,
//! the statement and each PCS claim with its opening. The frame goes on chain; the file goes to whoever aggregates the
//! block, which [`proven`] stands for. [`ProofSystem::verify`] checks both, as the PIOP contract and the
//! block would.
//!
//! The frame's key names the PIOP contract, and the transcript absorbs it: a proof is made for one
//! contract address.
use crate::{
    circuit::{self, Built},
    statement::{Approves, Shape, Transfer, TransferPublic, TransferWitness},
};
use pqkit_interfaces::{
    Bytes32, Error, TxDigest,
    proof::{ProofSystem, Statement, ZeroKnowledge},
};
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
const CLAIM_BYTES: usize = 98;
const STATEMENT_BYTES: usize = 40;

/// One circuit, indexed for leanPCS, and the contract its proofs are for.
pub struct LeanPcs {
    built: Built,
    half: HalfCircuit,
    index: Index,
    commitment: Commitment,
    piop: [u8; 20],
}

impl LeanPcs {
    fn new(built: Built, piop: [u8; 20]) -> Self {
        let half = HalfCircuit::of(&built.circuit);
        let index = Index::new(&half);
        let commitment = index.commitment();
        Self { built, half, index, commitment, piop }
    }

    /// The circuit.
    #[must_use]
    pub fn built(&self) -> &Built {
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
        evm::v5z::contract(self.built.log_rows, &self.commitment).code
    }

    /// The frame's claim for these public words, as `HASCLAIM` looks for it.
    #[must_use]
    pub fn claim(&self, y: &Bytes32, bound: &Bytes32) -> Vec<u8> {
        self.statement(y, bound).resolved_claim().to_vec()
    }

    fn statement(&self, y: &Bytes32, bound: &Bytes32) -> Claim {
        Claim { y: *y, root: *bound, piop: key_of(self.piop) }
    }

    fn prove(&self, inputs: &[bool], y: &Bytes32, bound: &Bytes32) -> Result<Vec<u8>, Error> {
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

    fn verify(&self, y: &Bytes32, bound: &Bytes32, proof: &[u8]) -> bool {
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

/// Transfers of one shape.
pub struct Transfers {
    shape: Shape,
    system: LeanPcs,
}

impl Transfers {
    /// Builds and indexes the circuit, for the PIOP contract at `piop`.
    ///
    /// # Panics
    ///
    /// If v0.1 does not prove the shape.
    #[must_use]
    pub fn new(shape: Shape, piop: [u8; 20]) -> Self {
        assert!(shape.supported(), "{shape:?}");
        Self { shape, system: LeanPcs::new(circuit::transfer(shape, None), piop) }
    }

    /// The shape.
    #[must_use]
    pub fn shape(&self) -> Shape {
        self.shape
    }

    /// The circuit and its contract.
    #[must_use]
    pub fn system(&self) -> &LeanPcs {
        &self.system
    }
}

impl ProofSystem<Transfer> for Transfers {
    const NAME: &'static str = "leanPCS v5z (membership-v5d), pqkit pool transfer v1";

    fn prove(&self, public: &TransferPublic, witness: &TransferWitness, tx: &TxDigest) -> Result<Vec<u8>, Error> {
        if witness.shape() != self.shape || !Transfer::holds(public, witness) {
            return Err(Error::Unsatisfied);
        }
        let inputs = circuit::transfer_inputs(&self.system.built, witness, &tx.word(), &[]);
        self.system.prove(&inputs, &public.digest(), &tx.word())
    }

    fn verify(&self, public: &TransferPublic, tx: &TxDigest, proof: &[u8]) -> bool {
        public.shape() == Some(self.shape) && self.system.verify(&public.digest(), &tx.word(), proof)
    }
}

/// leanPCS's v5z is zero knowledge to about `Q · 2^-119` for `Q` calls to its hash: leanPCS,
/// `docs/membership/V5Z160.md` §5, which says the figure is asserted on leanPCS, not proved, and is checked
/// in code (`crates/membership/quotient/tests/v5z_hiding.rs`).
impl ZeroKnowledge for Transfers {}

/// Approvals by an authority of one secret.
pub struct Approvals {
    system: LeanPcs,
}

impl Approvals {
    /// Builds and indexes the circuit, for the PIOP contract at `piop`.
    #[must_use]
    pub fn new(piop: [u8; 20]) -> Self {
        Self { system: LeanPcs::new(circuit::authority(None), piop) }
    }

    /// The circuit and its contract.
    #[must_use]
    pub fn system(&self) -> &LeanPcs {
        &self.system
    }
}

impl ProofSystem<Approves> for Approvals {
    const NAME: &'static str = "leanPCS v5z (membership-v5d), pqkit pool approval by one secret v1";

    fn prove(&self, auth: &Bytes32, (msk, salt): &(Bytes32, Bytes32), tx: &TxDigest) -> Result<Vec<u8>, Error> {
        if !Approves::holds(auth, &(*msk, *salt)) {
            return Err(Error::Unsatisfied);
        }
        let inputs = circuit::authority_inputs(&self.system.built, msk, salt, &tx.word(), &[]);
        self.system.prove(&inputs, auth, &tx.word())
    }

    fn verify(&self, auth: &Bytes32, tx: &TxDigest, proof: &[u8]) -> bool {
        self.system.verify(auth, &tx.word(), proof)
    }
}

/// As for [`Transfers`].
impl ZeroKnowledge for Approvals {}
