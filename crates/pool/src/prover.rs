//! Proofs of the two statements on leanPCS (v5z, transcript `membership-v5d`), as leanPCS proof frames,
//! by [`pqkit_leanpcs::prover`]: the frame and the statement's file, made for one PIOP contract.
use crate::{
    circuit::{self, Field},
    statement::{Approves, Shape, Transfer, TransferPublic, TransferWitness},
};
use pqkit_interfaces::{
    Bytes32, Error, TxDigest,
    proof::{ProofSystem, Statement, ZeroKnowledge},
};
pub use pqkit_leanpcs::prover::{FRAME_BYTES, proven, split};

/// One of the pool's circuits, indexed for leanPCS, and the contract its proofs are for.
pub type LeanPcs = pqkit_leanpcs::prover::LeanPcs<Field>;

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
        let inputs = circuit::transfer_inputs(self.system.built(), witness, &tx.word(), &[]);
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
        let inputs = circuit::authority_inputs(self.system.built(), msk, salt, &tx.word(), &[]);
        self.system.prove(&inputs, auth, &tx.word())
    }

    fn verify(&self, auth: &Bytes32, tx: &TxDigest, proof: &[u8]) -> bool {
        self.system.verify(auth, &tx.word(), proof)
    }
}

/// As for [`Transfers`].
impl ZeroKnowledge for Approvals {}
