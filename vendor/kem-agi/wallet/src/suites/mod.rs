//! The suite list: each suite is a module with its `Kem`, its correctness test and
//! one line in `SUITES`. Adding a suite is a new module, its `mod` line and its line
//! in `SUITES`; a suite for local experiments sits behind a feature, so a default
//! build's table does not change.
//!
//! The ERC's suites (at `0bccfa2`) are `0x01` X-Wing and `0x03` ML-KEM-1024. The
//! candidate of its section 2.1, ML-KEM-768 with the salted FrodoKEM-640, keeps its
//! module (Railgun's experimental `0xf2` and `kemtool` use its FrodoKEM), but it joins
//! the registry, under the id `0x02` the ERC holds for it, only with the `candidate`
//! feature, for experiments on local chains. A default build does not know `0x02`, so
//! its decoder skips an entry listing it, as it skips any unknown suite.

use crate::suite::{DynSuite, SuiteImpl};

pub mod mlkem1024;
pub mod xwing;

/// The suites this wallet knows, in this order.
pub static SUITES: &[&dyn DynSuite] = &[
    &SuiteImpl::<xwing::XWing>::NEW,
    &SuiteImpl::<mlkem1024::MlKem1024Suite>::NEW,
];

/// The suite with id `id`, if the wallet knows it.
pub fn by_id(id: u8) -> Option<&'static dyn DynSuite> {
    SUITES.iter().copied().find(|s| s.id() == id)
}
