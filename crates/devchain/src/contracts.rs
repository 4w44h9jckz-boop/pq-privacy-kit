//! The contracts a stealth payment uses, at the addresses they have on every chain that has them:
//! ERC-5564's announcer and ERC-6538's registry, as kem-agi vendors their CC0 reference
//! implementations, built with solc 0.8.30 and the optimizer (`tools/contracts.py` checks that).
use crate::{Chain, tx::Address};

/// ERC-5564's announcer.
pub const ANNOUNCER: Address = hex20("55649E01B5Df198D18D95b5cc5051630cfD45564");
/// ERC-6538's registry.
pub const REGISTRY: Address = hex20("6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538");

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("not hex"),
    }
}

const fn hex20(s: &str) -> Address {
    let b = s.as_bytes();
    let mut a = [0; 20];
    let mut i = 0;
    while i < 20 {
        a[i] = nibble(b[2 * i]) << 4 | nibble(b[2 * i + 1]);
        i += 1;
    }
    a
}

/// The creation code in a build file of kem-agi's.
fn creation(build: &str) -> Vec<u8> {
    let at = build.find("\"bytecode\": \"0x").expect("a build file") + 15;
    let end = at + build[at..].find('"').expect("a string");
    hex::decode(&build[at..end]).expect("hex")
}

const ANNOUNCER_BUILD: &str = include_str!("../../../vendor/kem-agi/wallet/contracts/build/ERC5564Announcer.json");
const REGISTRY_BUILD: &str = include_str!("../../../vendor/kem-agi/wallet/contracts/build/ERC6538Registry.json");

impl Chain {
    /// A chain with the announcer and the registry at their addresses. Each is deployed, and its code
    /// moved to the address; the registry's domain separator keeps the address it was deployed at,
    /// which only registration on someone's behalf reads.
    #[must_use]
    pub fn with_stealth_contracts(chain_id: u64) -> Self {
        let mut c = Self::new(chain_id);
        for (build, at) in [(ANNOUNCER_BUILD, ANNOUNCER), (REGISTRY_BUILD, REGISTRY)] {
            let deployed = c.deploy(&creation(build));
            let code = c.code(deployed);
            c.install(at, &code);
        }
        c
    }
}
