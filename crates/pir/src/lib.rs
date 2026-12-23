//! Private lookups: a receiver's published keys, and whether a channel's next addresses were paid.
//!
//! [`Table`] is a key-value table that anyone can rebuild from public data. Its server answers keyword
//! queries by ChalametPIR, so it does not learn the key. Each value travels with its index and a path
//! to a Merkle root over the whole table, so a lying server is caught as long as the wallet holds the
//! right root, which it gets from the chain or from servers that do not collude.
//!
//! [`directory`] and [`memos`] say what the two tables hold.
//!
//! **What a server can still do**: deny that a key exists. An absent key and a made-up response look
//! the same, so a sender that finds no keys does not pay, and a receiver asks a second server before it
//! gives up on a payment.
//!
//! **What the server still learns**: the table's size, the number and time of queries, and the
//! client's network address. ChalametPIR draws its query randomness from the operating system.
//!
//! **Cost** grows with the table: a client downloads a hint of `1774 × w × 4` bytes once, where `w` is
//! the number of matrix columns a row takes, and each query uploads 4 bytes per filter slot, about 4.5
//! bytes per row. `examples/sizes.rs` measures them: 16,384 rows of 1,634 bytes (an ERC-8441 key list)
//! take an 11 MB hint, an 82 kB query and a 6 kB response.

pub mod directory;
pub mod memos;

use chalametpir_client::Client as PirClient;
pub use chalametpir_common::params::SEED_BYTE_LEN;
use chalametpir_server::Server as PirServer;
use pqkit_interfaces::{
    Bytes32, Error,
    retrieval::{Checked, LookupServer, PrivateLookup},
};
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, HashMap};

fn keccak(parts: &[&[u8]]) -> Bytes32 {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

const LEAF: &[u8] = b"pqkit/pir/leaf/v1";
const NODE: &[u8] = b"pqkit/pir/node/v1";
const EMPTY: &[u8] = b"pqkit/pir/empty/v1";

fn leaf(key: &[u8], value: &[u8]) -> Bytes32 {
    keccak(&[LEAF, &(key.len() as u32).to_be_bytes(), key, value])
}

/// A binary tree over the rows in key order, padded with empty leaves to a power of two.
fn levels(leaves: Vec<Bytes32>) -> Vec<Vec<Bytes32>> {
    let width = leaves.len().next_power_of_two();
    let mut level = leaves;
    level.resize(width, keccak(&[EMPTY]));
    let mut out = vec![level];
    while out.last().unwrap().len() > 1 {
        let next = out.last().unwrap().chunks(2).map(|p| keccak(&[NODE, &p[0], &p[1]])).collect();
        out.push(next);
    }
    out
}

/// The root of the table of `rows`, as anyone who has the rows computes it.
#[must_use]
pub fn root(rows: &BTreeMap<Vec<u8>, Vec<u8>>) -> Bytes32 {
    let tree = levels(rows.iter().map(|(k, v)| leaf(k, v)).collect());
    tree[tree.len() - 1][0]
}

/// What every client of a table needs, published by its server. Anyone can rebuild all of it from the
/// rows except `hint` and `filter`, which only make queries possible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    /// The seed of the LWE matrix.
    pub seed: [u8; SEED_BYTE_LEN],
    /// The server's hint: the LWE matrix times the table.
    pub hint: Vec<u8>,
    /// The binary fuse filter's parameters.
    pub filter: Vec<u8>,
    /// The Merkle root over the rows.
    pub root: Bytes32,
}

/// A table and its server.
pub struct Table {
    server: PirServer,
}

impl Table {
    /// Builds the table from `rows`, which have distinct keys. `seed` should be fresh for every build.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] for no rows, or if the filter cannot be built.
    pub fn build(rows: &BTreeMap<Vec<u8>, Vec<u8>>, seed: [u8; SEED_BYTE_LEN]) -> Result<(Self, Public), Error> {
        let tree = levels(rows.iter().map(|(k, v)| leaf(k, v)).collect());
        let depth = tree.len() - 1;
        let served: Vec<(Vec<u8>, Vec<u8>)> = rows
            .iter()
            .enumerate()
            .map(|(i, (k, v))| {
                let path = (0..depth).flat_map(|d| tree[d][(i >> d) ^ 1]).collect::<Vec<u8>>();
                (k.clone(), [&(i as u64).to_be_bytes()[..], &[depth as u8], &path, v].concat())
            })
            .collect();
        let db: HashMap<&[u8], &[u8]> = served.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        let (server, hint, filter) = PirServer::setup::<3>(&seed, db).map_err(|_| Error::Malformed)?;
        Ok((Self { server }, Public { seed, hint, filter, root: tree[depth][0] }))
    }
}

impl LookupServer for Table {
    fn respond(&self, query: &[u8]) -> Result<Vec<u8>, Error> {
        self.server.respond(query).map_err(|_| Error::Malformed)
    }
}

/// A row is `u64be(index) ‖ depth ‖ path ‖ value` under the table's root.
pub struct Rows;

impl Checked for Rows {
    fn check(root: &Bytes32, key: &[u8], row: &[u8]) -> Option<Vec<u8>> {
        let index = u64::from_be_bytes(row.get(..8)?.try_into().ok()?);
        let depth = usize::from(*row.get(8)?);
        let path = row.get(9..9 + 32 * depth)?;
        let value = &row[9 + 32 * depth..];
        if depth < 64 && index >> depth != 0 {
            return None;
        }
        let top = path.chunks(32).enumerate().fold(leaf(key, value), |node, (d, sibling)| {
            if index >> d & 1 == 0 { keccak(&[NODE, &node, sibling]) } else { keccak(&[NODE, sibling, &node]) }
        });
        (top == *root).then(|| value.to_vec())
    }
}

/// A client of one table, holding the root it checks rows against.
pub struct Client {
    pir: PirClient,
    root: Bytes32,
}

impl Client {
    /// Sets up from what the server published, with `root` obtained elsewhere.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if the hint or the filter does not decode.
    pub fn new(public: &Public, root: Bytes32) -> Result<Self, Error> {
        let pir = PirClient::setup(&public.seed, &public.hint, &public.filter).map_err(|_| Error::Malformed)?;
        Ok(Self { pir, root })
    }
}

impl PrivateLookup for Client {
    fn query(&mut self, key: &[u8]) -> Result<Vec<u8>, Error> {
        self.pir.query(key).map_err(|_| Error::Malformed)
    }

    /// [`Error::WrongKey`] if the server answered with a row that does not hold under the root.
    fn answer(&mut self, key: &[u8], response: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        use chalametpir_common::error::ChalametPIRError as E;
        match self.pir.process_response(key, response) {
            Ok(row) => Rows::check(&self.root, key, &row).map(Some).ok_or(Error::WrongKey),
            // The row decodes to nothing, or to something that does not start with the key's hash: the
            // key is not in the table, or the response was made up. The two cannot be told apart.
            Err(E::RowNotDecodable | E::DecodedRowNotPrependedWithDigestOfKey) => Ok(None),
            Err(_) => Err(Error::Malformed),
        }
    }
}
