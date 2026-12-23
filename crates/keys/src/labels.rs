//! Every label under which the kit and its vendored code derive, with where each is used.
//!
//! No two may be equal or prefixes of each other ([`pqkit_interfaces::keys::collision`]). A test reads
//! the vendored sources and the kit's crates and fails on a label this list does not have.
//!
//! Out of scope: the labels inside one primitive that derives only from its own key, such as
//! leanSPHINCS's or ML-KEM's, since no other module ever sees their input.
use pqkit_interfaces::keys::Label;

/// A kit leaf of the wallet seed.
#[derive(Debug, Clone, Copy)]
pub struct Kit(pub Label);

/// The salt of every kit leaf.
pub const KEYS: Label = Label("pqkit/keys/v1");
/// ERC-8441's master.
pub const ERC8441_MASTER: Kit = Kit(Label("pqkit/keys/erc8441-master/v1"));
/// The agile suites' seed.
pub const AGILE_SEED: Kit = Kit(Label("pqkit/keys/agile-seed/v1"));
/// The pool's authority secret.
pub const POOL_MSK: Kit = Kit(Label("pqkit/keys/pool-msk/v1"));
/// The pool's nullifying key.
pub const POOL_NK: Kit = Kit(Label("pqkit/keys/pool-nk/v1"));
/// The seed of the pool's viewing keys.
pub const POOL_VIEW: Kit = Kit(Label("pqkit/keys/pool-view/v1"));

/// Each label and where it is used.
pub const ALL: &[(Label, &str)] = &[
    // The kit.
    (KEYS, "kit: salt of every leaf of the wallet seed"),
    (ERC8441_MASTER.0, "kit: leaf"),
    (AGILE_SEED.0, "kit: leaf"),
    (POOL_MSK.0, "kit: leaf"),
    (POOL_NK.0, "kit: leaf"),
    (POOL_VIEW.0, "kit: leaf"),
    (Label("pqkit/row-m/leanSPHINCS/v1"), "kit: a claimed account's leanSPHINCS seed, as Row M's scheme label"),
    (Label("pqkit/row-z/leanSPHINCS/v1"), "kit: the seed of the key a Row Z proof designates, as its scheme label"),
    (Label("pqkit/row-z/key/v1"), "kit: Row Z, the designation a proof is bound to"),
    (Label("pqkit/pir/leaf/v1"), "kit: PIR table, leaf"),
    (Label("pqkit/pir/node/v1"), "kit: PIR table, node"),
    (Label("pqkit/pir/empty/v1"), "kit: PIR table, padding"),
    (Label("pqkit/pool/spend/v1"), "kit: pool, authority of one secret"),
    (Label("pqkit/pool/mpk/v1"), "kit: pool, master public key"),
    (Label("pqkit/pool/npk/v1"), "kit: pool, note public key"),
    (Label("pqkit/pool/note/v1"), "kit: pool, note"),
    (Label("pqkit/pool/null/v1"), "kit: pool, nullifier"),
    (Label("pqkit/pool/note-random/v1"), "kit: pool, a note's randomness from the payment's secret"),
    (Label("pqkit/pool/address/v1"), "kit: pool, the address's commitment"),
    (Label("pqkit/pool/bound/v1"), "kit: pool, what both proofs are bound to"),
    // scheme3 (ERC-8441), with scheme5's copies.
    (Label("pq-stealth/keygen/v1"), "scheme3 core: key generation seed from the master"),
    (Label("pq-stealth/sender-seed/v1"), "scheme3 core: reproducible sender randomness"),
    (Label("pq-stealth/offset/v1"), "scheme3 and scheme5: the tweak"),
    (Label("pq-stealth/view-tag/v1"), "scheme3 and scheme5: the view tag"),
    (Label("pq-stealth/hybrid-payment/v1"), "scheme3 and scheme5: ERC-8441's payment secret"),
    // scheme5 (channels).
    (Label("pq-stealth/pairwise/v1"), "scheme5: the channel key"),
    (Label("pq-stealth/pairwise-chain/v1"), "scheme5: the chain step"),
    (Label("pq-stealth/pairwise-id/v1"), "scheme5: the channel's identifier"),
    (Label("pq-stealth/pairwise-payment/v1"), "scheme5: a memo's secret"),
    // scheme666 (spending).
    (Label("pqsap/spend/pq-master/v1"), "scheme666: Row M's root"),
    (Label("pqsap/spend/zk-msk/v1"), "scheme666: Row Z's secret"),
    (Label("pqsap/spend/acct-key/v1"), "scheme666: a claimed account's key seed"),
    (Label("pqsap/spend/zk-c/v1"), "scheme666: Row Z"),
    (Label("pqsap/spend/zk-acct/v1"), "scheme666: Row Z"),
    (Label("pqsap/spend/zk-claim/v1"), "scheme666: Row Z"),
    (
        Label("pqsap/spend/placeholder-frame-sighash/v1"),
        "scheme666: its model of frame transactions, unused by the kit",
    ),
    // kem-agi (agile suites).
    (Label("pqsap/kdf/v1"), "kem-agi: binds a suite's secret to the suite, key and ciphertext"),
    (Label("pqsap/tweak/v1"), "kem-agi and scheme666: the tweak"),
    (Label("pqsap/tag/v1"), "kem-agi: the view tag"),
    (Label("pqsap/note/v1"), "kem-agi: the note key"),
    (Label("pqsap/meta/v1"), "kem-agi: the key list's commitment"),
    (Label("wallet/spend"), "kem-agi: the spending key from the seed"),
    (Label("wallet/view/"), "kem-agi: a viewing key from the seed, followed by the suite's id"),
    (Label("hybrid/1"), "kem-agi: a hybrid KEM's first coins"),
    (Label("hybrid/2"), "kem-agi: a hybrid KEM's second coins"),
    (Label("mlkem1024/keygen"), "kem-agi: ML-KEM-1024's key generation coins"),
    (Label("mlkem1024/encaps"), "kem-agi: ML-KEM-1024's encapsulation coins"),
    (Label("xwing/keygen"), "kem-agi: X-Wing's key generation coins"),
    (Label("xwing/encaps"), "kem-agi: X-Wing's encapsulation coins"),
    (Label("redraw"), "kem-agi: fresh coins after a tweak out of range"),
];
