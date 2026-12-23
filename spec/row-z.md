# Row Z

Row `0xf4` pays an account that a zero-knowledge proof opens. Neither the receiver's key nor the payment's
secret appears on chain, and the proof does not link two payments to one receiver. scheme666 specifies the
row's values and calls the row experimental. The kit adds the account contract, the circuit, the proof
system and the wallet side (`crates/spending/src/row_z.rs`), and runs the row end to end in
`examples/stealth`. Row Z is in no profile yet: its account and its proof follow drafts that have not
settled.

## Values

```text
msk          HKDF-SHA-256(salt "pqsap/spend/zk-msk/v1", ikm = wallet seed)                 scheme666
C            keccak256(label("pqsap/spend/zk-c/v1") ‖ msk)                                scheme666
acct_commit  keccak256(label("pqsap/spend/zk-acct/v1") ‖ C ‖ ss)                          scheme666
initcode     constructor (12 B) ‖ runtime (137 B) ‖ 0x20 0x40 ‖ PIOP ‖ 0^12 ‖ acct_commit
account      keccak256(0xff ‖ FACTORY ‖ 0^32 ‖ keccak256(initcode))[12:]                    EIP-7997, salt 0
K            leanSPHINCS, keygen(account_seed(pq_master, ss)) under "pqkit/row-z/leanSPHINCS/v1"
R            keccak256(label("pqkit/row-z/key/v1") ‖ word(chain id) ‖ word(account) ‖ K)
```

`label(s)` is the ASCII text zero-padded to 32 bytes. `ss` is the payment's secret in the agile suites'
family `pqsap/v1`. `FACTORY` is EIP-7997's, at `0x4e59b44847b379578588920cA78FbF26c0B4956C`. `PIOP` is the
row's PIOP contract, at `0xb2be8e5ff950a007ae689d00096641b7c9fd2626`: there the factory deploys, with salt 0,
the constructor followed by the PIOP's code. A test builds the circuit and checks that address.
`account_seed` is Row M's derivation from the post-quantum master. Its label of its own makes `K` unrelated
to Row M's key for the same secret.

The receiver lists `C` in its agile meta-address as `0xf4 ‖ 0x0020 ‖ C`, before every other row
(`Wallet::agile_with_row_z`). The vendored decoder skips the entry and reads the others as before. A sender
computes the account from `C` and `ss` and pays it. Nothing is deployed there until the receiver opens it.

## The account

`contracts/build/RowZAccount.json` holds the constructor and the runtime as listings, and
`tools/contracts.py` assembles and checks both. The constructor returns the initcode after its own 12
bytes. The runtime reads the 66 bytes after it, which hold the leanPCS claim's lengths and key and
`acct_commit`:

- With empty calldata it stops, so the account takes ether like any other.
- In a `VERIFY` frame whose data is a 40-byte key `K`, it computes `R` and then asks `HASCLAIM` for two
  claims:
  - under `LEANPCS_VERIFIER`: `0x20 0x40 ‖ PIOP ‖ 0^12 ‖ acct_commit ‖ R`;
  - under the leanSPHINCS verifier: `0x28 0x28 ‖ K ‖ 0^40`, which is `K`'s signature of the signature
    hash.

  If both hold, it runs `APPROVE(3)` (execution and payment).
- Anything else reverts.

Its validation takes 454 gas on the local chain.

## The statement, the circuit and the proof

Public: `acct_commit` and `R`. Private: `msk` and `ss`. The relation is scheme666's:
`acct_commit = keccak256(label("pqsap/spend/zk-acct/v1") ‖ keccak256(label("pqsap/spend/zk-c/v1") ‖ msk) ‖ ss)`.
The circuit takes `R` as 256 free bits, as the pool's circuits take their bound. That makes `R` one of the
statement's two public words, and the proof is made for it.

| | |
|---|---|
| circuit | 2 Keccak-f permutations, 226,770 rows of 2^18, on the builder the pool's circuits use (`pqkit-leanpcs`) |
| proof | leanPCS v5z (transcript `membership-v5d`): a 386-byte frame and a statement file of 1,197,986 bytes |
| proving | 0.6 s on 4 vCPUs with `-C target-cpu=native` |
| PIOP contract | 4,654 bytes, deployed by the factory in 1,056,192 gas, once per chain |
| on chain | the leanPCS frame takes 13,749 gas, plus `PCS_GAS` (5,000) |

The proof system implements `ZeroKnowledge` with the reference the pool's systems give: leanPCS,
`docs/membership/V5Z160.md` §5.

## A transaction from the account

```text
PROOF   LEANPCS_VERIFIER  key PIOP ‖ 0^12, message acct_commit ‖ R
PROOF   leanSPHINCS       key K, message the signature hash
DEFAULT FACTORY           0^32 ‖ initcode                        (the first transaction only)
VERIFY  the account       K
SENDER  ...
```

`RowZ::designate` makes the proof once per account. It does not depend on the transaction, so the same
proof goes with every transaction from the account. `RowZ::sign` signs each one with `K`. Anyone who has seen
the proof can send it again, but without `K`'s signature the account refuses. The first transaction has
nonce 0. Creating the account sets the nonce to 1 and the approval to 2. EIP-8141's draft keeps a
transaction that deploys its sender out of the public mempool.

Dave's opening in `examples/stealth`, which deploys the account and sweeps it:

| frame | gas |
|---|---|
| leanPCS proof | 13,749 |
| leanSPHINCS signature | 23,600 |
| the factory's deploy | 75,445 |
| the account's validation | 454 |
| the sweep | 2,600 |
| **the transaction**, inline / aggregated | **397,296 / 178,915**, 7,726 / 956 bytes |

Inline, the floor on the signature's 6,772 bytes sets the gas. Aggregated, the signature goes to the
block's aggregate, and the leanPCS frame stays.

## Where this departs from the drafts

- **The address.** scheme666 gives Row Z a codeless address in EIP-26508's form, which the first
  transaction claims by installing a key. EIP-8141's draft has no codeless accounts, so the kit deploys a
  contract through EIP-7997's factory.
- **What the proof is bound to.** scheme666's claim digest holds the claim transaction's signature hash
  and the key it installs. An account's code cannot read the signature hash (`TXPARAM` does not return
  it), so it cannot ask for a proof bound to it. leanPCS's v5z statement could not carry it anyway: its
  public values are two 32-byte words, and the hash is 40 bytes. The account takes the draft's other route
  instead: a candidate key from the `VERIFY` frame's data, which the signature hash covers. The proof
  designates `K` for one account on one chain, and `K` signs.
- **A second key.** The cost is one leanSPHINCS signature per transaction. A form without it needs a
  leanPCS statement that takes the signature hash as its message.

## Tests

- `crates/spending/tests/row_z.rs` runs the circuit on scheme666's four Row Z vectors. A fault planted in
  each constraint is caught: `acct_commit` without `ss` gets a vector wrong; a free `C` accepts the
  sender's cheat (it knows `C` and `ss`, not `msk`), which the real circuit refuses. A proof verifies for
  its account and `R`, and is refused for another of either. The tests also check the PIOP's address and
  that each account and chain gets a key of its own.
- `crates/keys/tests/tree.rs` derives `msk` and `C` from the vectors' wallet seeds.
- `examples/stealth/tests/row_z.rs`, in both carrier forms, refuses:
  - Dave's proof with another key in `VERIFY`, as a thief who saw the proof would send it;
  - the proof without the signature;
  - the signature without the proof;
  - a 39-byte key.

  None of these changes the chain. Then Dave sends twice with one proof: the first transaction deploys
  the account, the second does not. The account takes ether and refuses any other call.
- `crates/devchain/tests/accounts.rs` checks the chain's side: the factory deploys where `CREATE2` says,
  an account approves with `APPROVE` in its first transaction, and approvals that do not hold are
  refused.
