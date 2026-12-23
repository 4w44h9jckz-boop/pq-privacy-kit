# PLAN: a post-quantum kit for privacy protocols

> **This file lives on the `PLAN` branch only. The `PLAN` branch is never merged into `main` and
> never opened as a pull request.** Code, profiles and vectors land on feature branches off
> `main`.

Status: **draft v2, 2026-12-23.** v2 separates who may spend from the pool's circuit, after the
ethresear.ch post on private account abstraction (Section 5.1). v1 added a post-quantum pool shaped
like Railgun. The owner's answers up to round 3 are in Section 11. What is still open
is in Section 10, each item with a default. No kit code exists yet. `spikes/` on this branch holds
the feasibility check behind Section 5.

## TL;DR

**What.** One dev kit that a privacy protocol uses to become post-quantum, layer by layer:
viewing, spending, membership and nullifiers, proofs, aggregation and key management. Stealth
addresses, Railgun, Privacy Pools and Tornado-style pools each need a different subset, so the
kit is a set of modules plus a profile that says which ones a protocol uses.

**How.** The kit composes the existing repositories. It vendors their code, pinned by commit and
hash, and adds what none of them has: common interfaces, one key tree, protocol profiles,
TypeScript bindings and a conformance runner.

**First release (v0.1).** Rust crates, a TypeScript + Wasm package, Solidity contracts and a
conformance kit, proven end to end on **stealth addresses** and on **a pool shaped like Railgun**:
private notes, transfers to others, shield and unshield, with a new circuit that uses only hashes.

**The pool's circuit is feasible.** A transfer with 2 inputs and 2 outputs was proved and checked by
leanPCS's contract on an EVM: 3.1 s to prove on 4 vCPUs, a 386-byte proof frame and 29,704 gas for
the proof part (*checked here*, Section 5). A second proof of 0.23 s and the same gas shows who may
spend, so the device that proves the transfer does not need the spending key (Section 5.1). leanPCS is unreviewed and needs protocol changes that are
not live, so v0.1 runs on a local chain.

**State.** Phase 0 is done: this repository is now in git's SHA-1 format (Section 9). Phase 1 is next.

## 1. Sources

| short name | repository and commit read | what it gives the kit |
|---|---|---|
| scheme3 | `pq-stealth-scheme3-public`, `main` at `9e9b3bd` | ERC-8441: ML-KEM-1024 + secp256k1 ECDH per payment. Crates `core`, `ec`, `kem`, `per-payment` |
| scheme5 | `pq-stealth-scheme5-public`, `main` at `0f8a4c5` | channels and 1-byte memos, the channel option, the blob form. Crate `channel` |
| scheme666 | `pq-stealth-scheme666-public`, work branch at `9c794f9`, plan at `6c9643b` | post-quantum spending: Row M (claim, then migrate) and Row Z (zero-knowledge claim), the leanVM and leanPCS claims. Crate `spending` |
| leanPCS | `leanEthereum/leanPCS`, branch `zk-with-basic-WHIR` at `e4725d8` | the proof system for Row Z and the pool: a zero-knowledge prover and an EVM verifier contract. MIT or Apache-2.0. Its README warns that it is unreviewed |
| kem-agi | `kem-agi-4-privacy`, work branch at `1f2091e`, plan at `8140129` | KEM suites and agility, the delivery descriptor, `kem-ct`, proved Wasm modules, the wallet, the Railgun KEM swap, the checklist kit |
| private AA | the ethresear.ch post [Private account abstraction](https://ethresear.ch/t/private-account-abstraction/26517) (2026-12-22) and its draft ERC, Private Policy Keystore ([ERCs#2413](https://github.com/ethereum/ERCs/pull/2413) at `b17f7a0`) | one spending policy for all of a user's accounts and notes, read in zero knowledge. A draft, one day old when read |

The request named `pq-stealth-scheme6-public`, which was not found. The owner confirmed that
scheme666 is the one meant (D9).

**How figures are marked.** *Checked here* means run for this plan on 2026-12-23. Every other
figure is quoted from the named repository and was not re-run.

## 2. The modules

| module | question it answers | exists today | missing |
|---|---|---|---|
| **viewing** | how does a receiver learn that a payment is theirs? | ERC-8441 (scheme3); channels and blobs (scheme5); agile suites, note encryption (kem-agi) | one interface over all of them |
| **spending** | what does a sender pay, so that only the receiver can move it? | rows `0x01`, `0x02` (kem-agi); Row M `0x03`, Row Z `0xf4` (scheme666) | real leanSPHINCS (SLH-DSA stands in); a pool's note |
| **authority** | who may spend, and how is that shown without linking accounts? | one secret: Row Z's claim on leanPCS. A shared policy: the draft of private AA, with no program yet | one interface over both (Section 5.1) |
| **membership and nullifiers** | is this note in the set, and unspent? | leanPCS's Merkle membership example; the spike in `spikes/pool-circuit` | the whole module: circuit, tree and nullifier contracts |
| **proof** | which statement is proved, by which system? | Row Z on leanPCS (zero knowledge, circuit tested) and on leanVM (proved sound, not zero knowledge) | the pool statement as a specification; a prover interface |
| **aggregation** | how do signatures and proofs reach the chain, and at what cost? | leanPCS proof frame on revm; EIP-8288 cost estimates (scheme666) | an interface; gas on a chain with frame transactions |
| **keys** | how are keys derived, delegated, rotated, recovered and erased? | separate pieces in every repository | one key tree and one set of delegation rules |
| **guard** (was "policy") | what does a wallet refuse, and when does it switch? | deny lists, canaries, pause rule (kem-agi); wallet rules (scheme666) | one place that holds both |

### Which protocol needs what

| module | stealth address | Railgun-like pool (v0.1) | Privacy Pools | Tornado-style |
|---|---|---|---|---|
| viewing | yes | yes, in the note memo | yes, for transfers to others | no: the depositor keeps the note. Optional for a note backup |
| spending | an ordinary account | a note | a note | a note |
| authority | Row Z, or a shared policy | yes, in a proof of its own | yes | yes |
| membership and nullifiers | no | yes | yes, plus the association set | yes |
| proof | Row Z only | yes | yes | yes |
| aggregation | signatures and claims | proofs | proofs | proofs |
| keys | yes | yes | yes | note secrets only |

No single module is used the same way by all four. So the shared part is the interfaces, the key
tree, the profile format and the tests, and no protocol has to take a module it does not need.

## 3. What was checked before planning

All *checked here*, with Cargo 1.97.0 and git 2.43.0.

| check | result | consequence |
|---|---|---|
| Cargo git dependency on a SHA-256 repository | fails, on a local repository and on scheme666 from GitHub. The same test on scheme3 (SHA-1) works | this repository was SHA-256 too, so no wallet could depend on it by git revision. It was recreated (D2) |
| git submodule across the two formats | fails in both directions | scheme666 can only be vendored, whatever format the kit has |
| two copies of `pqsa-core` in one workspace | Cargo refuses: "two packages named `pqsa-core`" | the kit takes `core`, `ec` and `kem` once, from scheme3 |
| scheme5's `channel` on scheme3's `kem` | does not compile: `pqsa_kem::Kem` no longer exists there | one patch: an import line in 4 files |
| all six crates in one workspace, with that patch | builds; **190 of 190 tests pass**, vectors included | composing works today |
| the same six crates for `wasm32-unknown-unknown` | type-checks once `getrandom` has its `wasm_js` feature. Not run | the TypeScript package can reuse them |
| a Railgun-shaped transfer on leanPCS | proves, verifies, and is accepted by leanPCS's contract on an EVM (Section 5) | the pool's circuit can be in v0.1 |
| moving history from a SHA-256 to a SHA-1 repository | `git fast-export` into `git fast-import` keeps every commit; hashes change | this branch survives the recreation |

Reading the code also showed three mismatches that only appear when the pieces meet:

1. **No common wallet root.** scheme3 derives from a 32-byte master with HKDF-SHA-256
   (`pq-stealth/keygen/v1`), scheme666 from a wallet seed with its own HKDF salt
   (`pqsap/spend/pq-master/v1`), and kem-agi's wallet from a 32-byte seed with SHAKE256.
2. **Two derivation families.** ERC-8441 and scheme5 turn `ss` into the key offset with SHA-256
   under `pq-stealth/offset/v1`. The agile-suites profile uses SHA3-256 under `pqsap/tweak/v1`.
   The same `ss` gives different addresses, so a spending row has to know which family it is under.
3. **Row Z does not fit ERC-8441's address.** Row Z needs the receiver to publish
   `C = H(msk)`. ERC-8441's 1,634 bytes are `spending_pk ‖ viewing_pk_ec ‖ ek`, with no room for
   it. Only the agile-suites entry carries a list of spending keys. Row M works with both.

## 4. Interfaces

These are sketches for phase 1 to settle. All of them take bytes and return bytes. None reads a
chain, stores a key or opens a network connection.

```rust
/// Viewing: deliver a secret to a receiver, and find it again.
trait Viewing {
    fn send(&self, to: &ReceiverKeys, st: SenderState) -> Result<(Notification, Secret, SenderState)>;
    fn scan(&self, key: &ScanKey, st: ScanState, n: &Notification) -> Result<(Option<Found>, ScanState)>;
}

/// Spending: turn the delivered secret into something only the receiver can move.
trait Spending {
    fn target(&self, spend_pk: &[u8], s: &Secret) -> Result<Target>;       // an address or a note
    fn first_spend(&self, k: &SpendRoot, f: &Found, tx: &TxBody) -> Result<Authorization>;
    fn later_spend(&self, k: &SpendRoot, f: &Found, tx: &TxBody) -> Result<Authorization>;
}

/// Proof: one statement under one proof system.
trait Statement { type Public; type Witness; }
trait ProofSystem<S: Statement> {
    const ZERO_KNOWLEDGE: bool;
    fn prove(&self, p: &S::Public, w: &S::Witness) -> Result<Proof>;
    fn verify(&self, p: &S::Public, proof: &Proof) -> bool;
}

/// Aggregation: how an authorization reaches the chain.
trait Carrier { fn package(&self, a: &Authorization) -> Result<OnChain>; } // inline, proof frame, dependency
```

Design rules:

- **`Secret` carries its derivation family and its profile id.** This stops mismatch 2 from
  becoming a wrong address.
- **State goes in and comes out.** A channel sender must store its next counter before it sends,
  so `send` returns the new state together with the bytes.
- **`ZERO_KNOWLEDGE` is part of the type.** leanVM's Row Z proof is not zero knowledge, and the
  kit must refuse to use it where privacy depends on it.
- **Names of protocols never appear in a module**, only in profiles.

### The profile

kem-agi's `delivery-profile/v1` already describes the viewing layer, and its id is a hash of its
content. The kit adds a thin wrapper, `kit-profile/v1`:

```json
{
  "delivery":    "<delivery-profile id, or none>",
  "spending":    ["0x03"],
  "membership":  "none",
  "proof":       "none",
  "aggregation": ["inline"],
  "keys":        "<key tree id>",
  "pq_status":   { "viewing": "hybrid", "spending": "after the claim", "proof": "not used" }
}
```

The wrapper is a file format of this repository, not a proposed ERC (Q6).

## 5. The pool: a post-quantum circuit shaped like Railgun's

Railgun's contracts are marked `UNLICENSED` and its circuit relies on Groth16 and an elliptic-curve
signature. So the kit writes its own circuit and contracts, and keeps Railgun's design.

| part | Railgun today | the kit's pool |
|---|---|---|
| note | `Poseidon(npk, token, value)`, `npk = Poseidon(mpk, random)` | the same structure with keccak256 |
| spend authority | EdDSA on BabyJubJub, checked in the circuit | a 32-byte authority `A` in the note. A second proof shows that `A` approved the transaction (Section 5.1) |
| nullifier | `Poseidon(nullifyingKey, leafIndex)` | the same with keccak256 |
| membership | binary tree, depth 16 | **4-ary tree** |
| balance | sum of inputs equals sum of outputs, one token | the same |
| note delivery | classical key agreement | the agile KEM envelope, **also for a shield to someone else**, which Railgun's contract has no room for |
| proof | Groth16, one trusted setup per circuit | leanPCS, no trusted setup |

**Merkle proofs decide the size.** leanPCS's prover accepts at most 2^22 rows today. One Keccak
permutation takes about 114,000 of them, so a proof holds about 35 permutations at most. A
Keccak-256 block has room for four 32-byte children as well as two, so a 4-ary tree halves the
permutations of a path.

*Checked here* with `spikes/pool-circuit`:

| inputs, outputs | tree | leaves | permutations | rows | fits in 2^22 |
|---|---|---|---|---|---|
| 2, 2 | binary, 16 levels (Railgun's depth) | 2^16 | 44 | 5,026,674 | **no** |
| 2, 2 | 4-ary, 8 levels | 2^16 | 28 | 3,253,906 | yes |
| 2, 2 | 4-ary, 10 levels | 2^20 | 32 | 3,725,914 | yes |
| 2, 3 | 4-ary, 10 levels | 2^20 | 33 | 3,840,782 | yes |
| 2, 2 | 4-ary, 12 levels | 2^24 | 36 | 4,197,922 | no, by about 4,000 rows |
| 1, 2 | 4-ary, 16 levels | 2^32 | 25 | 2,912,977 | yes |

The second row was also proved, three times: 3.07 to 3.09 s on 4 vCPUs, about 3 GB of memory at
peak, a 386-byte proof frame, 29,704 gas. The gas covers the proof frame only, not nullifier
storage, tree inserts or token transfers. The run also refuses outputs that exceed the inputs by 1,
another spend secret, a note outside the tree, and the same proof for another transaction.

**What this does not show.** The circuit was tested on a few cases and nothing about it is proved.
leanPCS's own warnings apply. No pool contract exists. leanPCS's proofs only count once a block
aggregates their openings, which EIP-8288 only proposes.

**What the contract has to check**, because the circuit does not: each root is a known root, each
nullifier is new, no nullifier repeats inside one transfer, the digest is rebuilt with a zero
balance word, and both proofs carry the same `auth` and the same transaction.

### 5.1 Who may spend: an authority apart from the circuit

The post on private account abstraction lets one policy (a key, a multisig, a recovery rule) control
all of a user's accounts and notes. An account holds only a salted commitment to where the policy
is stored. The user proves in zero knowledge that the policy in force approved the transaction, and
replacing a lost key is one operation for everything.

That fits this pool with one change. The note commits to an opaque 32-byte authority `A` instead of
a hash of a spend secret:

```
mpk  = keccak256(label ‖ A ‖ nk)          published by the receiver; hides A
npk  = keccak256(label ‖ mpk ‖ random)    in the note, as before
auth = keccak256(salt ‖ A)                public, with a fresh salt for every spend
```

- **The pool's proof** shows the notes, the balance and that every input belongs to the `A` behind
  `auth`. It never learns how `A` is satisfied.
- **The authority's proof** shows that `A` approved this transaction. In v0.1, `A` is a hash of one
  secret, as in Row Z. Later it is the key of a policy in the keystore.
- The contract accepts the two only with the same `auth` and the same transaction.

*Checked here* (`spikes/pool-circuit`, `run-split-2026-12-23.txt`), 2 inputs, 2 outputs:

| | one proof (v1) | pool's proof | authority's proof, one secret |
|---|---|---|---|
| Keccak permutations, 2^16 leaves | 28 | 28 | 2 |
| rows, 2^16 and 2^20 leaves | 3,253,906 and 3,725,914 | 3,254,905 and 3,726,913 | 226,520 |
| proving time, 4 vCPUs | 3.07 to 3.09 s | 3.08 to 3.12 s | 0.23 s |
| frame and gas | 386 bytes, 29,704 | 386 bytes, 29,704 | 386 bytes, 29,704 |

Refused: another owner's secret, and another authority named for the same notes.

**What it gives.** The device that proves the transfer needs `A` and `nk`, not the spending secret.
So Railgun's split between signing and proving comes back, which D12 had given up. Multisig,
recovery and key changes can be added later without a new pool circuit or new notes. The same `A`
can also control stealth accounts, since `keccak256(salt ‖ A)` with `salt` from the payment's secret
has the same shape as Row Z's `acct_commit`.

**What it does not give yet.** The policy form cannot run today. It needs the policy store, a
published leanVM program, recent state roots (EIP-8272) and leanVM proofs that are zero knowledge,
which they are not (scheme666, `docs/row-z.md`). A branch of Ethereum's state tree takes too many
hashes for the kit's own circuit (*estimate:* 35 to 40 permutations for the account's part alone,
against a limit of about 35), so the kit waits for the leanVM program instead of writing one.

**Three points for the draft's authors.** They come from reading the draft at `b17f7a0`:

1. For a note, `sender_commitment` (a hash of the note's hash) and `sender_policy_hash` are public.
   Note commitments are public too, so anyone could tell which note is being spent. A fresh salted
   commitment for every spend, tied to the note inside the pool's own proof, avoids this.
2. The draft derives every salt from the owner's `secret`. When someone else creates the account or
   the note, the salt has to come from the payment's shared secret.
3. If a receiver publishes `A` so that others can pay it, everyone sees when its policy changes, and
   the escape hatch links the account to that receiver. The pool avoids both by publishing `mpk`.
   Stealth addresses need the registry's commitment form, or one more hash in the draft.

## 6. Key management

One key tree, with the existing derivations as leaves. No existing address or vector may change.

| key | who may hold it | what the holder can do |
|---|---|---|
| wallet seed | the owner, offline | everything |
| viewing keys | the owner; a scanning service, by choice | find every payment. **A holder with a quantum computer can also spend every unclaimed Row M account it has seen** (scheme666, D23) |
| one channel from counter `j` | a scanning service, by choice | see that channel from `j` on, nothing before |
| spending root (secp256k1) | the owner | sign the single classical claim |
| `pq_master` | the owner, **never delegated** | derive every per-account post-quantum key |
| `msk`, an authority of one secret (Row Z, pool) | the owner, **never delegated**, one per use | claim Row Z accounts; approve pool spends |
| the authority `A` with the nullifying key (pool) | the owner; the device that proves transfers | prove a transfer that the authority still has to approve; see which notes are spent |
| `secret` and the policy's keys (private AA, later) | the owner. `secret` can never be revoked, the keys can | `secret`: see the policy and the accounts derived from it. The keys: spend |
| nullifying key (pool) | the owner; whoever holds a full viewing key | see which of the owner's notes are spent, not spend them |
| registry authorization | the owner | change the published keys. A quantum computer can forge it while it is ECDSA, so it is the first key to rotate |

What the module has to provide:

- **Derivation.** One root, one label registry, and a test that no two labels collide or are
  prefixes of each other across the vendored repositories.
- **Delegation.** Typed capabilities, so code that asks for a scan key cannot be handed a spending
  root.
- **Rotation.** kem-agi names three choices its draft leaves open: how long a key list lives, how
  long a sender may cache it, and when an old viewing key may be deleted. The kit needs a default
  for each.
- **Recovery.** What a seed alone restores, and what it cannot. A channel key agreed in person is
  not in the seed.
- **Erasure.** Which keys to delete and when, and the conflict with recovery: whatever a seed can
  restore, a thief of the seed can restore too.

## 7. Rules

1. **Post-quantum status is stated per module.** No README, profile or package says a protocol
   "is post-quantum" while one of its modules is classical.
2. **Vendored files are never edited by hand.** `vendor/lock.json` lists each source commit and the
   SHA-256 of every file. A change is a numbered patch in `vendor/patches/` that names the upstream
   change it is waiting for.
3. **Fixes go upstream first.** The patch list should shrink, and CI prints its length.
4. **Every byte format has vectors** from a generator that does not use the kit's code.
5. **Every figure has a dated record** with the commit, the command and the inputs.
6. **A claim's falsifier is written here before the work** and is not edited after a result.
7. **Third-party code keeps its licence.** The four source repositories are Apache-2.0. Railgun's
   contracts are marked `UNLICENSED`, so scripts fetch them at a pinned commit and nothing is
   copied in. leanPCS is MIT or Apache-2.0. leanVM's licence is checked before any of its output ships.
8. **No file names a private repository**, and no key or token is committed.

## 8. Layout

```
vendor/lock.json, vendor/patches/          pins and patches
vendor/{scheme3,scheme5,scheme666,kem-agi} copied trees, each with its own vectors
crates/                                    interfaces, key tree, adapters over vendor/
circuits/                                  the pool's statement, circuit and prover on leanPCS
contracts/                                 announcer, registry, canary, accounts, the pool, verifiers
ts/                                        the TypeScript + Wasm package
profiles/                                  kit profiles and the delivery profiles they name
conformance/                               the runner, its adapters and vectors
examples/{stealth,pool}/                   the two end-to-end runs
tools/vendor.py                            fetch, patch, hash, check
```

Each vendored tree keeps its own `vectors/` directory, because scheme3 and scheme5 both have a
`section-1.json` with different contents.

## 9. Phases

| # | phase | output | done when | would show it wrong |
|---|---|---|---|---|
| 0, **done** | setup (owner) | repository recreated as SHA-1, both branches moved | a test crate depends on the kit by git revision | — |
| 1 | interfaces and profiles, on paper | Section 4 settled; kit profiles for ERC-8441, a channel, the agile suites and the pool; draft profiles for Privacy Pools and Tornado-style | all four protocols' flows are written with the interfaces alone | a module has to name a protocol, or a flow needs a step no interface has |
| 2 | vendoring | `tools/vendor.py`, lock file, first patch, CI | the 190 tests pass from vendored copies, and an edited vendored file fails CI | a source cannot be composed without editing it by hand |
| 3 | keys | the key tree, label registry, capability types | every vendored vector still passes through the tree | an existing derivation cannot be a leaf of one tree |
| 4 | stealth address, end to end | pay, pay again (channel memo), scan, claim (Row M), sweep, through the kit's interface only. On ERC-8441 first, then on the agile suites | the run passes on a chain with frame transactions | the example calls a vendored crate directly |
| 5 | the pool's circuit | the two statements of Section 5.1 as a specification, vectors from an independent generator, the circuits, a prover crate | every vector passes, and a planted fault in each constraint is caught | a 2-in-2-out transfer needs more than 2^22 rows |
| 6 | the pool, end to end | contracts for the tree, nullifiers, shield, transfer and unshield; notes delivered in the KEM envelope | Alice shields to Bob, Bob transfers to Carol, Carol unshields, on a local chain, and each contract check of Section 5 has a refusal test | a flow needs a classical key to keep funds or privacy safe |
| 7 | aggregation and accounts | the `Carrier` forms; Row Z's claim as a proof frame; pinned bytecode and gas records | gas is reproduced by one `--check` command | the same authorization cannot move between carriers unchanged |
| 8 | TypeScript + Wasm | the package, using kem-agi's proved KEM modules where they exist | all vectors pass in Node and in a browser, and it drives both examples | a KEM call reaches code other than the named module |
| 9 | conformance kit | kem-agi's checklist extended from viewing to spending, membership, proofs, keys and aggregation | it passes both examples and catches a planted fault in each module | a team has to read the runner's source to write an adapter |
| 10 | release v0.1 | tagged revision, packages, integrator guide | a fresh clone runs both examples from the guide alone | — |

**Order.** 0, 1 and 2 come first. Phase 5 can start as soon as phase 1 fixes the statement. Phase 4
needs 3, and phase 6 needs 3 and 5. Phases 7 and 8 run alongside 4 and 6. Phase 9 grows with all of
them. Proving in a browser is not part of phase 8: whether leanPCS's prover runs in Wasm is unknown.

**After v0.1**, in this order by default:

1. **Tornado-style**: the pool's circuit without values, transfers or note delivery.
2. **Privacy Pools**: the pool plus a second membership proof for the association set. At 2^22 rows
   that proof competes with the note's own path for space.
3. **The policy authority** of Section 5.1, as soon as the keystore's program is published and its
   proofs are zero knowledge. It replaces the authority's proof only.
4. **Railgun itself**: offering the circuit and the KEM envelope upstream, which is Railgun's
   decision. kem-agi's KEM swap on Railgun's real contracts stays as a regression test.

### Risks

| risk | effect | response |
|---|---|---|
| the base layer is a set of drafts (EIP-8141, EIP-8288, leanPCS) | phases 4 to 7 are rebuilt when an encoding changes | keep each draft behind one adapter; pin the draft's date in every record |
| leanPCS is one unreviewed project, and the pool's soundness rests on it | a flaw lets anyone forge a withdrawal and drain the pool | keep `ProofSystem` replaceable; no real funds before an outside review of leanPCS, the circuit and the contracts |
| the policy keystore is a day-old draft | its commitment format changes, and an authority made for v0.1 does not carry over | the pool treats `A` as opaque; no v0.1 note is promised to survive |
| the 2^22 row limit | larger trees or more inputs do not fit | 4-ary tree and several trees, as Railgun does; ask leanPCS about 2^23 |
| kem-agi's wallet cannot be vendored as it stands: one crate mixes the protocol with chain code, demos and a C build | the agile suites arrive late | start phase 4 on ERC-8441; ask kem-agi for a small `suites` library (D7) |
| copies of one crate drift, as scheme5's `kem` already has (its `core` differs only in comments) | two behaviours under one name | the lock file, and rule 3 |
| none of the sources has had outside review | the kit spreads an unreviewed bug to several protocols | mark v0.1 experimental; review is an owner's act before any mainnet use |
| each integrator picks its own profile | users under a rare profile stand out | one default profile per protocol |

### Owner's acts

Publishing packages, opening pull requests in the source repositories, commissioning a review, and contacting wallet and protocol teams.

### Phase 0 record

Done on 2026-12-23. The owner recreated the upstream and the fork in SHA-1 format, with a new initial
commit holding the same files. The commits of this branch were replayed on top of it, on the fork;
every file is identical to the old branch and only the commit hashes changed.

Checked with Cargo: a test crate that depends on this repository by git revision resolves. The same
test on the old SHA-256 repository fails with `unknown remote object format 'sha256'`.

## 10. Open questions

Each has a default that applies if it is not answered. Answered and moved to Section 11: Q1 (D7),
Q2 (D8), Q3 (D10), Q4 (D11), Q7 (D9), Q11 (D12).

- **Q5. Which chain does v0.1 target?** Viewing and channels can use today's transaction types. Row
  M, Row Z, the pool's proof and aggregation need drafts that are not live. *Default:* mainnet rules
  for the first group, a local chain with frame transactions for the second.
- **Q6. Should the kit profile become an ERC?** *Default:* no. It can be proposed after two
  protocols use it.
- **Q8. How are Rust crates released?** crates.io requires every dependency to be published there,
  and the vendored `pqsa-*` crates are marked `publish = false`. *Default:* by git revision until
  their own repositories publish them.
- **Q9. Which rotation defaults** (list lifetime, sender cache, deletion of old viewing keys)?
  *Default:* phase 3 proposes numbers with their cost in public registry writes.
- **Q10. Who integrates first after the examples?** *Default:* Kohaku, since kem-agi's KEM swap drill
  already ran in a fork of `kohaku-rs`.
- **Q12. Which pool size?** *Default:* 2 inputs, 2 outputs, 4-ary trees of 2^20 leaves, and a new
  tree when one is full.
- **Q14. Does the pool use a separate authority (Section 5.1)?** It costs one more proof (0.23 s and
  29,704 gas). It brings back signing apart from proving, and prepares multisig, recovery and key
  changes. *Default:* yes.
- **Q15. Who pays the gas of a private transfer?** The account that sends it is public, so paying
  from one's own account links it. Railgun pays a broadcaster from an extra output. *Default:* the
  local chain of v0.1 uses a throwaway account, and phase 5 also sizes 2 inputs with 3 outputs
  (3,957,067 rows at 2^20 leaves, which fits).
- **Q13. Which form of the agile-suites registry entry?** kem-agi measured 9,996,612 gas for a full
  2,825-byte entry against 129,593 for a 31-byte commitment, both on its local chain. With the
  commitment, the sender has to get the key list from somewhere else, and asking for it can reveal
  who is about to be paid. *Default:* support both; phase 4 decides which one wallets use first.

## 11. Decisions

Round 1 (2026-12-23, repository owner):

- **D1. The kit covers every layer**: spending, viewing, aggregation, key management and the rest,
  for all privacy protocols.
- **D2. The repository is recreated in SHA-1 format** while it is empty.
- **D3. The kit composes the existing repositories.** Code stays in them. The kit vendors copies
  pinned by commit and hash and adds one common interface.
- **D4. Stealth addresses and Railgun are the first two protocols** proven end to end.
- **D5. v0.1 ships four things**: Rust crates, TypeScript + Wasm, Solidity contracts and a
  conformance kit.
- **D6. This plan lives on the `PLAN` branch and is never merged.**

Round 2 (2026-12-23, repository owner). For D7 and D8 the owner asked which option is best, got the
recommendation below and confirmed it:

- **D7. One wallet SDK, and it lives in this kit** (Q1). kem-agi's own rule is that it holds KEM
  agility only, while an SDK also needs spending, pool and key code. Two SDKs would give wallets two
  interfaces. kem-agi keeps what its proofs and vectors are tied to, and splits a small `suites`
  library out of its wallet for the kit to vendor. The rest of its PLAN 15 (default profile,
  TypeScript, adapter guide, scanner, Kohaku drill) moves here.
- **D8. The agile-suites profile is the default for new receivers; ERC-8441 stays supported** (Q2).
  It can carry Row Z's commitment, it can replace a broken KEM without a new ERC, and its envelope is
  the one the pool uses, so both protocols share one delivery layer. Against it: the draft is not
  filed, has no `schemeId`, and its code is not yet a library. So the first end-to-end run uses
  ERC-8441, which composes today.
- **D9. scheme666 is the repository meant by "scheme6"** (Q7).
- **D10. "Aggregation" means signatures and proofs aggregated by the block** (Q3), as in EIP-8288 and
  leanPCS. Batching one user's stealth claims is refused, because it links their accounts. Scanning
  for many users is a deployment choice outside the kit.
- **D11. v0.1 also upgrades the pool's circuit** (Q4). It has to resemble Railgun, with the Merkle
  proof as the main part. The kit writes its own circuit and contracts (Section 5). This changes D4:
  the second protocol is a Railgun-like pool, not Railgun's deployed contracts.

Round 3 (2026-12-23, repository owner):

- **D12. The device that proves may hold the pool's spend secret** (Q11). In Railgun a hardware
  wallet signs and another device proves. With a hash-based secret, whoever proves can spend, so v0.1
  gives up that split and says so in the pool's profile and guide. *Later the same day:* Section 5.1
  gets the split back without a signature inside the circuit. The permission stands, but the design
  no longer needs it if Q14 is accepted.
