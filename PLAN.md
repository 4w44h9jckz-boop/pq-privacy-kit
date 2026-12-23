# PLAN: a post-quantum kit for privacy protocols

> **This file lives on the `PLAN` branch only. The `PLAN` branch is never merged into `main` and
> never opened as a pull request.** Code, profiles and vectors land on feature branches off
> `main`.

Status: **draft v0, 2026-12-23.** It records the owner's first answers (Section 10) and lists what
is still open, each with a default (Section 9). Nothing is built yet.

## TL;DR

**What.** One dev kit that a privacy protocol uses to become post-quantum, layer by layer:
viewing, spending, membership and nullifiers, proofs, aggregation and key management. Stealth
addresses, Railgun, Privacy Pools and Tornado-style pools each need a different subset, so the
kit is a set of modules plus a profile that says which ones a protocol uses.

**How.** The kit composes the existing repositories. It vendors their code, pinned by commit and
hash, and adds what none of them has: common interfaces, one key tree, protocol profiles,
TypeScript bindings and a conformance runner.

**First release (v0.1).** Rust crates, a TypeScript + Wasm package, Solidity contracts and a
conformance kit, proven end to end on **stealth addresses** and **Railgun**.

**What v0.1 will not be.** Railgun's v0.1 covers viewing and keys only. Its spend key and its
Groth16 proof stay classical until it has a new circuit, so a quantum computer could still take
the pool's funds. Every profile therefore states its post-quantum status module by module
(Section 6, rule 1).

**First step.** The owner recreates this repository in git's SHA-1 format (Section 3).

## 1. Sources

| short name | repository and commit read | what it gives the kit |
|---|---|---|
| scheme3 | `pq-stealth-scheme3-public`, `main` at `9e9b3bd` | ERC-8441: ML-KEM-1024 + secp256k1 ECDH per payment. Crates `core`, `ec`, `kem`, `per-payment` |
| scheme5 | `pq-stealth-scheme5-public`, `main` at `0f8a4c5` | channels and 1-byte memos, the channel option, the blob form. Crate `channel` |
| scheme666 | `pq-stealth-scheme666-public`, work branch at `9c794f9`, plan at `6c9643b` | post-quantum spending: Row M (claim, then migrate) and Row Z (zero-knowledge claim), the leanVM and leanPCS claims. Crate `spending` |
| kem-agi | `kem-agi-4-privacy`, work branch at `1f2091e`, plan at `8140129` | KEM suites and agility, the delivery descriptor, `kem-ct`, proved Wasm modules, the wallet, the Railgun KEM swap, the checklist kit |

The request named `pq-stealth-scheme6-public`, which was not found. scheme666 holds the spending
layer that the other repositories call scheme 6, so this plan uses it (Q7).

**How figures are marked.** *Checked here* means run for this plan on 2026-12-23. Every other
figure is quoted from the named repository and was not re-run.

## 2. The modules

| module | question it answers | exists today | missing |
|---|---|---|---|
| **viewing** | how does a receiver learn that a payment is theirs? | ERC-8441 (scheme3); channels and blobs (scheme5); agile suites, note encryption (kem-agi) | one interface over all of them |
| **spending** | what authorizes moving the funds, and how does it become post-quantum? | rows `0x01`, `0x02` (kem-agi); Row M `0x03`, Row Z `0xf4` (scheme666) | real leanSPHINCS (SLH-DSA stands in); a pool's spend key |
| **membership and nullifiers** | is this note in the set, and unspent? | nothing in Rust; leanPCS's own Merkle membership example, which scheme666 cites | the whole module |
| **proof** | which statement is proved, by which system? | Row Z on leanPCS (zero knowledge, circuit tested) and on leanVM (proved sound, not zero knowledge) | a pool statement; a prover interface |
| **aggregation** | how do signatures and proofs reach the chain, and at what cost? | leanPCS proof frame on revm; EIP-8288 cost estimates (scheme666) | an interface; gas on a chain with frame transactions |
| **keys** | how are keys derived, delegated, rotated, recovered and erased? | separate pieces in every repository | one key tree and one set of delegation rules |
| **policy** | what does a wallet refuse, and when does it switch? | deny lists, canaries, pause rule (kem-agi); wallet rules (scheme666) | one place that holds both |

### Which protocol needs what

| module | stealth address | Railgun | Privacy Pools | Tornado-style |
|---|---|---|---|---|
| viewing | yes | yes, in the note memo | yes, for transfers to others | no: the depositor keeps the note. Optional for a note backup |
| spending | an ordinary account | a key checked in the circuit | a secret checked in the circuit | a secret checked in the circuit |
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
| Cargo git dependency on a SHA-256 repository | fails, on a local repository and on scheme666 from GitHub. The same test on scheme3 (SHA-1) works | this repository is SHA-256 too, so no wallet could depend on it by git revision. Recreate it (D2) |
| git submodule across the two formats | fails in both directions | scheme666 can only be vendored, whatever format the kit has |
| two copies of `pqsa-core` in one workspace | Cargo refuses: "two packages named `pqsa-core`" | the kit takes `core`, `ec` and `kem` once, from scheme3 |
| scheme5's `channel` on scheme3's `kem` | does not compile: `pqsa_kem::Kem` no longer exists there | one patch: an import line in 4 files |
| all six crates in one workspace, with that patch | builds; **190 of 190 tests pass**, vectors included | composing works today |
| the same six crates for `wasm32-unknown-unknown` | type-checks once `getrandom` has its `wasm_js` feature. Not run | the TypeScript package can reuse them |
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

## 5. Key management

One key tree, with the existing derivations as leaves. No existing address or vector may change.

| key | who may hold it | what the holder can do |
|---|---|---|
| wallet seed | the owner, offline | everything |
| viewing keys | the owner; a scanning service, by choice | find every payment. **A holder with a quantum computer can also spend every unclaimed Row M account it has seen** (scheme666, D23) |
| one channel from counter `j` | a scanning service, by choice | see that channel from `j` on, nothing before |
| spending root (secp256k1) | the owner | sign the single classical claim |
| `pq_master` | the owner, **never delegated** | derive every per-account post-quantum key |
| `msk` (Row Z) | the owner, **never delegated** | claim Row Z accounts |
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

## 6. Rules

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
   copied in. Licences of leanPCS and leanVM are checked before any of their output ships.
8. **No file names a private repository**, and no key or token is committed.

## 7. Layout

```
vendor/lock.json, vendor/patches/          pins and patches
vendor/{scheme3,scheme5,scheme666,kem-agi} copied trees, each with its own vectors
crates/                                    interfaces, key tree, adapters over vendor/
contracts/                                 announcer, registry, canary, accounts, claim verifier
ts/                                        the TypeScript + Wasm package
profiles/                                  kit profiles and the delivery profiles they name
conformance/                               the runner, its adapters and vectors
examples/{stealth,railgun}/                the two end-to-end runs
tools/vendor.py                            fetch, patch, hash, check
```

Each vendored tree keeps its own `vectors/` directory, because scheme3 and scheme5 both have a
`section-1.json` with different contents.

## 8. Phases

| # | phase | output | done when | would show it wrong |
|---|---|---|---|---|
| 0 | setup (owner) | repository recreated as SHA-1, this branch moved, Q1 to Q5 answered | a test crate depends on the kit by git revision | — |
| 1 | interfaces and profiles, on paper | Section 4 settled; kit profiles for ERC-8441, a channel, the agile suites and Railgun; draft profiles for Privacy Pools and Tornado-style | all four protocols' flows are written with the interfaces alone | a module has to name a protocol, or a flow needs a step no interface has |
| 2 | vendoring | `tools/vendor.py`, lock file, first patch, CI | the 190 tests pass from vendored copies, and an edited vendored file fails CI | a source cannot be composed without editing it by hand |
| 3 | keys | the key tree, label registry, capability types | every vendored vector still passes through the tree | an existing derivation cannot be a leaf of one tree |
| 4 | stealth address, end to end | pay (ERC-8441), pay again (channel memo), scan, claim (Row M), sweep, through the kit's interface only | the run passes on a chain with frame transactions | the example calls a vendored crate directly |
| 5 | Railgun, end to end | kem-agi's KEM swap driven by the kit, on Railgun's unchanged contracts, with real proofs | all 30 of kem-agi's Railgun checks pass through the kit | the kit needs a change to Railgun's contracts or circuits |
| 6 | aggregation and contracts | the `Carrier` forms; Row Z's claim as a proof frame; contracts with pinned bytecode and gas records | gas is reproduced by one `--check` command | the same authorization cannot move between carriers unchanged |
| 7 | TypeScript + Wasm | the package, using kem-agi's proved KEM modules where they exist | all vectors pass in Node and in a browser, and phase 5 runs on it | a KEM call reaches code other than the named module |
| 8 | conformance kit | kem-agi's checklist extended from viewing to spending, keys and aggregation | it passes both examples and catches a planted fault in each module | a team has to read the runner's source to write an adapter |
| 9 | release v0.1 | tagged revision, packages, integrator guide | a fresh clone runs both examples from the guide alone | — |

**Order.** 0, 1 and 2 come first. Then 3. After 3, phases 4, 6 and 7 can run in parallel. Phase 5
needs the parts of 7 that Railgun's JavaScript engine calls. Phase 8 grows alongside 4 to 7.

**After v0.1**, in this order by default:

1. **A Tornado-style pool on a hash-based proof.** Its statement (a Merkle opening plus a preimage)
   is close to leanPCS's own membership example, so it is the smallest real test of the membership,
   nullifier and proof modules.
2. **Privacy Pools**, which adds the association set and encrypted notes to the same statement.
3. **Railgun's own spend key and proof**, which need a new circuit and new contracts.

### Risks

| risk | effect | response |
|---|---|---|
| the base layer is a set of drafts (EIP-8141, EIP-8288, leanPCS) | phases 4 and 6 are rebuilt when an encoding changes | keep each draft behind one adapter; pin the draft's date in every record |
| kem-agi's wallet cannot be vendored as it stands: one crate mixes the protocol with chain code, demos and a C build | the agile suites arrive late | start phase 4 on ERC-8441; wait for the `sdk/` crate of kem-agi's PLAN 15.2 (Q1) |
| copies of one crate drift, as scheme5's `kem` already has (its `core` differs only in comments) | two behaviours under one name | the lock file, and rule 3 |
| none of the sources has had outside review | the kit spreads an unreviewed bug to several protocols | mark v0.1 experimental; review is an owner's act before any mainnet use |
| each integrator picks its own profile | users under a rare profile stand out | one default profile per protocol |

### Owner's acts

Recreating the repository, choosing the default profile, publishing packages, opening pull requests
in the source repositories, commissioning a review, and contacting wallet and protocol teams.

### Phase 0 in commands

Create the new repository empty and in the default format. From a clone of this one, with
`../kit-sha1` as the clone of the new one:

```bash
git fast-export --signed-tags=strip main PLAN | git -C ../kit-sha1 fast-import
```

```bash
git -C ../kit-sha1 push origin main PLAN
```

Keep the old repository under another name until the new one is checked.

## 9. Open questions

Each has a default that applies if it is not answered. Q1 to Q5 change what gets built first.

- **Q1. Who builds the wallet SDK?** kem-agi's PLAN 15 plans an SDK, TypeScript bindings, an adapter
  guide and a scanner, which overlaps this kit. *Default:* 15.1 (default profile) and 15.2 (`sdk/`)
  stay in kem-agi and are vendored; 15.3 to 15.6 move here.
- **Q2. Which viewing layer is the default for stealth addresses: ERC-8441 or the agile-suites
  profile?** Only the second can carry Row Z (Section 3). *Default:* build on ERC-8441 first, since
  it composes today, and make the agile-suites profile the default once `sdk/` exists.
- **Q3. What does "aggregation" cover?** (a) signatures and proofs aggregated by the block, as in
  EIP-8288 and leanPCS; (b) one user batching several notes or claims; (c) a service scanning for
  many users. *Default:* (a) only. (b) links a user's stealth accounts, so for stealth addresses it
  is refused. (c) is a deployment choice outside the kit.
- **Q4. Is viewing and keys enough for Railgun in v0.1?** *Default:* yes, with its classical modules
  labelled as such.
- **Q5. Which chain does v0.1 target?** Viewing, channels and Railgun's KEM swap can use today's
  transaction types. Row M, Row Z and aggregation need drafts that are not live. *Default:* mainnet
  rules for the first group, a local chain with frame transactions for the second.
- **Q6. Should the kit profile become an ERC?** *Default:* no. It can be proposed after two
  protocols use it.
- **Q7. Is scheme666 the repository meant by "scheme6"?** *Default:* yes.
- **Q8. How are Rust crates released?** crates.io requires every dependency to be published there,
  and the vendored `pqsa-*` crates are marked `publish = false`. *Default:* by git revision until
  their own repositories publish them.
- **Q9. Which rotation defaults** (list lifetime, sender cache, deletion of old viewing keys)?
  *Default:* phase 3 proposes numbers with their cost in public registry writes.
- **Q10. Who integrates first after the examples?** *Default:* Kohaku, since kem-agi's KEM swap drill
  already ran in a fork of `kohaku-rs`.

## 10. Decisions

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
