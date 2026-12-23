# PLAN: a post-quantum kit for privacy protocols

> **This file lives on the `PLAN` branch only. The `PLAN` branch is never merged into `main` and
> never opened as a pull request.** Code, profiles and vectors land on feature branches off
> `main`.

Status: **draft v3, 2026-12-23.** v3 adds private lookups for key lists and channel payments, and the
blob form of a channel (Sections 2 and 6.2), records phases 2 to 7, and proposes rotation defaults
(Section 6.1). v2 separated who may spend from the pool's circuit, after the ethresear.ch post on private
account abstraction (Section 5.1). v1 added a post-quantum pool shaped like Railgun. The owner's answers up
to round 4 are in Section 11. What is still open is in Section 10, each item with a default. Kit code so
far: interfaces, and viewing, spending, keys and lookups on the vendored code; a frame-transaction
carrier, a local chain with leanPCS proof frames, the stealth run of phase 4, the pool's circuits,
contract and run of phases 5 and 6, and phase 7's two carrier forms, Row Z's account and the gas records.
`spikes/` on this branch
holds the feasibility check behind Section 5.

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

**State.** Phases 0 to 3 are done: the repository is in git's SHA-1 format, the interfaces and
profiles are written and tested (Section 4), the sources are vendored and checked by CI, and one wallet
seed derives every key (Section 6). Phase 4 is done: on a local chain with EIP-8141's frame transactions,
Alice pays Bob three ways and Carol once, and both find, claim and sweep every payment through the kit
alone. Phases 5 and 6 are done: the pool's two circuits prove on leanPCS, and on the same chain Alice
shields to Bob, Bob pays Carol and Carol withdraws, each transfer with a transfer proof and an approval
proof, and twelve refusal tests. Phase 7 is done: a transaction carries its leanSPHINCS proofs inline
or in the block's aggregate with the same authorizations, a Row Z account opens with a leanPCS proof, and
one command checks every transaction's gas and length and every contract's code. Phase 8, TypeScript and
Wasm, is next.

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
| **retrieval** (added in v3) | how does a wallet read a key list or a channel's payments without saying whose? | nothing in the sources. ChalametPIR, a keyword PIR (BSD-3-Clause, a research prototype) | rows checked against a root; queries padded in number and time (Section 6.2) |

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
| retrieval | key lists; a channel's payments | the receiver's key list; later the path of one's own note | as the pool | no |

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

Settled in phase 1. The traits are in `crates/interfaces`, and `spec/interfaces.md` and
`spec/profiles.md` explain them (branch `claude/sleepy-turing-p4zkto` until it is merged). Four flows
run through the traits alone as tests: a stealth address, a pool shaped like Railgun, a pool with an
association set and a fixed-amount pool. The modules behind those tests are toys.

Writing the flows changed the first sketch in six places. The main ones: sending needs two steps,
because the note is sealed to an address that depends on the secret; an account and a note need
different spending traits; and who may spend became a module of its own (Section 5.1).

Design rules:

- **`Secret` carries its derivation family.** This stops mismatch 2 from becoming a wrong address.
- **State goes in and comes out.** A channel sender must store its next counter before it sends, so a
  notification is only released after the caller has saved the state.
- **Zero knowledge is part of the type.** leanVM's Row Z proof is not zero knowledge, and code that
  needs privacy does not compile with it.
- **Names of protocols never appear in a module**, only in profiles.

**Profiles.** kem-agi's `delivery-profile/v1` describes the viewing layer, and its id is a hash of its
content. `kit-profile/v1` adds the other modules. It is a file format of this repository, not a proposed
ERC (Q6). `tools/check_profiles.py` computes from the parts what a profile needs and whether it is
post-quantum, and refuses a file that promises more.

**Two gaps in the source drafts.** They were met while writing the profiles, and the kit's own delivery
profiles work around both:

1. kem-agi's delivery profile lists spending schemes `0x01` and `0x02`, so a sender skips Row M's
   `0x03`. Adding it gives the profile a new id.
2. The agile envelope seals the note to `address(spend_pk + tweak * G)`, which does not exist when the
   listed key is a hash, as in Row Z. Sealing it to the paid address gives the same value for today's
   rows and works for both.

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

Done in phase 3 (`crates/keys`, `spec/interfaces.md`): the root is a 64-byte wallet seed, because
scheme666 already derives Row M's and Row Z's roots from one. Every other module gets a leaf,
`HKDF-SHA-256(salt "pqkit/keys/v1", seed, info = label)`, and starts where its own repository says its
input comes from: scheme3's `keygen_seed`, kem-agi's `Receiver::from_seed`, and the pool's `msk`, `nk`
and viewing keys, apart from the accounts'. The label registry lists 48 labels with where each is used.

### 6.1 Rotation defaults (Q9)

Proposed, with their cost, for the agile suites' key list:

| choice | default | why, and what it costs |
|---|---|---|
| how long a key list lives | 1 year | renewing is a write of the 31-byte commitment, 129,593 gas, against 9,996,612 for the full entry (kem-agi, its local chain). The wallet renews 30 days before the end, and a sender's guard refuses a list past it |
| how long a sender may cache it | 7 days | then it reads the list again through a private lookup, so a sender learns of a rotation within a week, and the server learns nothing new about whom it pays. A changed list goes through the guard's comparison with the last trusted one |
| when an old viewing key may be deleted | 7 days after the new list is written, plus one day, once the scanner has passed that block and every payment found has its secret stored or swept | senders may pay the old list until their cache runs out. Before that, deleting it loses payments |

A new list takes the next epoch: `info = label ‖ u32be(epoch)` for epochs from 1, and the label alone
for epoch 0, which is the leaf as it is today. Deleting an old key protects against a stolen device, not
a stolen seed, which derives every epoch again.

**Recovery.** The seed restores every leaf, so every key list, every account found by scanning, and
every pool note found with the pool's viewing keys. It does not restore a channel agreed in person; a
channel opened by an ERC-8441 payment comes back by scanning that payment again, unless its blob was
pruned (after about 18 days), in which case the sender has to deliver it again.

### 6.2 Private lookups, channels and the blob form (added in v3)

A sender has to read a receiver's key list, and a receiver has to read the payments of its channels.
Asked of a public server, both questions say who pays whom. **Private lookups** (`crates/pir`) answer
them with a keyword PIR: the server holds a table, the client asks for a key and learns its row or that
there is none, and the server cannot tell which key was asked.

- **Rows are checked.** Every row carries its path to a root that the client trusts from elsewhere:
  its own node, or two servers that would both have to lie. A server can deny that a key exists but
  cannot make up a value. With the commitment form of the registry entry, the list is also checked
  against the receiver's on-chain commitment.
- **Cost, *checked here*** (release build, 4 vCPUs, ChalametPIR 0.8.0): 16,384 rows of 1,634 bytes
  need an 11.0 MB hint once, then 82 KB up and 6.2 KB down per query, 64 ms on the client and 8 ms on
  the server. Building the table takes 64 s.
- **Limits.** The server still sees how many queries arrive and when, so a wallet sends the same
  number at fixed times. Lookups do not help a receiver find its own payments by viewing key: every
  announcement has to be tried. They do help channels, because a receiver knows the addresses its
  channels will pay next and can look those up.

**Channels** (scheme5's pairwise memos) are a viewing module of their own (`viewing::channel`). An
ERC-8441 payment can open one, and later payments on it are 1-byte memos found by address.

**The blob form** moves ERC-8441 ciphertexts into a blob: the announcement keeps the ephemeral key, the
blob's versioned hash and an index; 80 ciphertexts fit in one blob. It is a carriage, not a viewing
module: the receiver reads the blob, puts the ciphertext back into the notification, and scans it as
any other. Blobs are pruned after about 18 days, so a receiver that scans later needs the ciphertext
from elsewhere.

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
| 1, **done** | interfaces and profiles, on paper | Section 4 settled; kit profiles for ERC-8441, a channel, the agile suites and the pool; draft profiles for Privacy Pools and Tornado-style | all four protocols' flows are written with the interfaces alone | a module has to name a protocol, or a flow needs a step no interface has |
| 2, **done** | vendoring | `tools/vendor.py`, lock file, first patch, CI | the 190 tests pass from vendored copies, and an edited vendored file fails CI | a source cannot be composed without editing it by hand |
| 3, **done** | keys | the key tree, label registry, capability types | every vendored vector still passes through the tree | an existing derivation cannot be a leaf of one tree |
| 4, **done** | stealth address, end to end | pay, pay again (channel memo), scan, claim (Row M), sweep, through the kit's interface only. On ERC-8441 first, then on the agile suites. The key list and the channel's payments read through private lookups; one payment in the blob form | the run passes on a chain with frame transactions | the example calls a vendored crate directly |
| 5, **done** | the pool's circuit | the two statements of Section 5.1 as a specification, vectors from an independent generator, the circuits, a prover crate | every vector passes, and a planted fault in each constraint is caught | a 2-in-2-out transfer needs more than 2^22 rows |
| 6, **done** | the pool, end to end | contracts for the tree, nullifiers, shield, transfer and unshield; notes delivered in the KEM envelope | Alice shields to Bob, Bob transfers to Carol, Carol unshields, on a local chain, and each contract check of Section 5 has a refusal test | a flow needs a classical key to keep funds or privacy safe |
| 7, **done** | aggregation and accounts | the `Carrier` forms; Row Z's claim as a proof frame; pinned bytecode and gas records | gas is reproduced by one `--check` command | the same authorization cannot move between carriers unchanged |
| 8 | TypeScript + Wasm | the package, using kem-agi's proved KEM modules where they exist | all vectors pass in Node and in a browser, and it drives both examples | a KEM call reaches code other than the named module |
| 9 | conformance kit | kem-agi's checklist extended from viewing to spending, membership, proofs, keys and aggregation | it passes both examples and catches a planted fault in each module | a team has to read the runner's source to write an adapter |
| 10 | release v0.1 | tagged revision, packages, integrator guide | a fresh clone runs both examples from the guide alone | — |

**Order.** 0, 1 and 2 come first. Phase 5 can start as soon as phase 1 fixes the statement. Phase 4
needs 3, and phase 6 needs 3 and 5. Phases 7 and 8 run alongside 4 and 6. Phase 9 grows with all of
them. Proving in a browser is not part of phase 8: whether leanPCS's prover runs in Wasm is unknown.

**After v0.1**, in this order by default:

1. **Tornado-style**: the pool's circuit without values, transfers or note delivery.
2. **Privacy Pools**: the pool plus a second membership proof for the association set. By
   the formula in `spec/interfaces.md`, 1 input and 2 outputs with two trees of 2^20 leaves take 32
   permutations, as many as the pool's transfer, so it should fit. Not built.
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

### What the drafts say now (read 2026-12-23)

- **EIP-8141's master draft has proof frames and a set-key call.** Its signature hash is
  `SHAKE256(0x06 ‖ rlp(tx with proofs elided), 40)`, 40 bytes, of which the transaction hash is the first
  32. The default code installs a new key with `0x01 ‖ verifier ‖ key`, proved by the old key and the new
  in the same transaction. It names a secp256k1 verifier and a leanSPHINCS verifier (40-byte keys and
  messages, 6,772-byte signatures, 23,500 gas). The kit's `TxDigest` became 40 bytes.
- **leanSPHINCS exists in Rust**, in leanPCS (`crates/upstream/lean_sphincs`). Row M uses it instead of
  scheme666's SLH-DSA stand-in. Key generation takes 1.3 s; one key signs at most 130,687 times.

### Phase 7 record

Done on 2026-12-23, at `82dc786`. What the phase added:

- **Two carrier forms** (`carrier::frame::Form`). Inline, every proof is in its frame. Aggregated, each
  leanSPHINCS proof frame is carried elided and its proof goes beside the transaction in
  `rlp([tx, [[record, proof], ...]])`, the content of EIP-8288's wrapper in mode 0. Both forms have the
  same signature hash and transaction hash. The local chain includes a block of wrappers:
  - it checks each proof once;
  - the proven records must be exactly those the block's transactions depend on (EIP-8288's union check);
  - each stripped frame pays 30,000 gas, as a leanPCS frame pays `PCS_GAS`.

  Only leanSPHINCS proofs are stripped. A secp256k1 proof is 65 bytes, and a leanPCS frame is what its PIOP
  contract runs on. Where the drafts give no encoding for a record, the kit's is in `spec/interfaces.md`.
- **Accounts with code.** On the local chain, `APPROVE` works in a `VERIFY` frame and reverts elsewhere,
  and EIP-7997's factory is at genesis.
- **Row Z's claim as a proof frame** (`spec/row-z.md`):
  - A sender pays row `0xf4` to an address that the factory would deploy from `C` and the payment's
    secret. The receiver lists `C` first in its agile meta-address.
  - The 137-byte account opens with a leanPCS proof of `msk` and `ss`: 2 Keccak-f, 226,770 rows of 2^18,
    0.6 s, and a 1.2 MB statement file.
  - The proof designates a leanSPHINCS key `K` for that account on that chain, and `K` signs every
    transaction.
- **Records.** `examples/records/records.json` holds the gas and length of every transaction of both
  examples in both forms, and the code of the ten contracts they use.
  `RUSTFLAGS="-C target-cpu=native" cargo run --release -p pqkit-records -- --check` reproduces them, and CI
  runs it. Lengths and code match exactly. Gas matches within 0.1%, because fresh randomness in calldata
  changes the number of zero bytes; the largest change seen was 48 gas.

| step | inline | aggregated |
|---|---|---|
| claiming a Row M account | 356,440 gas, 7,182 bytes | 124,224 gas, 411 bytes |
| sweeping it | 344,744 gas, 6,983 bytes | 77,821 gas, 210 bytes |
| Dave opens a Row Z account and sweeps it | 397,296 gas, 7,726 bytes | 178,915 gas, 956 bytes |
| Bob pays Carol in the pool | 377,178 gas, 4,013 bytes | the same, within 0.1% |

The Row Z PIOP contract is deployed once per chain, for 1,056,192 gas. A pool transfer carries leanPCS
frames only, so its two forms cost the same.

**Departures from the drafts.**

- scheme666 gives Row Z a codeless address (EIP-26508). EIP-8141's draft has no codeless accounts, so the
  kit deploys a contract through EIP-7997's factory.
- scheme666 binds the proof to the claim's signature hash. An account's code cannot read that hash, and
  v5z's two 32-byte public words cannot hold its 40 bytes. So the proof designates a key, and the key signs
  each transaction. That costs a leanSPHINCS signature per transaction: 23,600 gas and 6,772 bytes inline,
  or stripped to the aggregate.
- A Row Z account's first transaction deploys its own sender, and EIP-8141's draft keeps such a transaction
  out of the public mempool.

**Tests.** A Row Z account refuses, in both forms:

- a thief's key with the right proof;
- the proof alone, or the key alone;
- a 39-byte key.

Two sends from one account carry one proof. The chain also refuses:

- an elided frame outside a block;
- a proof that does not verify;
- a dependency that nothing proves, and a proof that nothing depends on.

**A bug from phase 6, found by CI.** chalametpir_client 0.8.0 refused a query when adding its indicator
carried past 2^32, about three queries in 2^12 for 300 rows. The queries it did send were biased: the
key's filter positions never held a value below the indicator, so repeated lookups of one key would
narrow a server's candidates to that key. The kit now builds the client from its sources with a numbered
patch that adds modulo 2^32, like the rest of its arithmetic. A test makes 2^16 lookups.

"Would show it wrong" did not happen. `examples/stealth/tests/carriers.rs` signs once and sends the same
authorizations in both forms, and both example runs take the same steps in both forms.

Not built:

- EIP-8288's aggregation proof: the chain checks each proof directly;
- its wrapper beyond the proofs, and mempool rules;
- a leanPCS statement that takes the signature hash as its message, which would drop the second key;
- Row Z in a profile.

### Phase 6 record

Done on 2026-12-23, `examples/pool` at `5b038e1`. What the phase added:

- **The chain verifies leanPCS proof frames** (the leanPCS and MULFIELD drafts). `MULFIELD` (`0x1f`)
  matches the draft's nine vectors. A proof frame to `LEANPCS_VERIFIER` runs its PIOP contract in the pure
  context, and holds if the contract returns the frame's 40-byte statement. The transaction is valid only
  if a statement file proves every such statement, and it pays `PCS_GAS` (5,000) for each frame. The chain
  checks a statement file directly, which is what the aggregation's PCS circuit would prove; EIP-8288's
  aggregation is not built.
- **The carrier takes leanPCS frames**: a slot's message is literal, and packaging returns the statement
  files.
- **The pool's wallet side**: row `0xf6` under `pqsap/v1`, the pool address (`mpk` and viewing keys), the
  key tree over the wallet's pool secrets, and the one-secret authority (D13).
- **`contracts/Pool.sol`**, written for the kit (Apache-2.0, solc 0.8.30 `--via-ir`). It holds ether, keeps
  Railgun's incremental tree, and binds both proofs to a hash of the call's envelopes, withdrawal, chain and
  pool. It reads claims through 39 bytes of code that run `HASCLAIM` under `LEANPCS_VERIFIER`.

| step | gas | bytes sent | statement files |
|---|---|---|---|
| Alice shields 1 ether to Bob | 366,462 | 1,579 | none |
| Bob pays Carol 0.6, 0.4 back to himself | 377,226 | 4,013 | 1.47 MB and 1.20 MB |
| Carol withdraws 0.6 | 294,115 | 2,797 | 1.47 MB and 1.20 MB |

The PIOP contracts take 14,820 gas (transfer, 2^22 rows) and 13,749 (approval, 2^18). The run takes 17 s
with `-C target-cpu=native` on 4 vCPUs. Twelve refusals, each with valid proofs that do not fit the call:

- the contract refuses an unknown root, a spent note, and one note twice in one transfer (the circuit
  counts it twice);
- it also refuses changed outputs, envelopes or recipient, a withdrawal proved for another note, an
  approval of another `auth`, and no approval;
- a PIOP named as its own verifier holds only under its own address, which the contract never asks about;
- a transfer sent to a second pool with the same tree is refused, because the bound names the pool;
- the chain refuses a transaction with a statement file missing.

Building the run caught one bug: the carrier put a leanPCS key's 12 zero bytes before the PIOP address.

"Would show it wrong" did not happen: no classical key guards a note. Two things still rest on
secp256k1:

- the accounts that pay the gas of a transfer, which link the transfers to them (Q15);
- Alice's account, which the ether comes from.

A shield of `2^128` wei or more is refused by the contract but not tested, since no balance reaches it. Not
built: ERC-20 notes, relayer fees, the 2-in-3-out shape, and aggregation.

### Phase 5 record

Done on 2026-12-23, `crates/pool` at `64d1cdf`, on leanPCS `e4725d8` (v5z, one gate):

| circuit | Keccak-f | rows used | rows |
|---|---|---|---|
| transfer, 1 in, 2 out | 19 | 2,206,400 | 2^22 |
| transfer, 2 in, 2 out | 32 | 3,727,557 | 2^22 |
| approval | 2 | 226,596 | 2^18 |

- **Vectors.** A pure-Python generator, `tools/vectors/pool.py`, has its own Keccak. It writes the
  vectors: labels, empty nodes, a held tree, four transfers and two approvals. The values, statements
  and circuits match all of them, and CI regenerates the file.
- **Planted faults.** Each of 14 is caught. Four hashing faults, and the approval without its salt, fail a
  vector. Each dropped constraint lets through a cheat that the real circuit refuses.
- **Proving.**
  - A transfer proves in 6.8 s after 1.4 s of setup, with `-C target-cpu=native` (GFNI and AVX-512); it
    takes 70 s without. It makes a 386-byte frame and a statement file of about 1.47 MB.
  - An approval proves in 0.47 s and makes a 1.2 MB file.

The "would show it wrong" condition did not happen: 2-in-2-out fits in 2^22 rows with about 4
permutations to spare. A 2-in-3-out shape, which Q15's default asks about, is not built.

### Phase 4 record

Done on 2026-12-23, `examples/stealth` at `77f5c06`. The example uses only the kit's crates; a test fails
if it names any other. On `crates/devchain`, a local chain written from EIP-8141's master draft (revm
27.1.0 with the draft's claims, default account, set-key call, both native verifiers, `HASCLAIM`,
`TXPARAM`, payment approval, intrinsic and floor gas, fees, atomic batches, and blobs with KZG commitments):

| step | gas | bytes sent |
|---|---|---|
| Bob registers a 1,634-byte ERC-8441 meta-address | 1,237,046 | 2,019 |
| a payment and its announcement, opening a channel | 143,000 | 2,154 |
| a payment on the channel, with a 1-byte announcement | 38,488 | 520 |
| a payment with the ciphertext in a blob | 44,696 | 650 |
| Carol registers a 31-byte commitment to her 2,865-byte key list | 44,378 | 384 |
| a payment under the first suite Carol's list offers | 112,280 | 1,673 |
| claiming an account with a leanSPHINCS key (set-key, proved by both keys) | 356,440 | 7,182 |
| sweeping it | 344,744 | 6,983 |

Of each claim and sweep, 325,056 gas is the floor of 48 gas per byte of the leanSPHINCS signature; the
signature's size, not the verifier, sets the cost. Alice read Bob's meta-address and Carol's list by
private lookup (on 7 rows: a 7.2 MB hint once, 104 bytes up, 4,060 down), and Bob found the channel's
payment by looking up its next 20 addresses. Six refusal tests: a server that hands out another key, a
list that changed while the guard pauses changes, a list that does not match its commitment, a changed
announced address, a sweep before the claim and a classical spend after it; and a pruned blob found once
delivered from elsewhere. `tools/contracts.py` checks that the vendored announcer and registry are what
solc 0.8.30 makes of their source.

The chain does not model state gas, `APPROVE` from contract code, `FRAMEDATALOAD`, `FRAMEDATACOPY`,
`FRAMEPARAM`, `BLOBHASH`, delegation, vouching or the exact gas of account access. The carrier and the
chain were written apart from the same draft, and every transaction of the run goes from one to the other.

### Phase 3 record

Done on 2026-12-23, `crates/keys` at `93e8031`. Through the tree: scheme666's 4 Row M and 4 Row Z
vectors from their wallet seeds, scheme3's V3-09 and scheme5's V5-10 from their key generation seeds,
scheme3's `keygen_seed` pin under scheme 3's name, and the kit's leaves against `tools/vectors/keys.py`,
which does not read the crates. The other vendored vectors start from keys the tree does not touch, and
pass from the vendored copies. A test reads every source file and fails on a label missing from the
registry, or on two labels where one is a prefix of the other. One label was renamed for it: Row M's
leanSPHINCS label had been leanSPHINCS's own context string.

### Phase 2 record

Done on 2026-12-23, at `4fdc25b`. `vendor/lock.json` pins the four sources and the SHA-256 of 98 files;
two numbered patches (scheme5 on scheme3's `kem`, and kem-agi's suites only). CI checks the lock, the
patches and the profiles, runs every test from the vendored copies, and fails when a vendored file is
edited. First green run: 51221009899.

### Phase 0 record

Done on 2026-12-23. The owner recreated the upstream and the fork in SHA-1 format, with a new initial
commit holding the same files. The commits of this branch were replayed on top of it, on the fork;
every file is identical to the old branch and only the commit hashes changed.

Checked with Cargo: a test crate that depends on this repository by git revision resolves. The same
test on the old SHA-256 repository fails with `unknown remote object format 'sha256'`.

## 10. Open questions

Each has a default that applies if it is not answered. Answered and moved to Section 11: Q1 (D7),
Q2 (D8), Q3 (D10), Q4 (D11), Q7 (D9), Q11 (D12), Q14 (D13).

- **Q5. Which chain does v0.1 target?** Viewing and channels can use today's transaction types. Row
  M, Row Z, the pool's proof and aggregation need drafts that are not live. *Default:* mainnet rules
  for the first group, a local chain with frame transactions for the second.
- **Q6. Should the kit profile become an ERC?** *Default:* no. It can be proposed after two
  protocols use it.
- **Q8. How are Rust crates released?** crates.io requires every dependency to be published there,
  and the vendored `pqsa-*` crates are marked `publish = false`. *Default:* by git revision until
  their own repositories publish them.
- **Q9. Which rotation defaults** (list lifetime, sender cache, deletion of old viewing keys)?
  *Default:* the numbers of Section 6.1: 1 year, 7 days, and 8 days after rotation once scanned.
- **Q10. Who integrates first after the examples?** *Default:* Kohaku, since kem-agi's KEM swap drill
  already ran in a fork of `kohaku-rs`.
- **Q12. Which pool size?** *Default:* 2 inputs, 2 outputs, 4-ary trees of 2^20 leaves, and a new
  tree when one is full.
- **Q15. Who pays the gas of a private transfer?** The account that sends it is public, so paying
  from one's own account links it. Railgun pays a broadcaster from an extra output. *Default:* the
  local chain of v0.1 uses a throwaway account, and phase 5 also sizes 2 inputs with 3 outputs
  (3,957,067 rows at 2^20 leaves, which fits).
- **Q13. Which form of the agile-suites registry entry?** kem-agi measured 9,996,612 gas for a full
  2,825-byte entry against 129,593 for a 31-byte commitment, both on its local chain. With the
  commitment, the sender has to get the key list from somewhere else, and asking for it can reveal
  who is about to be paid. A private lookup (Section 6.2) removes that, at 82 KB per query.
  *Default:* support both; phase 4 runs the commitment with a private lookup, and decides which one
  wallets use first.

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

Round 4 (2026-12-23, repository owner):

- **D13. The pool uses a separate authority proof** (Q14), as Section 5.1 describes: one more proof of
  0.23 s and 29,704 gas, and the device that proves a transfer does not need the spending secret. D12's
  permission is no longer needed.
- **D14. The kit adds private lookups for key material, and adapters for pairwise channels and the blob
  form** (Section 6.2). The same lookups read a channel's payments by address.
