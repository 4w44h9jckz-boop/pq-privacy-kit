# The pool

A pool shaped like Railgun, with hashes only: its values, its tree, the two statements of a spend, their
circuits and their proofs. `crates/pool` implements it; `tools/vectors/pool.py` computes the vectors from this
page alone, with its own Keccak-256. leanPCS is unreviewed, and so is all of this.

## Values

`label(t)` is the ASCII text `t`, then zeros to 32 bytes. Every field is 32 bytes. An amount is a 128-bit
integer, big-endian, after 16 zero bytes; a leaf's index is big-endian too. A token is its address after 12
zero bytes.

```
A          = keccak256(label("pqkit/pool/spend/v1") ‖ msk)        an authority of one secret
mpk        = keccak256(label("pqkit/pool/mpk/v1") ‖ A ‖ nk)       the receiver publishes it; it hides A
npk        = keccak256(label("pqkit/pool/npk/v1") ‖ mpk ‖ random)
note       = keccak256(label("pqkit/pool/note/v1") ‖ npk ‖ token ‖ amount)
nullifier  = keccak256(label("pqkit/pool/null/v1") ‖ nk ‖ index)
auth       = keccak256(salt ‖ A)                                  salt fresh for every spend
digest     = keccak256(auth ‖ roots ‖ nullifiers ‖ outputs ‖ 32 zero bytes)
```

`A` is opaque to the pool: a later authority, such as a policy, gives another `A` and needs no new pool. A
withdrawal is an output whose `npk` is the recipient's address word.

## The tree

Four children a node, 10 levels, `4^10` leaves; a node is `keccak256(c0 ‖ c1 ‖ c2 ‖ c3)`. An empty leaf is 32
zero bytes and an empty node is the hash of four empty children. A path lists, from the leaf up, the three
other children of each level in order. No note is zero, and the depth is fixed, so no inner node can be shown
as a note.

## The two statements

**Transfer** (`Transfer`). Public: `auth`, a root and a nullifier for each input, the outputs. Bound to the
transaction. Witness: `A`, `nk`, the salt, the token, and for each input its randomness, amount and path,
and for each output its `npk` and amount. It holds if

- `auth = keccak256(salt ‖ A)`, and `mpk` is computed from `A` and `nk`;
- each input's note, with that `mpk`, the token and its amount, has the given root under its path;
- each nullifier is that of its input's index, under `nk`;
- each output is the note of its `npk`, the same token and its amount;
- the inputs' amounts add up to the outputs'.

**Approval by one secret** (`Approves`). Public: `auth`. Bound to the same transaction. Witness: `msk` and the
salt. It holds if `auth = keccak256(salt ‖ keccak256(label("pqkit/pool/spend/v1") ‖ msk))`.

The device that proves a transfer needs `A` and `nk`, not `msk`: it learns the notes, and cannot spend them.

**What the contract checks**, because no circuit can: each root is a root the pool has had, each nullifier is
new and none repeats in one transfer, the digest is rebuilt with the zero word, a withdrawal's output is the
note it computes from the recipient, token and amount, and the two proofs carry the same `auth` and the same
bound. A shield needs no proof: the contract computes the note, and refuses an amount of `2^128` or more.

## The circuits

Both are circuits of leanPCS's one gate (v5z). A free input is a bit; the groups are in this order:

| circuit | inputs, in order |
|---|---|
| transfer | bound, `A`, `nk`, salt, token; for each input: randomness, amount (128 bits), then for each level its direction (2 bits) and siblings (768 bits); for each output: `npk`, amount (128 bits) |
| approval | bound, `msk`, salt |

A word's bit `i` is bit `i % 8` of its byte `i / 8`, as Keccak reads it; an amount's or a direction's bits
come lowest first. The index is the directions' bits, so the nullifier names the leaf the path climbs from.
The circuit adds the amounts in 136 bits and puts the XOR of the two sums in the digest's last word, where
the contract hashes zeros. The public words are the digest (or `auth`) and the bound.

| | Keccak-f | rows used | rows |
|---|---|---|---|
| transfer, 1 in, 2 out | 19 | 2,206,400 | 2^22 |
| transfer, 2 in, 2 out | 32 | 3,727,557 | 2^22, about 4 permutations to spare |
| approval | 2 | 226,596 | 2^18 |

A transfer takes `n · (3 + L) + m + 2 + D` permutations, `L` the levels and `D` the digest's 136-byte blocks.

## The proofs

A proof is a leanPCS proof frame's data, 386 bytes, `claim ‖ statement ‖ transcript` with the claim
`32 ‖ 64 ‖ piop ‖ 12 zero bytes ‖ y ‖ bound`, then the statement's file: leanPCS's `statement_file`, the 40-byte statement,
the number of PCS claims, then each claim and its opening, each after its length as a little-endian `u32`.
`y` is the digest or `auth`; `piop` the address of the circuit's PIOP contract, which the transcript absorbs,
so a proof is for one contract. The frame goes on chain; the file, about 1.5 MB for a transfer and 1.2 MB
for an approval, goes to whoever aggregates the block (EIP-8288), and `prover::proven` checks it as the
block's PCS circuit would. A contract that trusts a proof looks for its claim with `HASCLAIM` under
`LEANPCS_VERIFIER`.

**The bound** is the first 32 bytes of the digest the caller passes. It cannot be EIP-8141's signature hash
of the transaction that carries the proof: that hash covers the frame's claim, and the claim holds the
bound. The pool contract computes the bound from its call instead, as Railgun binds its parameters, and a
proof copied into another transaction does the same thing there.

`leanPCS v5z` is zero knowledge to about `Q · 2^-119` for `Q` calls to its hash, a figure leanPCS asserts and
does not prove (its `docs/membership/V5Z160.md`, §5).

## The contract

`contracts/Pool.sol` is written for the kit (Apache-2.0) and holds ether only: a note's token is the zero word.
It keeps the tree as Railgun's contract does, the last node of each level and the empty nodes, and remembers
every root it has had and every nullifier it has seen.

- `shield(npk, envelope)`, paid with the amount, computes the note, adds it, and emits
  `Note(index, note, envelope)`.
- `transfer(auth, roots, nullifiers, outputs[2], to, amount, envelope0, envelope1)` takes one or two inputs
  and two outputs. It makes the checks above, rebuilds the digest and the bound, and asks whether the
  transaction proves `(transfer PIOP for n inputs, digest, bound)` and `(approval PIOP, auth, bound)` under
  `LEANPCS_VERIFIER`. Then it emits `Nullified(nullifiers)` and adds the first output. With `amount` zero it
  adds the second, and `to` must be zero. Otherwise the second must be the withdrawal's note, with no envelope,
  and the contract pays `amount` to `to`, last.

```
bound = keccak256(label("pqkit/pool/bound/v1") ‖ chain id ‖ pool ‖ to ‖ amount ‖ keccak256(envelope0) ‖ keccak256(envelope1))
```

every number and address as a word. The bound covers what neither proof shows: the envelopes, the
withdrawal, and the chain and pool, so a transfer proved for one pool does nothing on another.

Solidity has no way to emit `HASCLAIM`, so the contract calls 39 bytes of code that copy the calldata and
return `HASCLAIM(LEANPCS_VERIFIER, 0, calldatasize)` (`contracts/build/Claims.json`, with its listing). That
code names `LEANPCS_VERIFIER` itself: a PIOP contract named as a frame's own verifier returns the statement
and so its claim holds, but under the PIOP's address, which the pool never asks about. The pool is built with
solc 0.8.30, `--optimize --via-ir`; `tools/contracts.py` compiles it again and compares both codes.

## The run

`examples/pool`: Alice shields one ether to Bob; Bob finds it and pays Carol 0.6 with 0.4 back to himself;
Carol finds hers and withdraws it to an ordinary account. Notes travel in the agile suites' envelope; each
owner's wallet finds them by scanning the pool's events, builds the tree from them, and tells which of its
notes are spent from the `Nullified` events and its prover key. On the local chain, with 4 vCPUs, as
`examples/records/records.json` records them (gas moves by some tens between runs, with the random bytes of
the envelopes and proofs):

| step | gas | bytes sent | statement files |
|---|---|---|---|
| Alice shields 1 ether to Bob | 366,486 | 1,579 | none |
| Bob pays Carol 0.6, 0.4 back to himself | 377,178 | 4,013 | 1,471,554 and 1,196,266 bytes |
| Carol withdraws 0.6 | 294,175 | 2,797 | 1,469,994 and 1,198,362 bytes |

The PIOP contracts take 14,820 gas for a transfer and 13,749 for an approval, and each leanPCS frame adds
`PCS_GAS`, 5,000. Most of the rest is the tree's storage. The statement files go to the block's aggregation;
the chain checks them directly (`prover::proven`), which is what the aggregation's PCS circuit would prove.
The run takes 17 s with `-C target-cpu=native`: 3 s to index the circuits, 7 s for each transfer's proof.
In the aggregated form (`spec/interfaces.md`) the run costs the same: its proofs are leanPCS frames, which
stay in the transaction, and only the gas accounts' secp256k1 signatures remain, which are not stripped.

Each owner pays gas from an ordinary account kept for it, which the chain shows (plan, Q15).

## Tests

- **Vectors.** `tools/vectors/pool.py` writes `crates/pool/tests/vectors.json`: the labels, the empty nodes, a
  held tree, four transfers (one note in; two in with sums past 128 bits and an index of `4^10 - 1`; a
  withdrawal with no change; two at the largest amount) and two approvals. The Rust values, the statements
  and both circuits match every one. CI regenerates the file and fails on a difference.
- **Planted faults.** Each of 14 wrong constraints is planted in turn, and each is caught. A fault that hashes
  the wrong thing fails a vector. A fault that drops a constraint passes every vector, and the cheat it lets
  through is refused by the real circuit:

  | fault | caught by |
  |---|---|
  | `mpk` without `nk`; a note without its token; a level that ignores its direction; adders without carries; an approval without its salt | a vector |
  | no balance | one more out than in |
  | the outputs' own token | outputs in another token |
  | the first nullifier's own index | a second nullifier for the same note |
  | the nullifiers' own key | nullifiers under another key |
  | `auth`'s own authority | another authority's `auth` for these notes |
  | a free root | a note that is not in the tree, under a root that is |
  | an input's own counted amount | an input counted above its note |
  | an output's own counted amount | an output counted below its note |
  | a free authority in the approval | the prover's device, which knows `A` but not `msk` |

- **Proofs.** Both shapes and the approval prove and verify, and a proof is refused for another transaction,
  another output or nullifier, another shape, another contract, a flipped bit in the frame or the file,
  and a proof cut short or too long. `crates/devchain/tests/leanpcs.rs` sends an approval to the local
  chain: its PIOP contract runs there, `HASCLAIM` sees the claim, and the chain refuses the transaction
  without the file, with a changed file, transcript or bound, and with no leanPCS verifier. A transfer's
  proof takes 7 s and about 3 GB on 4 vCPUs where leanPCS can use the CPU's vector instructions
  (`-C target-cpu=native`), 70 s where it cannot; that test runs with `--ignored`, in its own CI job. The
  approval's takes 0.5 s and 4 s, and runs with every test.
- **Refusals** (`examples/pool/tests/refusals.rs`). Each test sends valid proofs that do not fit the call,
  and checks the reason the contract or the chain gives:

  | what is wrong | refused by |
  |---|---|
  | a root the pool never had | the contract: `root` |
  | a note spent before | the contract: `spent` |
  | one note twice in one transfer, which the circuit counts twice | the contract: `spent` |
  | an output changed after proving | the contract: the transfer's claim is not there |
  | an envelope changed after proving | the contract: the bound differs |
  | the withdrawal's recipient changed after proving | the contract: the bound differs |
  | a withdrawal proved for one recipient's bound and another's note | the contract: `withdrawal` |
  | an approval of another `auth`: another salt, or another secret | the contract: `approval` |
  | no approval | the contract: `approval` |
  | the PIOP named as its frame's verifier | the contract: the claim is not under `LEANPCS_VERIFIER` |
  | a transfer sent to another pool with the same tree | the contract: the bound names the pool |
  | a statement file missing, either or both | the chain: `a statement is not proven` |

  A shield of `2^128` wei or more is refused by the contract and not tested: no account holds that much
  ether, and the local chain keeps balances below it.
