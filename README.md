# pq-privacy-kit

A development kit for making privacy protocols post-quantum, layer by layer: viewing, spending, membership
and nullifiers, proofs, aggregation and key management. Stealth addresses, shielded pools like Railgun,
Privacy Pools and Tornado-style pools use the same modules in different combinations.

**Status: under construction, and nothing here has been reviewed.** Do not use it with real funds. The plan is
on the `PLAN` branch, which is never merged.

| path | content |
|---|---|
| `crates/interfaces` | the traits between the modules, with four protocol flows as tests |
| `crates/viewing` | ERC-8441, its channels, the agile suites, and the blob form, on the vendored code |
| `crates/spending` | stealth accounts: the plain row, Row M with a leanSPHINCS key under EIP-8141, and Row Z, which a leanPCS proof opens |
| `crates/keys` | one 64-byte wallet seed for all of them, and the list of every label |
| `crates/leanpcs` | circuits of leanPCS's gate with Keccak-256, and their proofs as leanPCS proof frames, for the pool and Row Z |
| `crates/pool` | the pool shaped like Railgun: note, tree, circuits and leanPCS proofs, and its side of a wallet |
| `crates/pir` | private lookups of key lists and channel payments, checked against a root |
| `crates/carrier` | EIP-8141 frame transactions: the digest a key signs, and the bytes a wallet sends, with every proof inline or the leanSPHINCS ones in the block's aggregate |
| `crates/wallet` | the wallet's guard, its signers and its randomness |
| `crates/devchain` | a local chain for tests: revm with EIP-8141's frame transactions, verifiers and blobs, leanPCS proof frames and `MULFIELD`, accounts that validate with `APPROVE`, EIP-7997's factory, and blocks with an aggregate |
| `examples/stealth` | Alice pays Bob, Carol and Dave on the local chain, and they find, claim and sweep every payment; Dave's under Row Z |
| `examples/pool` | Alice shields to Bob, Bob pays Carol, Carol withdraws, on the local chain; and what the pool refuses |
| `examples/records` | every transaction of both examples in both carrier forms, with its gas and length, and every contract's code, checked by one command |
| `contracts/` | the pool contract, written for the kit; the few bytes that let it ask for a leanPCS claim; and Row Z's account, as listings |
| `profiles/` | which modules each protocol uses, and what that needs and gives |
| `spec/interfaces.md` | how the modules fit together, and the pool's note |
| `spec/pool.md` | the pool's values, statements, circuits and proofs |
| `spec/row-z.md` | Row Z: its values, account, circuit and proof, and where it departs from the drafts |
| `spec/profiles.md` | the profile format and its rules |
| `vendor/` | the repositories the kit composes, each copied at one commit and checked by hash |

```bash
cargo test
```

```bash
python3 tools/check_profiles.py
```

```bash
python3 tools/vendor.py check
```

```bash
tools/lint.sh
```

```bash
cargo run -p pqkit-example-stealth
```

The pool's transfer proofs take 2^22 rows, about 3 GB each, and are left out of `cargo test`. leanPCS needs the
CPU's vector instructions to prove one in seconds instead of a minute:

```bash
RUSTFLAGS="-C target-cpu=native" cargo test -p pqkit-pool --test prove -- --ignored
```

The pool's run and its refusals prove thirteen transfers, about two minutes that way:

```bash
RUSTFLAGS="-C target-cpu=native" cargo run -p pqkit-example-pool
```

```bash
RUSTFLAGS="-C target-cpu=native" cargo test -p pqkit-example-pool -- --ignored
```

Both examples in both carrier forms, against the records: every transaction's gas within 0.1%, its length
and every contract's code exactly. Several minutes, most of them building in release:

```bash
RUSTFLAGS="-C target-cpu=native" cargo run --release -p pqkit-records -- --check
```

`tools/contracts.py` checks that every contract's bytecode is what solc 0.8.30 makes of its source, and
that the claim helper and Row Z's account assemble from their listings; CI downloads that solc and runs it.
