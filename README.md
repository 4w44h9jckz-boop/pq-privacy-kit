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
| `crates/spending` | stealth accounts: the plain row, and Row M with a leanSPHINCS key under EIP-8141 |
| `crates/keys` | one 64-byte wallet seed for all of them, and the list of every label |
| `crates/pir` | private lookups of key lists and channel payments, checked against a root |
| `profiles/` | which modules each protocol uses, and what that needs and gives |
| `spec/interfaces.md` | how the modules fit together, and the pool's note |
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
