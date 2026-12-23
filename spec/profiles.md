# Profiles

A kit profile says which modules a protocol uses. The files are in `profiles/kits/`. The format,
`kit-profile/v1`, belongs to this repository and is not a proposed ERC.

| member | meaning |
|---|---|
| `profile.delivery` | the id of a delivery profile in the format of the delivery descriptor draft (kem-agi), or `null` if nothing is delivered |
| `profile.spending` | rows of `profiles/parts.json`, most preferred first |
| `profile.authority` | who approves a spend, if a row commits to an authority |
| `profile.sets`, `profile.statements` | the trees, and what is proved about them |
| `profile.carriers` | how authorizations reach the chain |
| `status`, `notes` | text for people |
| `post_quantum` | per module: `yes`, `after the first transaction`, `no`, or `unused` |
| `needs` | the base-layer drafts it depends on |

The id is the keccak256 hash of `profile` in its canonical form (RFC 8785). The other members do not change
it. `profiles/ids.json` records all ids, so a change shows up in review.

`post_quantum` and `needs` are computed from the parts. A file that promises more is refused.

## The profiles

| file | status | delivery | spending | proof |
|---|---|---|---|---|
| `stealth-agile` | v0.1, default for new receivers | agile KEM suites | account, claimed once | none |
| `stealth-erc8441` | v0.1, first run | ERC-8441 | account, claimed once | none |
| `stealth-channel` | v0.1 | a channel opened by ERC-8441 | account, claimed once | none |
| `pool` | v0.1, local chain | agile KEM suites, one envelope per output | note | 2 inputs, 2 outputs, 2^20 leaves |
| `association-pool` | draft | none | note with a tag | 1 input, 2 outputs, two trees of 2^20 leaves |
| `fixed-amount-pool` | draft | none | note | 1 input, 1 output |

## Rules

| rule | refused |
|---|---|
| K1 | members other than those of the format |
| K2 | an unknown delivery profile, or none where someone else pays an account |
| K3 | a part that `parts.json` does not list |
| K4 | a row that does not take the delivery profile's family of secrets |
| K5 | a row the delivery profile does not define, or whose key its address has no place for |
| K6 | a row that commits to an authority without one, or an authority that nothing uses |
| K7 | notes without a set and a statement, or levels that differ between the two |
| K8 | a proof system that is not zero knowledge |
| K9 | a wrong number of permutations, or more than the proof system takes |
| K10 | `needs` that leaves something out |
| K11 | `post_quantum` that says more than the parts give |
| K12 | an id that changed without being recorded |

```bash
python3 tools/check_profiles.py
```

```bash
python3 tools/check_profiles.py --selftest
```

`--selftest` plants at least one fault per rule and fails if one is not caught. `--source DIR` recomputes
`profiles/sources.json` from a checkout of kem-agi at the recorded commit and runs kem-agi's own validator
on `profiles/delivery/`.
