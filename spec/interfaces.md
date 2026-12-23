# Interfaces

How the kit's modules fit together. The traits are in `crates/interfaces`, and
`crates/interfaces/tests/flows.rs` runs four kinds of protocol through them. The modules behind those
tests are toys: they check the interfaces, not cryptography.

## Rules

- A module takes values and returns values. It reads no chain, stores no key and opens no connection.
- No module names a protocol. A test searches the source for names.
- Secrets carry the family of derivations they belong to. A spending row refuses a secret of another
  family, because the same 32 bytes would give a wrong address.
- A proof system without zero knowledge does not compile where privacy depends on it.
- Scan, prove and spend keys are three types.

## A payment

```
sender     guard.check(key list, row)
           viewing.begin        -> draft, secret          picks a suite, or the channel's next counter
           spending.target      -> what to pay            "redraw" starts again with a new secret
           spending.bind        -> what the note is sealed to
           viewing.finish       -> notification
           save the state, then release the notification

receiver   viewing.candidates   -> secrets that may be theirs
           spending.bind, viewing.open, spending.read_terms
           spending.target      == what the chain shows?  only this decides
           viewing.confirm      -> the state moves
```

`pay::send` and `pay::scan` are these two sequences, written once for every viewing module and every row.

## What the plan's sketch got wrong

Writing the flows changed the sketch in Section 4 of the plan in six places:

| sketch | problem | now |
|---|---|---|
| `send` returns the finished notification | the note is sealed to the address, and the address depends on the secret | `begin`, then `target`, then `finish` |
| `scan` returns a match | the same dependency the other way round. A pool also learns the amount only from the note | `candidates`, then `open`, then the comparison of targets |
| `target` needs only a key and a secret | a note also commits to a token and an amount | `Terms`, empty for an account |
| `first_spend` and `later_spend` for all | a note has no first spend, and an account under an authority has none either | `Account` with an optional claim, and `Notes` |
| the spending key is part of the proof | whoever proves could then spend | `Authority`: a separate approval of the same transaction |
| nothing for the sender of a note | the sender's proof needs the opening of the note it creates | `Notes::created`, taken while the secret is at hand |

## The flows

| step | stealth address | pool shaped like Railgun | pool with an association set | fixed-amount pool |
|---|---|---|---|---|
| deliver and find | `Viewing`; `Opens` for a channel | `Viewing`, one envelope per output | `Viewing`, or none for change to oneself | none |
| what is paid | `Spending` | `Spending`, `Notes::created` | the same, with the deposit's tag in the terms | `Notes::created` with the depositor's own secret |
| in the set, unspent | none | `Set`, `Ledger`, `Notes::nullifier` | the same with a second `Set` | the same as the pool |
| what is proved | none | `Statement`, `prove_private` | the same statement with a second path | the same statement, one input |
| who approves | `Account::claim`, `Account::spend` | `Authority::approve` | the same | the same |
| onto the chain | `Carrier` | `Carrier` | `Carrier` | `Carrier` |

## The pool's note

`label(x)` is an ASCII text padded with zeros to 32 bytes. Phase 5 fixes the texts. All fields are 32
bytes; an amount is a 128-bit integer, big-endian, after 16 zero bytes.

```
mpk        = keccak256(label ‖ A ‖ nk)               the receiver publishes it; hides the authority A
random     = SHA3-256("pqkit/pool/note-random/v1" ‖ ss)
npk        = keccak256(label ‖ mpk ‖ random)
note       = keccak256(label ‖ npk ‖ token ‖ amount)
nullifier  = keccak256(label ‖ nk ‖ index)
auth       = keccak256(salt ‖ A)                     salt fresh for every spend
digest     = keccak256(auth ‖ roots ‖ nullifiers ‖ outputs ‖ 32 zero bytes)
```

There is one root per input. The last word is where the circuit puts the difference between inputs and
outputs, so a transfer that does not balance has no proof. The sealed note is `token (32) ‖ amount (16)`.

A withdrawal is an output whose `npk` is the recipient's address after 12 zero bytes. The contract
recomputes it, pays, and does not add it to the tree. A shield needs no proof, because token and amount are
public and the contract computes the note.

With `n` inputs, `m` outputs, and trees of `L` levels in total, a transfer takes

```
n · (1 + N + 1 + L)  +  m · N  +  2  +  D
```

Keccak permutations, where `N` is 1 for this note and 2 for a note with a tag, and `D` is the number of
136-byte blocks of the digest. It gives 32 for 2 inputs, 2 outputs and 2^20 leaves, which is what
`spikes/pool-circuit` on the `PLAN` branch counts. leanPCS takes about 35 today.

## Not decided here

- **Who pays the gas** of a pool transaction (plan, Q15).
- **Memos.** There is no free text next to a note, because its length would tell payments apart.
- **What a wallet has to read from a chain**: roots, final payments on a channel, registry entries. The
  caller supplies them.
- **The policy form of an authority.** The trait allows it and a test replaces a policy's keys without
  touching the note. No real program exists yet.
- **Labels.** `keys::collision` finds two that clash. Phase 3 lists all labels of the vendored code.

## What the adapters will meet

- scheme5's scanner finds a memo and moves its window in one call. The adapter has to run it on a copy for
  `candidates` and again for `confirm`.
- scheme666 builds the claim transaction and signs it in one call. The interface wants the digest first, so
  that a carrier decides the format.
- kem-agi's wallet binds a note to `address(spend_pk + tweak·G)`. `profiles/delivery/account-agile.json`
  binds it to the paid address, which is the same value for the rows in use and also works for a key that is
  not a curve point.
