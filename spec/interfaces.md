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

`label(x)` is an ASCII text padded with zeros to 32 bytes; `spec/pool.md` gives the texts, the tree, the
statements and their circuits. All fields are 32 bytes; an amount is a 128-bit integer, big-endian, after
16 zero bytes.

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

## The modules on the vendored code

| module | crate | from | notes |
|---|---|---|---|
| `Viewing` for ERC-8441 | `viewing::hybrid` | scheme3 | byte for byte the vendored `open`; opens a channel when the payment carries one |
| `Viewing` for a channel | `viewing::channel` | scheme5 | `candidates` runs the scanner on a copy, `confirm` on the real one |
| `Viewing` for the agile suites | `viewing::suites` | kem-agi | byte for byte the vendored `send`; the key list may list Row M (`0x03`) |
| blob form | `viewing::blob` | scheme5 | not a module: it moves ERC-8441 ciphertexts into a blob and back |
| `Spending`, `Account` | `spending` | scheme3, scheme666 | `Eoa` pays an address; `Claimed` is Row M with leanSPHINCS |
| `KeyTree` | `keys` | all | below |
| `PrivateLookup` | `pir` | ChalametPIR | below |

What the adapters met:

- scheme5's scanner finds a memo and moves its window in one call. `candidates` runs it on a copy.
- scheme666 builds the claim transaction and signs it in one call, under its own model of frame
  transactions. The kit signs the digest that EIP-8141 gives instead, so a carrier decides the format.
- kem-agi's wallet binds a note to `address(spend_pk + tweak·G)`. The kit binds it to the paid address,
  which is the same value for these rows and also works for a key that is not a curve point.

## A transaction digest is 40 bytes

EIP-8141's signature hash is `SHAKE256(0x06 ‖ rlp(tx with proofs elided), 40)`, and its transaction hash is
the first 32 bytes. `TxDigest` holds the 40 bytes. A leanSPHINCS key signs all 40, and secp256k1 signs the
first 32, as the draft's verifiers take them. A claimed account installs its key with the default code's
set-key call: `0x01 ‖ verifier ‖ public key`, proved in the same transaction by the old key and the new.

## Keys

One 64-byte wallet seed, as BIP-39 gives. scheme666 already derives Row M's and Row Z's roots from it.
Every other module gets a leaf, `HKDF-SHA-256(salt = "pqkit/keys/v1", ikm = seed, info = label, 32)`, and
starts where its own repository says its input comes from the wallet:

| leaf | then | gives |
|---|---|---|
| `pqkit/keys/erc8441-master/v1` | scheme3's `keygen_seed(·, 3, name, j, 128)` and `keygen` | meta-address, tracking key, spending key |
| `pqkit/keys/agile-seed/v1` | kem-agi's `Receiver::from_seed` | a key list with Row M and `0x01` under one key |
| `pqkit/keys/pool-msk/v1` | | the pool's authority |
| `pqkit/keys/pool-nk/v1` | | the pool's nullifying key |
| `pqkit/keys/pool-view/v1` | kem-agi's `Receiver::from_seed` | the pool's viewing keys, apart from the accounts' |

The vendored vectors pass through the tree: scheme666's rows from their wallet seeds, scheme3's V3-09 and
scheme5's V5-10 from their key generation seeds. `tools/vectors/keys.py` computes the leaves without the
crates. `keys::labels::ALL` lists every label with where it is used; a test reads all sources and fails on a
label that is not listed, and on two labels where one is a prefix of the other.

## Private lookups

A sender reads a receiver's key list, and a receiver reads the payments of its channels, without telling
the server which. The server holds a table; the client asks for a key and learns its row or that there is
none. Every row carries its path to a root that the client trusts from elsewhere, so a server that lies
can deny that a key exists but cannot make up a value.

| | 16,384 rows of 1,634 bytes |
|---|---|
| download once | 11.0 MB hint, 68 B filter |
| a query | 82 KB up, 6.2 KB down, 64 ms on the client, 8 ms on the server |
| setup | 64 s for the server |

The server still sees how many queries come and when, so a wallet sends the same number at fixed times.
Lookups do not help to find payments to oneself: every announcement has to be tried with the viewing key.
ChalametPIR calls itself a research prototype.

## The carrier and the local chain

`carrier` turns a call into an EIP-8141 frame transaction: the frames the wallet asks for, one verify frame
per key that has to approve, and a proof frame per key that holds its claim and signature. `digest` is the
40-byte signature hash, and `package` puts the signatures in and checks each against the slot it was made
for. `devchain` is written apart from it, from the same draft, so a test that sends the one to the other
checks both.

`devchain` runs revm with the draft's rules around it: claims, the default account and its set-key call,
the two native verifiers, `HASCLAIM` and `TXPARAM`, approval of payment, the intrinsic and floor gas,
fees, atomic batches, blobs with KZG commitments and the time they are served. It runs the leanPCS draft's
verifier when a test gives it one: a proof frame to `LEANPCS_VERIFIER` names a PIOP contract, which runs in
the pure context on `claim ‖ transcript` and must return the frame's 40-byte statement; the transaction is
valid only if a statement file proves every such statement, and it pays `PCS_GAS` (5,000) for each on top
of its floor. `MULFIELD` (`0x1f`, the product in GF(2^192), 10 gas) is there for the PIOP contracts; the
nine vectors of its draft are a test. A PIOP contract named as a proof frame's own verifier returns the
statement and so holds, under its own address: a contract asks `HASCLAIM` for `LEANPCS_VERIFIER`. It deploys the vendored
announcer and registry from their build output at their canonical addresses. It does not model state gas,
`APPROVE` from contract code, `FRAMEDATALOAD`, `FRAMEDATACOPY`, `FRAMEPARAM`, `BLOBHASH`, delegation,
vouching, or the exact gas of account access; its figures are the draft's rules applied to these
transactions, not a client's.

## The stealth run

`examples/stealth` uses nothing but the kit's crates. Alice pays Bob three ways and Carol once; they find
every payment, claim the account with a leanSPHINCS key, and sweep it:

| step | gas | bytes sent |
|---|---|---|
| Bob registers a 1,634-byte ERC-8441 meta-address | 1,237,046 | 2,019 |
| a payment and its announcement, opening a channel | 143,000 | 2,154 |
| a payment on the channel, with a 1-byte announcement | 38,488 | 520 |
| a payment with the ciphertext in a blob | 44,696 | 650 |
| Carol registers a 31-byte commitment to her 2,865-byte key list | 44,378 | 384 |
| a payment under the first suite Carol's list offers | 112,280 | 1,673 |
| claiming an account: set-key, proved by the old key and the new | 356,440 | 7,182 |
| sweeping it, signed by leanSPHINCS | 344,744 | 6,983 |

The floor of 48 gas per byte of a 6,772-byte leanSPHINCS signature is 325,056 gas of each claim and
sweep. Alice reads Bob's meta-address and Carol's list by private lookup; Bob finds the channel payment by
looking up the next 20 addresses of the channel. Six tests show what is refused: a server that hands out
another key, a key list that changed while the guard pauses changes, a list that does not match its
commitment, an announcement whose address was changed, a sweep before the claim and a classical spend
after it; and a blob found again after it was pruned and delivered from elsewhere.

## The pool run

`examples/pool` uses the same crates and the pool's: Alice shields one ether to Bob, Bob pays Carol 0.6 of it,
and Carol withdraws hers, each transfer with a leanPCS proof of the transfer and one of the approval in its
frame transaction. `spec/pool.md` gives the contract, the figures, and the twelve refusals.
