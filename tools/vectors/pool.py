"""The pool's vectors, from spec/pool.md and nothing in crates/: its own Keccak-256, its own tree.

Run: python3 -I tools/vectors/pool.py > crates/pool/tests/vectors.json
"""
import hashlib
import json

# Keccak-f[1600], as FIPS 202 specifies it, and Keccak-256 with Ethereum's padding (0x01 ... 0x80).
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
MASK = (1 << 64) - 1


def rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def keccak_f(a: list) -> list:
    """a[x][y], lanes of 64 bits."""
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(*parts: bytes) -> bytes:
    msg = b"".join(parts)
    rate = 136
    padded = bytearray(msg + b"\x01" + b"\x00" * ((-len(msg) - 1) % rate))
    padded[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        block = padded[off : off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(block[8 * i : 8 * i + 8], "little")
        a = keccak_f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"

# spec/pool.md
ARITY, LEVELS = 4, 10


def label(text: str) -> bytes:
    return text.encode().ljust(32, b"\x00")


SPEND, MPK, NPK, NOTE, NULL = (
    label("pqkit/pool/spend/v1"),
    label("pqkit/pool/mpk/v1"),
    label("pqkit/pool/npk/v1"),
    label("pqkit/pool/note/v1"),
    label("pqkit/pool/null/v1"),
)


def word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def address_word(address: bytes) -> bytes:
    assert len(address) == 20
    return b"\x00" * 12 + address


def authority(msk: bytes) -> bytes:
    return keccak256(SPEND, msk)


def mpk(a: bytes, nk: bytes) -> bytes:
    return keccak256(MPK, a, nk)


def npk(m: bytes, random: bytes) -> bytes:
    return keccak256(NPK, m, random)


def note(n: bytes, token: bytes, amount: int) -> bytes:
    assert 0 <= amount < 1 << 128
    return keccak256(NOTE, n, token, word(amount))


def nullifier(nk: bytes, index: int) -> bytes:
    return keccak256(NULL, nk, word(index))


def auth(salt: bytes, a: bytes) -> bytes:
    return keccak256(salt, a)


def digest(au: bytes, roots: list, nulls: list, outs: list) -> bytes:
    return keccak256(au, *roots, *nulls, *outs, b"\x00" * 32)


EMPTY = [b"\x00" * 32]
for _ in range(LEVELS):
    EMPTY.append(keccak256(*[EMPTY[-1]] * ARITY))


class SparseTree:
    """Leaves at any index, every other leaf empty."""

    def __init__(self, leaves: dict):
        self.nodes = [dict(leaves)]
        for level in range(LEVELS):
            below, up = self.nodes[level], {}
            for parent in {i // ARITY for i in below}:
                up[parent] = keccak256(*[self.node(level, parent * ARITY + j) for j in range(ARITY)])
            self.nodes.append(up)

    def node(self, level: int, i: int) -> bytes:
        return self.nodes[level].get(i, EMPTY[level])

    def root(self) -> bytes:
        return self.node(LEVELS, 0)

    def siblings(self, index: int) -> list:
        out = []
        for level in range(LEVELS):
            first = index // ARITY * ARITY
            out.append([self.node(level, i).hex() for i in range(first, first + ARITY) if i != index])
            index //= ARITY
        return out


def value(tag: str, i: int = 0) -> bytes:
    """A test value, from SHA-256 so that it owes nothing to the Keccak under test."""
    return hashlib.sha256(f"pqkit/pool/vectors/{tag}/{i}".encode()).digest()


def transfer(name: str, case: int, spent: list, created: list, withdraw_to: bytes = None) -> dict:
    """spent: (index, amount) pairs; created: amounts. With withdraw_to, the first output pays that address."""
    msk, nk, salt, bound = value("msk", case), value("nk", case), value("salt", case), value("bound", case)
    token = address_word(value("token", case)[:20])
    a = authority(msk)
    m = mpk(a, nk)
    notes = {}
    rows = []
    for k, (index, amount) in enumerate(spent):
        random = value(f"random/{k}", case)
        n = npk(m, random)
        leaf = note(n, token, amount)
        notes[index] = leaf
        rows.append({"random": random, "amount": amount, "index": index, "npk": n, "note": leaf})
    tree = SparseTree(notes)
    receiver = mpk(authority(value("receiver-msk", case)), value("receiver-nk", case))
    outs = []
    for k, amount in enumerate(created):
        if withdraw_to is not None and k == 0:
            n = address_word(withdraw_to)
        else:
            n = npk(receiver, value(f"out-random/{k}", case))
        outs.append({"npk": n.hex(), "amount": str(amount), "note": note(n, token, amount).hex()})
    assert sum(a for _, a in spent) == sum(created)
    au = auth(salt, a)
    roots = [tree.root() for _ in spent]
    nulls = [nullifier(nk, r["index"]) for r in rows]
    return {
        "name": name,
        "msk": msk.hex(),
        "authority": a.hex(),
        "nk": nk.hex(),
        "mpk": m.hex(),
        "salt": salt.hex(),
        "auth": au.hex(),
        "token": token.hex(),
        "bound": bound.hex(),
        "spent": [
            {
                "random": r["random"].hex(),
                "amount": str(r["amount"]),
                "index": r["index"],
                "npk": r["npk"].hex(),
                "note": r["note"].hex(),
                "siblings": tree.siblings(r["index"]),
                "root": tree.root().hex(),
                "nullifier": nullifier(nk, r["index"]).hex(),
            }
            for r in rows
        ],
        "created": outs,
        "digest": digest(au, roots, nulls, [bytes.fromhex(o["note"]) for o in outs]).hex(),
    }


def main() -> None:
    top = 1 << 127
    full = (1 << 128) - 1
    transfers = [
        transfer("one in, two out", 0, [(5, 1000)], [600, 400]),
        transfer(
            "two in, two out, the sums past 128 bits",
            1,
            [(21, top + 3), (4**LEVELS - 1, top + 5)],
            [top + 4, top + 4],
        ),
        transfer("a withdrawal and no change", 2, [(4**5, 777)], [777, 0], withdraw_to=value("recipient", 2)[:20]),
        transfer("two in at the largest amount", 3, [(0, full), (4**9 * 3 + 2, full)], [full, full]),
    ]
    approvals = []
    for case in range(2):
        msk, salt, bound = value("approval-msk", case), value("approval-salt", case), value("approval-bound", case)
        approvals.append(
            {
                "msk": msk.hex(),
                "salt": salt.hex(),
                "authority": authority(msk).hex(),
                "auth": auth(salt, authority(msk)).hex(),
                "bound": bound.hex(),
            }
        )
    fill = [value("fill", i) for i in range(86)]
    dense = SparseTree(dict(enumerate(fill)))
    print(
        json.dumps(
            {
                "about": "The pool's vectors (spec/pool.md), generated by tools/vectors/pool.py with its own Keccak-256 and tree. Amounts are decimal strings.",
                "labels": {
                    "spend": SPEND.hex(),
                    "mpk": MPK.hex(),
                    "npk": NPK.hex(),
                    "note": NOTE.hex(),
                    "null": NULL.hex(),
                },
                "empty": [e.hex() for e in EMPTY],
                "tree": {
                    "fill": "leaf i is SHA-256 of 'pqkit/pool/vectors/fill/' and i in decimal",
                    "leaves": len(fill),
                    "root": dense.root().hex(),
                    "paths": [{"index": i, "siblings": dense.siblings(i)} for i in (0, 17, 85)],
                },
                "transfers": transfers,
                "approvals": approvals,
            },
            indent=1,
        )
    )


if __name__ == "__main__":
    main()
