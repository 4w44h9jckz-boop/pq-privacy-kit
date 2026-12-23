#!/usr/bin/env python3
"""Checks the profiles in profiles/ and prints their ids.

    python3 tools/check_profiles.py                 the kit's own rules
    python3 tools/check_profiles.py --source DIR    also recomputes profiles/sources.json from a checkout of the
                                                    repository it names, and runs that repository's own validator
                                                    on profiles/delivery/
    python3 tools/check_profiles.py --selftest      plants a fault for each rule and expects it to be caught
    python3 tools/check_profiles.py --write-ids     records the ids after a deliberate change

A profile states what it promises (`post_quantum`) and what it depends on (`needs`). Both are computed here from
the parts it uses, and a profile that says something else is refused. The rules are listed in spec/profiles.md.
"""
import copy, json, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "profiles"
MASK = 2**64 - 1


def keccak256(data):
    rc, r = [], 1
    for _ in range(24):
        c = 0
        for j in range(7):
            if r & 1:
                c |= 1 << ((1 << j) - 1)
            r = (r << 1) ^ (0x171 if r >> 7 else 0)
        rc.append(c)
    rol = lambda x, n: ((x << n) | (x >> (64 - n))) & MASK if n else x
    a = [[0] * 5 for _ in range(5)]
    data = bytearray(data) + b"\x01"
    data += bytes(-len(data) % 136)
    data[-1] |= 0x80
    for off in range(0, len(data), 136):
        for i in range(17):
            a[i % 5][i // 5] ^= int.from_bytes(data[off + 8 * i:off + 8 * i + 8], "little")
        for c in rc:
            p = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
            d = [p[x - 1] ^ rol(p[(x + 1) % 5], 1) for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b, (x, y), t = [[0] * 5 for _ in range(5)], (1, 0), 0
            b[0][0] = a[0][0]
            for i in range(24):
                t = (t + i + 1) % 64
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], t)
                x, y = y, (2 * x + 3 * y) % 5
            a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y] & MASK) for y in range(5)] for x in range(5)]
            a[0][0] ^= c
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def members(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a member name twice in one object")
    return out


def no_float(x):
    raise ValueError(f"a number that is not an integer: {x}")


def load(path):
    text = path.read_text()
    if not text.isascii():
        raise ValueError(f"{path.name}: not ASCII")
    return json.loads(text, object_pairs_hook=members, parse_float=no_float, parse_constant=no_float)


def ident(doc):
    """keccak256 of the RFC 8785 form of `profile`. For ASCII and integers that is sorted keys and no spaces."""
    return "0x" + keccak256(json.dumps(doc["profile"], sort_keys=True, separators=(",", ":")).encode()).hex()


def load_all():
    d = {n: load(ROOT / f"{n}.json") for n in ("parts", "sources", "ids")}
    for kind in ("delivery", "kits"):
        d[kind] = {p.stem: load(p) for p in sorted((ROOT / kind).glob("*.json"))}
    return d


def family(profile):
    text = json.dumps(profile["derivation"])
    found = [f for f, m in (("pqsap/v1", "'pqsap/"), ("pq-stealth/v1", "'pq-stealth/")) if m in text]
    return found[0] if len(found) == 1 else None


def deliveries(d):
    """What the rules need to know about each delivery profile, by id."""
    out = {i: {"family": s["family"], "kems": s.get("kems", []), "key_sources": s.get("key_sources", []), "rows": None,
               "list": False} for i, s in d["sources"]["delivery"].items()}
    for doc in d["delivery"].values():
        p = doc["profile"]
        active = [s["kem"] for s in p["agility"]["suites"] if s["role"] in ("default", "backup")]
        fields = [f["name"] for form in p["address"]["forms"] for f in form["fields"]]
        out[ident(doc)] = {"family": family(p), "kems": active, "key_sources": [], "list": "spending" in fields,
                           "rows": p["one_time_address"].get("spending_schemes")}
    return out


def permutations(s):
    """Keccak permutations of a transfer: the formula of spec/interfaces.md, checked against the counts of
    spikes/pool-circuit on the PLAN branch in --selftest."""
    blocks = lambda n: n // 136 + 1
    n, m, note = s["inputs"], s["outputs"], blocks(s["note_bytes"])
    extra = len(s["levels"]) - 1
    digest = blocks(32 * (1 + n + extra + n + m + 1))
    return n * (1 + note + 1 + sum(s["levels"].values())) + m * note + 2 + digest


KIT = {"descriptor", "profile", "status", "post_quantum", "needs", "notes"}
PROFILE = {"name", "delivery", "spending", "authority", "sets", "statements", "carriers"}
WEAKEST = ["no", "after the first transaction", "yes", "unused"]


def check_kit(doc, d):
    """The rules a kit profile breaks, as (rule, what)."""
    bad, parts, known = [], d["parts"], deliveries(d)
    no = lambda rule, what: bad.append((rule, what))
    if doc.get("descriptor") != "kit-profile/v1" or set(doc) != KIT or set(doc["profile"]) != PROFILE:
        return [("K1", "members are not those of kit-profile/v1")]
    p = doc["profile"]
    deliv = known.get(p["delivery"]) if p["delivery"] else None
    if p["delivery"] and not deliv:
        no("K2", "unknown delivery profile")
    for kind, names in (("rows", p["spending"]), ("carriers", p["carriers"]), ("systems", [s["system"] for s in p["statements"]]),
                        ("authorities", [p["authority"]] if p["authority"] else [])):
        for n in names:
            if n not in parts[kind]:
                no("K3", f"{n} is not in parts.json's {kind}")
    if not p["spending"] or not p["carriers"]:
        no("K3", "no spending row or no carrier")
    if bad:
        return bad
    rows = [parts["rows"][r] for r in p["spending"]]
    for rid, row in zip(p["spending"], rows):
        if deliv and deliv["family"] not in row["families"]:
            no("K4", f"row {rid} does not take secrets of the family {deliv['family']}")
        if deliv and row["target"] == "account" and not row["key_is_a_point"] and not deliv["list"]:
            no("K5", f"row {rid} needs an address with a list of spending keys")
        if deliv and deliv["rows"] is not None and row["target"] == "account" and rid not in deliv["rows"]:
            no("K5", f"the delivery profile does not define row {rid}")
        if not deliv and row["target"] == "account":
            no("K2", "an account that someone else pays needs a delivery profile")
    if any(r["authority"] for r in rows) != bool(p["authority"]):
        no("K6", "an authority is needed, and only then, if a row commits to one")
    if any(r["target"] == "note" for r in rows) != ("notes" in p["sets"]) or bool(p["sets"]) != bool(p["statements"]):
        no("K7", "notes need a set and a statement, and accounts have neither")
    systems = [s["system"] for s in p["statements"]] + ([parts["authorities"][p["authority"]]["system"]] if p["authority"] else [])
    for s in systems:
        if not parts["systems"][s]["zero_knowledge"]:
            no("K8", f"{s} is not zero knowledge")
    for s in p["statements"]:
        if s["levels"].get("notes") is None or any(p["sets"].get(n, {}).get("levels") != v for n, v in s["levels"].items()):
            no("K7", f"{s['name']}: its levels are not those of the profile's sets")
        count, limit = permutations(s), parts["systems"][s["system"]]["max_permutations"]
        if count != s["permutations"]:
            no("K9", f"{s['name']}: {count} permutations, not {s['permutations']}")
        if limit and count > limit:
            no("K9", f"{s['name']}: {count} permutations, and {s['system']} takes {limit}")
    needs = {n for r in rows for n in r["needs"]} | {n for s in systems for n in parts["systems"][s]["needs"]}
    needs |= {n for c in p["carriers"] for n in parts["carriers"][c]["needs"]}
    if doc["needs"] != sorted(needs):
        no("K10", f"it needs {sorted(needs)}")
    kems = [k for i in [p["delivery"], *(deliv["key_sources"] if deliv else [])] if i for k in known.get(i, {"kems": [None]})["kems"]]
    viewing = "unused" if not deliv else "yes" if kems and all(d["sources"]["kems"].get(k, {}).get("post_quantum") for k in kems) else "no"
    spending = [r["post_quantum"] for r in rows] + ([parts["authorities"][p["authority"]]["post_quantum"]] if p["authority"] else [])
    proof = [parts["systems"][s]["post_quantum"] for s in systems] or ["unused"]
    true = {"viewing": viewing, "spending": min(spending, key=WEAKEST.index), "proof": min(proof, key=WEAKEST.index)}
    if doc["post_quantum"] != true:
        no("K11", f"post_quantum is {true}")
    return bad


def check_ids(d):
    now = {f"{k}/{n}": ident(doc) for k in ("delivery", "kits") for n, doc in d[k].items()}
    return [("K12", f"{n}: id {now.get(n)} is not the recorded {d['ids'].get(n)}") for n in sorted(set(now) | set(d["ids"])) if now.get(n) != d["ids"].get(n)]


def check_source(d, where):
    """Recomputes sources.json, and runs the source's own validator on our delivery profiles."""
    src, bad = d["sources"], []
    head = subprocess.run(["git", "-C", where, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if head != src["commit"]:
        return [("S1", f"the checkout is at {head or 'no commit'}, not {src['commit']}")]
    base = pathlib.Path(where) / src["directory"]
    for i, s in src["delivery"].items():
        doc = json.loads((base / s["file"]).read_text())
        p = doc["profile"]
        real = {"file": s["file"], "name": p["name"], "family": family(p)}
        real |= {"kems": [p["kem"]]} if "kem" in p else {}
        real |= {"key_sources": p["channel"]["key_source"]["profiles"]} if "channel" in p else {}
        if ident(doc) != i or real != s:
            bad.append(("S2", s["file"]))
    for i, s in src["kems"].items():
        doc = json.loads((base / s["file"]).read_text())
        kem = doc["kem"]
        if ident({"profile": kem}) != i or {k: kem[k] for k in ("name", "kind", "post_quantum")} != {k: s[k] for k in ("name", "kind", "post_quantum")}:
            bad.append(("S2", s["file"]))
    sys.path.insert(0, str(base.parent))
    import kitlib
    for n in d["delivery"]:
        doc = kitlib.load_json(ROOT / "delivery" / f"{n}.json")
        bad += [("S3", f"{n}: {e}") for e in kitlib.schema_errors(doc)]
        bad += [("S3", f"{n}: {what}: {detail}") for ok, what, detail in kitlib.check_profile(doc, kitlib.default_kems()) if not ok]
        if kitlib.profile_id(doc) != ident(d["delivery"][n]):
            bad.append(("S3", f"{n}: the two programs give different ids"))
    return bad


def selftest(d):
    """Each fault, and the rule that has to catch it."""
    pool, agile, chan = "pool", "stealth-agile", "stealth-channel"
    def put(path, v):
        def f(doc, _):
            *head, last = path
            for h in head:
                doc = doc[h]
            doc[last] = v
        return f
    st = ("profile", "statements", 0)
    faults = [
        ("K1", pool, put(("profile", "chain"), 1)),
        ("K2", agile, put(("profile", "delivery"), "0x00")),
        ("K2", agile, put(("profile", "delivery"), None)),
        ("K3", agile, put(("profile", "spending"), ["0x09"])),
        ("K3", agile, put(("profile", "carriers"), [])),
        ("K4", "stealth-erc8441", lambda k, _: k["profile"].update(spending=["0xf5"], authority="one-secret")),
        ("K5", agile, lambda k, _: k["profile"].update(spending=["0xf5"], authority="one-secret")),
        ("K6", pool, put(("profile", "authority"), None)),
        ("K6", agile, put(("profile", "authority"), "one-secret")),
        ("K7", pool, lambda k, _: k["profile"].update(sets={}, statements=[])),
        ("K7", pool, put(("profile", "sets", "notes", "levels"), 8)),
        ("K8", pool, put((*st, "system"), "leanvm")),
        ("K8", pool, lambda _, d: d["parts"]["authorities"]["one-secret"].update(system="leanvm")),
        ("K9", pool, put((*st, "permutations"), 31)),
        ("K9", pool, lambda k, _: (k["profile"]["sets"]["notes"].update(levels=12), k["profile"]["statements"][0].update(levels={"notes": 12}, permutations=36))),
        ("K10", pool, put(("needs",), ["EIP-8141"])),
        ("K11", agile, put(("post_quantum", "spending"), "yes")),
        ("K11", chan, lambda _, d: [k.update(post_quantum=False) for k in d["sources"]["kems"].values()]),
        ("K12", pool, put(("profile", "name"), "renamed")),
    ]
    missed = 0
    for rule, name, plant in faults:
        e = copy.deepcopy(d)
        plant(e["kits"][name], e)
        got = {r for r, _ in check_kit(e["kits"][name], e) + check_ids(e)}
        got -= set() if rule == "K12" else {"K12"}
        missed += rule not in got
        print(f"{'caught' if rule in got else 'MISSED'} {rule} in {name}: {sorted(got)}")
    # keccak256's published value for the empty string, and the spike's counts on the PLAN branch.
    vectors = [keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"]
    vectors += [permutations({"inputs": n, "outputs": m, "levels": {"notes": l}, "note_bytes": 128}) == c
                for n, m, l, c in ((2, 2, 8, 28), (2, 2, 10, 32), (2, 3, 10, 34))]
    print("reference values:", vectors)
    return missed or not all(vectors)


def main(args):
    if args == ["--write-ids"]:
        d = {k: {p.stem: load(p) for p in sorted((ROOT / k).glob("*.json"))} for k in ("delivery", "kits")}
        ids = {f"{k}/{n}": ident(doc) for k in d for n, doc in d[k].items()}
        (ROOT / "ids.json").write_text(json.dumps(ids, indent=2) + "\n")
        return 0
    d = load_all()
    if args == ["--selftest"]:
        return int(bool(selftest(d)))
    bad = [(n, *b) for n, doc in d["kits"].items() for b in check_kit(doc, d)] + [("ids", *b) for b in check_ids(d)]
    if len(args) == 2 and args[0] == "--source":
        bad += [("source", *b) for b in check_source(d, args[1])]
    elif args:
        print(__doc__)
        return 2
    for b in bad:
        print(*b)
    for n, i in d["ids"].items():
        print(i, n)
    print("ok" if not bad else f"{len(bad)} faults")
    return int(bool(bad))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
