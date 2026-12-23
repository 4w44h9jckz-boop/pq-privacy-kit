#!/usr/bin/env python3
"""Vendored sources: copy them at pinned commits, patch them, and check that nobody edited them.

  tools/vendor.py check            every file under vendor/ is the one vendor/lock.json records
  tools/vendor.py sync             rebuild vendor/ from the sources and write the lock file
  tools/vendor.py verify           rebuild in a temporary directory and compare with vendor/
  tools/vendor.py selftest         plant edits in a copy of vendor/ and check that `check` refuses each

`sync` and `verify` fetch from the URLs in vendor/sources.json. `--from NAME=DIR` takes a local clone
instead, for one source. Files under vendor/ are never edited by hand: a change is a numbered patch in
vendor/patches/, listed for its source in vendor/sources.json.
"""
import argparse
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor"
META = {"sources.json", "lock.json", "README.md"}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(*args, cwd, **kw):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, **kw).stdout


def sources(vendor):
    return json.loads((vendor / "sources.json").read_text())["sources"]


def fetch(name, src, local, work):
    """A bare repository holding the pinned commit. The object format follows the commit's length."""
    repo = work / f"{name}.git"
    fmt = "sha256" if len(src["commit"]) == 64 else "sha1"
    git("init", "-q", "--bare", f"--object-format={fmt}", str(repo), cwd=work)
    git("fetch", "-q", "--depth=1", "--update-shallow", local or src["url"], src["commit"], cwd=repo)
    return repo


def build(vendor, out, local):
    """Writes the patched trees into `out` and returns the lock's content."""
    lock = {"about": "Written by tools/vendor.py sync. SHA-256 of every vendored file after the patches.", "patches": {}, "sources": {}}
    for patch in sorted((vendor / "patches").iterdir()):
        lock["patches"][patch.name] = sha256(patch)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        for name, src in sources(vendor).items():
            repo = fetch(name, src, local.get(name), tmp)
            tree = out / name
            tree.mkdir(parents=True)
            tar = git("archive", "--format=tar", src["commit"], "--", *src["files"], cwd=repo)
            subprocess.run(["tar", "-x", "-C", str(tree)], input=tar, check=True)
            before = {p.relative_to(tree).as_posix(): sha256(p) for p in tree.rglob("*") if p.is_file()}
            for patch in src["patches"]:
                r = subprocess.run(
                    ["patch", "-p1", "--no-backup-if-mismatch", "--fuzz=0", "-s", "-i", str(vendor / "patches" / patch)],
                    cwd=tree, capture_output=True, text=True)
                if r.returncode:
                    sys.exit(f"{patch} does not apply to {name}:\n{r.stdout}{r.stderr}")
            files = {p.relative_to(tree).as_posix(): sha256(p) for p in sorted(tree.rglob("*")) if p.is_file()}
            lock["sources"][name] = {
                "url": src["url"],
                "commit": src["commit"],
                "patched": sorted(f for f in set(before) | set(files) if before.get(f) != files.get(f)),
                "files": files,
            }
    return lock


def check(vendor):
    """The differences between vendor/ and its lock file."""
    lock = json.loads((vendor / "lock.json").read_text())
    listed = sources(vendor)
    bad = []
    if set(listed) != set(lock["sources"]):
        bad.append("sources.json and lock.json name different sources")
    for name, src in listed.items():
        if lock["sources"].get(name, {}).get("commit") != src["commit"]:
            bad.append(f"{name}: sources.json pins another commit than lock.json")
    want = {f"patches/{p}": h for p, h in lock["patches"].items()}
    for name, src in lock["sources"].items():
        want.update({f"{name}/{f}": h for f, h in src["files"].items()})
    have = {p.relative_to(vendor).as_posix(): p for p in vendor.rglob("*") if p.is_file() or p.is_symlink()}
    for m in META:
        have.pop(m, None)
    for f in sorted(set(want) | set(have)):
        if f not in have:
            bad.append(f"missing: {f}")
        elif f not in want:
            bad.append(f"not in the lock file: {f}")
        elif have[f].is_symlink() or sha256(have[f]) != want[f]:
            bad.append(f"edited: {f}")
    return bad


def selftest():
    """Each planted edit must be refused."""
    def append(v):
        p = v / "scheme3/crates/core/src/lib.rs"
        p.write_bytes(p.read_bytes() + b"\n")

    def one_vector_byte(v):
        p = v / "scheme5/vectors/section-1.json"
        b = bytearray(p.read_bytes())
        b[len(b) // 2] ^= 1
        p.write_bytes(b)

    def repin(v):
        p = v / "sources.json"
        p.write_text(p.read_text().replace("9e9b3bd6", "00000000"))

    faults = {
        "a line added to a source file": append,
        "one bit of a vector": one_vector_byte,
        "a file added": lambda v: (v / "scheme666/crates/spending/src/new.rs").write_text(""),
        "a file removed": lambda v: (v / "kem-agi/LICENSE").unlink(),
        "a patch changed": lambda v: next((v / "patches").iterdir()).write_text("x"),
        "another commit in sources.json": repin,
    }
    missed = []
    for what, plant in faults.items():
        with tempfile.TemporaryDirectory() as tmp:
            copy = pathlib.Path(tmp) / "vendor"
            shutil.copytree(VENDOR, copy)
            plant(copy)
            if not check(copy):
                missed.append(what)
    print(f"{len(faults) - len(missed)} of {len(faults)} planted edits refused")
    return missed


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["check", "sync", "verify", "selftest"])
    ap.add_argument("--from", dest="local", action="append", default=[], metavar="NAME=DIR")
    args = ap.parse_args()
    local = dict(x.split("=", 1) for x in args.local)
    if args.command == "check":
        bad = check(VENDOR)
        n = sum(len(s["files"]) for s in json.loads((VENDOR / "lock.json").read_text())["sources"].values())
        print("\n".join(bad) or f"vendor/ matches its lock file: {n} files")
        return bool(bad)
    if args.command == "selftest":
        missed = selftest()
        print("\n".join(f"not refused: {m}" for m in missed), end="")
        return bool(missed)
    with tempfile.TemporaryDirectory() as tmp:
        out = pathlib.Path(tmp) / "out"
        lock = build(VENDOR, out, local)
        text = json.dumps(lock, indent=1) + "\n"
        if args.command == "verify":
            same = text == (VENDOR / "lock.json").read_text() and not check(VENDOR)
            print("vendor/ is what its sources and patches give" if same else "vendor/ differs from its sources and patches")
            return not same
        for name in lock["sources"]:
            shutil.rmtree(VENDOR / name, ignore_errors=True)
            shutil.copytree(out / name, VENDOR / name)
        (VENDOR / "lock.json").write_text(text)
        print(f"wrote {sum(len(s['files']) for s in lock['sources'].values())} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
