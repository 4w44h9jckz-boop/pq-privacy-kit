#!/usr/bin/env python3
"""Checks that every contract the kit runs is built from its source by solc 0.8.30.

    SOLC=/path/to/solc python3 tools/contracts.py check

The vendored builds come from kem-agi; each is compiled again here with the optimizer and compared byte
for byte, metadata included, with the runtime code in its build file.
"""
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOLC_VERSION = "0.8.30+commit.73712a01"

# (source directory, source file, contract, build file)
BUILDS = [
    ("vendor/kem-agi/wallet/contracts", "ERC5564Announcer.sol", "ERC5564Announcer", "build/ERC5564Announcer.json"),
    ("vendor/kem-agi/wallet/contracts", "ERC6538Registry.sol", "ERC6538Registry", "build/ERC6538Registry.json"),
]


def compile_runtime(solc: str, directory: pathlib.Path, source: str, contract: str) -> str:
    out = subprocess.run([solc, "--optimize", "--bin-runtime", source], cwd=directory, check=True, capture_output=True, text=True).stdout
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == f"======= {source}:{contract} =======":
            return lines[i + 2].strip()
    raise SystemExit(f"{contract} not in solc's output")


def check() -> int:
    solc = os.environ.get("SOLC", "solc")
    # solc runs in each contract's directory, so a relative path is taken from here first.
    solc = os.path.abspath(solc) if os.sep in solc else solc
    version = subprocess.run([solc, "--version"], check=True, capture_output=True, text=True).stdout
    if SOLC_VERSION not in version:
        print(f"need solc {SOLC_VERSION}, got: {version.strip()}")
        return 1
    bad = 0
    for directory, source, contract, build in BUILDS:
        d = ROOT / directory
        want = json.loads((d / build).read_text())["runtime"].removeprefix("0x")
        got = compile_runtime(solc, d, source, contract)
        ok = got == want
        bad += not ok
        print(f"{'ok' if ok else 'DIFFERS'}  {directory}/{source}:{contract}")
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] != ["check"]:
        raise SystemExit(__doc__)
    sys.exit(check())
