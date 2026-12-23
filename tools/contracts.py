#!/usr/bin/env python3
"""Checks that every contract the kit runs is built from its source by solc 0.8.30.

    SOLC=/path/to/solc python3 tools/contracts.py check
    SOLC=/path/to/solc python3 tools/contracts.py write    # the kit's own builds only

The vendored builds come from kem-agi; each is compiled again here with the optimizer and compared byte
for byte, metadata included, with the runtime code in its build file. The kit's own pool is compiled the
same way, through the IR pipeline, and both its creation and its runtime code are compared. Code that
runs HASCLAIM or APPROVE, which Solidity cannot emit, is assembled from the listings in its build file:
"listing" makes "runtime", and "constructor_listing", where there is one, makes "constructor".
"""
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOLC_VERSION = "0.8.30+commit.73712a01"

# (source directory, source file, contract, build file, solc options, fields compared, the kit's own)
BUILDS = [
    ("vendor/kem-agi/wallet/contracts", "ERC5564Announcer.sol", "ERC5564Announcer", "build/ERC5564Announcer.json", ["--optimize"], ["runtime"], False),
    ("vendor/kem-agi/wallet/contracts", "ERC6538Registry.sol", "ERC6538Registry", "build/ERC6538Registry.json", ["--optimize"], ["runtime"], False),
    ("contracts", "Pool.sol", "Pool", "build/Pool.json", ["--optimize", "--via-ir"], ["bytecode", "runtime"], True),
]

# Code assembled from the listings in its build file.
ASSEMBLED = ["contracts/build/Claims.json", "contracts/build/RowZAccount.json"]
# (listing, code) fields of an assembled build file.
LISTINGS = [("listing", "runtime"), ("constructor_listing", "constructor")]

FIELD_FLAG = {"bytecode": "--bin", "runtime": "--bin-runtime"}

OPCODES = {
    "STOP": 0x00, "SUB": 0x03, "EQ": 0x14, "ISZERO": 0x15, "KECCAK256": 0x20, "ADDRESS": 0x30,
    "CALLDATASIZE": 0x36, "CALLDATACOPY": 0x37, "CODESIZE": 0x38, "CODECOPY": 0x39, "CHAINID": 0x46,
    "MSTORE": 0x52, "MSTORE8": 0x53, "JUMPI": 0x57, "JUMPDEST": 0x5B, "DUP1": 0x80, "SWAP1": 0x90,
    "RETURN": 0xF3, "REVERT": 0xFD,
    "APPROVE": 0xAA, "HASCLAIM": 0xB4,  # EIP-8141
}


def compile_field(solc: str, directory: pathlib.Path, source: str, contract: str, options: list, field: str) -> str:
    cmd = [solc, *options, FIELD_FLAG[field], source]
    out = subprocess.run(cmd, cwd=directory, check=True, capture_output=True, text=True).stdout
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == f"======= {source}:{contract} =======":
            return lines[i + 2].strip()
    raise SystemExit(f"{contract} not in solc's output")


def assemble(listing: list) -> str:
    """One instruction a line: `PUSHn 0x..` with n bytes, `PUSHn @name` for a label's offset,
    `JUMPDEST name` to define a label, or an opcode from OPCODES."""
    labels, at = {}, 0
    for line in listing:
        op, *arg = line.split()
        if op == "JUMPDEST" and arg:
            labels[arg[0]] = at
        at += 1 + (int(op[4:]) if op.startswith("PUSH") else 0)
    out = bytearray()
    for line in listing:
        op, *arg = line.split()
        if op.startswith("PUSH"):
            n = int(op[4:])
            if arg and arg[0].startswith("@"):
                value = labels[arg[0][1:]].to_bytes(n, "big")
            else:
                value = bytes.fromhex(arg[0].removeprefix("0x")) if n else b""
            if len(value) != n:
                raise SystemExit(f"{line}: wants {n} bytes")
            out += bytes([0x5F + n]) + value
        else:
            out.append(OPCODES[op])
    return out.hex()


def solc_path() -> str:
    solc = os.environ.get("SOLC", "solc")
    # solc runs in each contract's directory, so a relative path is taken from here first.
    solc = os.path.abspath(solc) if os.sep in solc else solc
    version = subprocess.run([solc, "--version"], check=True, capture_output=True, text=True).stdout
    if SOLC_VERSION not in version:
        raise SystemExit(f"need solc {SOLC_VERSION}, got: {version.strip()}")
    return solc


def check() -> int:
    solc = solc_path()
    bad = 0
    for directory, source, contract, build, options, fields, _ in BUILDS:
        d = ROOT / directory
        recorded = json.loads((d / build).read_text())
        for field in fields:
            ok = compile_field(solc, d, source, contract, options, field) == recorded[field].removeprefix("0x")
            bad += not ok
            print(f"{'ok' if ok else 'DIFFERS'}  {directory}/{source}:{contract} {field}")
    for build in ASSEMBLED:
        recorded = json.loads((ROOT / build).read_text())
        for listing, code in LISTINGS:
            if listing in recorded:
                ok = assemble(recorded[listing]) == recorded[code].removeprefix("0x")
                bad += not ok
                print(f"{'ok' if ok else 'DIFFERS'}  {build} {code} assembled from its {listing}")
    return 1 if bad else 0


def write() -> int:
    solc = solc_path()
    for directory, source, contract, build, options, fields, own in BUILDS:
        if not own:
            continue
        d = ROOT / directory
        built = {"compiler": SOLC_VERSION, "options": options}
        built.update({f: "0x" + compile_field(solc, d, source, contract, options, f) for f in fields})
        (d / build).write_text(json.dumps(built, indent=2) + "\n")
        print(f"wrote {directory}/{build}")
    for build in ASSEMBLED:
        path = ROOT / build
        recorded = json.loads(path.read_text())
        for listing, code in LISTINGS:
            if listing in recorded:
                recorded[code] = "0x" + assemble(recorded[listing])
        path.write_text(json.dumps(recorded, indent=2) + "\n")
        print(f"wrote {build}")
    return 0


if __name__ == "__main__":
    commands = {"check": check, "write": write}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        raise SystemExit(__doc__)
    sys.exit(commands[sys.argv[1]]())
