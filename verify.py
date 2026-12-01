#!/usr/bin/env python3
"""Check LosEnergy's public register, using public files only.

Implements the checks of SPEC.md (sealing specification v0.1, section 8):

  1. chain       register.jsonl: seq 1, 2, 3, ... with no gap; each prev is the hash of
                 the line before; time never decreases; every line in canonical form
  2. roots       roots/YYYY-MM-DD.json: each prev_root is the previous root, and each
                 root is recomputed (RFC 6962) from the register lines it covers
  3. timestamps  every RFC 3161 token next to a root verifies against its authority's
                 chain in tsa/<name>/, and is dated no later than the end of the day
                 after the root's date; at least one token per root is required
  4. reveals     reveals/<seq>.json: SHA-256(salt || canonical record) equals the
                 register line's c, and the record's registered_at_utc equals its time

Usage:
  python3 verify.py [REGISTER_DIR]           check a register (default: this file's folder)
  python3 verify.py --self-test VECTORS.json check this program against the spec's vectors
Options:
  --no-timestamps    skip check 3 (no OpenSSL needed)
  --min-tokens N     RFC 3161 tokens that must verify for each root (default 1)

Exit status 0 when every check passes, 1 otherwise. Python 3.9+, standard library only.
Check 3 calls `openssl`. OpenTimestamps proofs (.ots) are reported, not required: verify
them with the OpenTimestamps client (`ots verify`) once their Bitcoin attestation exists.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import unicodedata
from pathlib import Path

ZERO = bytes(32)
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SEQ = re.compile(r"^[1-9]\d*$")
COUNT = re.compile(r"^(0|[1-9]\d*)$")
KINDS = {"estimate", "flag", "call", "document", "backfill"}
LINE_KEYS = {"c", "prev", "seq", "time"}
ROOT_KEYS = {"count", "date", "last_seq", "prev_root", "root"}


# --------------------------------------------------------------------------- primitives

def canonical(obj) -> bytes:
    """SPEC section 2: string values (or objects of them), sorted keys, no whitespace."""
    def check(value, where):
        if isinstance(value, dict):
            for key, inner in value.items():
                if not isinstance(key, str):
                    raise ValueError(f"{where}: a key is not a string")
                check(inner, f"{where}.{key}")
        elif isinstance(value, str):
            if unicodedata.normalize("NFC", value) != value:
                raise ValueError(f"{where}: not in Unicode NFC")
            if any(ord(ch) < 0x20 for ch in value):
                raise ValueError(f"{where}: holds a control character")
        else:
            raise ValueError(f"{where}: {type(value).__name__} where only strings are allowed")
    check(obj, "record")
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 6962, section 2.1: the Merkle Tree Hash with SHA-256."""
    n = len(leaves)
    if n == 0:
        return sha256(b"")
    if n == 1:
        return sha256(b"\x00" + leaves[0])
    k = 1
    while k * 2 < n:
        k *= 2
    return sha256(b"\x01" + merkle_root(leaves[:k]) + merkle_root(leaves[k:]))


def commitment(salt: bytes, record: dict) -> bytes:
    if len(salt) != 32:
        raise ValueError("the salt is not 32 bytes")
    return sha256(salt + canonical(record))


# --------------------------------------------------------------------------- reporting

class Report:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.warnings: list[str] = []
        self.notes: list[str] = []

    def fail(self, msg: str) -> None:
        self.failures.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def note(self, msg: str) -> None:
        self.notes.append(msg)

    def print(self) -> None:
        for msg in self.notes:
            print(f"  ok    {msg}")
        for msg in self.warnings:
            print(f"  WARN  {msg}")
        for msg in self.failures:
            print(f"  FAIL  {msg}")
        print("PASS" if not self.failures else f"FAIL ({len(self.failures)} problem(s))")


def read_canonical_json(path: Path, rep: Report, trailing_newline: bool = False):
    """Parse a file and insist that its bytes are the canonical form of what it holds."""
    raw = path.read_bytes()
    body = raw[:-1] if trailing_newline and raw.endswith(b"\n") else raw
    try:
        obj = json.loads(body.decode("utf-8"))
        if canonical(obj) != body:
            rep.fail(f"{path.name}: not in canonical form")
            return None
    except (ValueError, UnicodeDecodeError) as exc:
        rep.fail(f"{path.name}: unreadable ({exc})")
        return None
    return obj


# --------------------------------------------------------------------------- 1. chain

def check_chain(root_dir: Path, rep: Report) -> list[dict]:
    path = root_dir / "register.jsonl"
    if not path.exists():
        rep.fail("register.jsonl is missing")
        return []
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        rep.fail("register.jsonl: the last line has no newline")
        return []
    lines: list[dict] = []
    prev_hash, prev_time = ZERO.hex(), ""
    for number, raw_line in enumerate(raw.split(b"\n")[:-1] if raw else [], start=1):
        where = f"register.jsonl line {number}"
        try:
            line = json.loads(raw_line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            rep.fail(f"{where}: unreadable ({exc})")
            return lines
        if not isinstance(line, dict) or set(line) != LINE_KEYS:
            rep.fail(f"{where}: must hold exactly c, prev, seq and time")
            return lines
        try:
            if canonical(line) != raw_line:
                rep.fail(f"{where}: not in canonical form")
                return lines
        except ValueError as exc:
            rep.fail(f"{where}: {exc}")
            return lines
        if line["seq"] != str(number):
            rep.fail(f"{where}: seq is {line['seq']}, expected {number} (a gap or a reordering)")
            return lines
        if not HEX64.match(line["c"]) or not HEX64.match(line["prev"]):
            rep.fail(f"{where}: c and prev must be 64 lowercase hex characters")
            return lines
        if not TIME.match(line["time"]):
            rep.fail(f"{where}: time is not YYYY-MM-DDTHH:MM:SSZ")
            return lines
        if line["prev"] != prev_hash:
            rep.fail(f"{where}: prev does not match the hash of the line before")
            return lines
        if line["time"] < prev_time:
            rep.fail(f"{where}: time goes backwards")
            return lines
        prev_hash, prev_time = sha256(raw_line).hex(), line["time"]
        lines.append(line)
    rep.note(f"chain: {len(lines)} entr{'y' if len(lines) == 1 else 'ies'}, unbroken")
    return lines


# --------------------------------------------------------------------------- 2. roots

def check_roots(root_dir: Path, lines: list[dict], rep: Report) -> list[tuple[Path, dict]]:
    folder = root_dir / "roots"
    files = sorted(folder.glob("*.json")) if folder.exists() else []
    roots: list[tuple[Path, dict]] = []
    prev_root, prev_last, prev_date = ZERO, 0, None
    for path in files:
        if not DATE.match(path.stem):
            rep.fail(f"roots/{path.name}: the name is not a date")
            continue
        obj = read_canonical_json(path, rep)
        if obj is None:
            continue
        where = f"roots/{path.name}"
        if not isinstance(obj, dict) or set(obj) != ROOT_KEYS:
            rep.fail(f"{where}: must hold exactly count, date, last_seq, prev_root and root")
            continue
        if obj["date"] != path.stem:
            rep.fail(f"{where}: its date says {obj['date']}")
            continue
        if not (HEX64.match(obj["prev_root"]) and HEX64.match(obj["root"])
                and COUNT.match(obj["count"]) and COUNT.match(obj["last_seq"])):
            rep.fail(f"{where}: malformed field")
            continue
        last, count = int(obj["last_seq"]), int(obj["count"])
        if obj["prev_root"] != prev_root.hex():
            rep.fail(f"{where}: prev_root is not the previous root (a root is missing or changed)")
        if last - prev_last != count:
            rep.fail(f"{where}: count {count} does not match seq {prev_last + 1} to {last}")
        if last > len(lines):
            rep.fail(f"{where}: covers seq {last}, but the register has {len(lines)} entries")
            prev_root, prev_last = bytes.fromhex(obj["root"]), last
            continue
        leaves = [prev_root] + [bytes.fromhex(lines[i]["c"]) for i in range(prev_last, last)]
        if merkle_root(leaves).hex() != obj["root"]:
            rep.fail(f"{where}: the root does not match the register")
        if prev_date is not None:
            gap = (dt.date.fromisoformat(obj["date"]) - prev_date).days
            if gap > 1:
                rep.warn(f"{where}: {gap - 1} day(s) without a root before it (missed days must be disclosed)")
        prev_root, prev_last = bytes.fromhex(obj["root"]), last
        prev_date = dt.date.fromisoformat(obj["date"])
        roots.append((path, obj))
    if len(lines) > prev_last:
        rep.note(f"roots: {len(lines) - prev_last} entr{'y' if len(lines) - prev_last == 1 else 'ies'} not yet under a root")
    rep.note(f"roots: {len(roots)} daily root(s) checked")
    return roots


# --------------------------------------------------------------------------- 3. timestamps

def token_time(tsr: Path) -> dt.datetime | None:
    out = subprocess.run(["openssl", "ts", "-reply", "-in", str(tsr), "-text"],
                         capture_output=True, text=True)
    match = re.search(r"^Time stamp:\s+(.+?)\s+GMT\s*$", out.stdout, re.MULTILINE)
    if not match:
        return None
    text = re.sub(r"\.\d+", "", " ".join(match.group(1).split()))   # drop fractions of a second
    try:
        return dt.datetime.strptime(text, "%b %d %H:%M:%S %Y")
    except ValueError:
        return None


def check_timestamps(root_dir: Path, roots: list[tuple[Path, dict]], rep: Report, min_tokens: int) -> None:
    if not roots:
        return
    if shutil.which("openssl") is None:
        rep.fail("timestamps: openssl is not installed (or run with --no-timestamps)")
        return
    for path, obj in roots:
        good = 0
        for tsr in sorted(path.parent.glob(f"{path.stem}.*.tsr")):
            name = tsr.name[len(path.stem) + 1:-len(".tsr")]
            chain = root_dir / "tsa" / name
            cafile, signer = chain / "cacert.pem", chain / "tsa.crt"
            if not cafile.exists():
                rep.fail(f"roots/{tsr.name}: no certificate chain in tsa/{name}/")
                continue
            cmd = ["openssl", "ts", "-verify", "-data", str(path), "-in", str(tsr), "-CAfile", str(cafile)]
            if signer.exists():
                cmd += ["-untrusted", str(signer)]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0 or "Verification: OK" not in res.stdout:
                rep.fail(f"roots/{tsr.name}: the token does not verify")
                continue
            when = token_time(tsr)
            limit = dt.datetime.combine(dt.date.fromisoformat(obj["date"]), dt.time()) + dt.timedelta(days=2)
            if when is None:
                rep.fail(f"roots/{tsr.name}: cannot read the token's time")
                continue
            if when >= limit:
                rep.fail(f"roots/{tsr.name}: stamped {when:%Y-%m-%d %H:%M} UTC, later than the day after {obj['date']}")
                continue
            good += 1
        if good < min_tokens:
            rep.fail(f"roots/{path.name}: {good} RFC 3161 token(s) verify, {min_tokens} required")
        ots = path.with_name(path.name + ".ots")
        if ots.exists():
            rep.note(f"roots/{ots.name}: OpenTimestamps proof present (check it with `ots verify`)")
    rep.note(f"timestamps: tokens checked for {len(roots)} root(s)")


# --------------------------------------------------------------------------- 4. reveals

def check_reveals(root_dir: Path, lines: list[dict], rep: Report) -> None:
    folder = root_dir / "reveals"
    files = sorted(folder.glob("*.json"), key=lambda p: (len(p.stem), p.stem)) if folder.exists() else []
    checked = 0
    for path in files:
        where = f"reveals/{path.name}"
        obj = read_canonical_json(path, rep)
        if obj is None:
            continue
        if not isinstance(obj, dict) or set(obj) != {"record", "salt", "seq"}:
            rep.fail(f"{where}: must hold exactly record, salt and seq")
            continue
        if obj["seq"] != path.stem or not SEQ.match(obj["seq"]):
            rep.fail(f"{where}: seq does not match the file name")
            continue
        seq = int(obj["seq"])
        if seq > len(lines):
            rep.fail(f"{where}: no register entry {seq}")
            continue
        record, line = obj["record"], lines[seq - 1]
        if not isinstance(record, dict) or record.get("schema") != "losenergy.record.v1":
            rep.fail(f"{where}: the record's schema is not losenergy.record.v1")
            continue
        if record.get("kind") not in KINDS or not record.get("entity"):
            rep.fail(f"{where}: the record needs a known kind and an entity")
            continue
        if not HEX64.match(obj["salt"]):
            rep.fail(f"{where}: the salt is not 64 lowercase hex characters")
            continue
        try:
            c = commitment(bytes.fromhex(obj["salt"]), record).hex()
        except ValueError as exc:
            rep.fail(f"{where}: {exc}")
            continue
        if c != line["c"]:
            rep.fail(f"{where}: the commitment does not match register entry {seq}")
            continue
        if record.get("registered_at_utc") != line["time"]:
            rep.fail(f"{where}: registered_at_utc differs from register entry {seq}'s time")
            continue
        checked += 1
    rep.note(f"reveals: {checked} of {len(files)} checked against the register")


# --------------------------------------------------------------------------- self-test

def self_test(vectors_path: Path) -> int:
    v = json.loads(vectors_path.read_text(encoding="utf-8"))
    problems = []
    cs = []
    for key in ("v1", "v2", "v3"):
        c = commitment(bytes.fromhex(v[key]["salt"]), v[key]["record"])
        if c.hex() != v[key]["commitment"]:
            problems.append(f"{key}: commitment")
        cs.append(c)
    if canonical(v["v1"]["record"]).decode("utf-8") != v["v1"]["canonical_record"]:
        problems.append("v1: canonical bytes")
    prev = ZERO.hex()
    for i, entry in enumerate(v["register"], start=1):
        line = json.loads(entry["line"])
        if line != {"c": cs[i - 1].hex(), "prev": prev, "seq": str(i), "time": line["time"]}:
            problems.append(f"register line {i}")
        prev = sha256(entry["line"].encode("utf-8")).hex()
        if prev != entry["line_hash"]:
            problems.append(f"register line {i}: hash")
    r1 = merkle_root([ZERO, cs[0], cs[1]])
    r2 = merkle_root([r1, cs[2]])
    r3 = merkle_root([r2])
    for entry, root in zip(v["roots"], (r1, r2, r3)):
        if json.loads(entry["root_file"])["root"] != root.hex():
            problems.append(f"root {json.loads(entry['root_file'])['date']}")
        if sha256(entry["root_file"].encode("utf-8")).hex() != entry["imprint_sha256"]:
            problems.append(f"root {json.loads(entry['root_file'])['date']}: imprint")
    leaves = [bytes.fromhex(x) for x in v["mth_leaves"]]
    for n in (0, 1, 2, 3, 5):
        if merkle_root(leaves[:n]).hex() != v["mth"][f"n={n}"]:
            problems.append(f"RFC 6962 tree n={n}")
    for p in problems:
        print(f"  FAIL  {p}")
    print("PASS: this verifier agrees with every test vector" if not problems else f"FAIL ({len(problems)})")
    return 0 if not problems else 1


# --------------------------------------------------------------------------- main

def verify(root_dir: Path, timestamps: bool = True, min_tokens: int = 1) -> Report:
    rep = Report()
    lines = check_chain(root_dir, rep)
    roots = check_roots(root_dir, lines, rep)
    if timestamps:
        check_timestamps(root_dir, roots, rep, min_tokens)
    else:
        rep.warn("timestamps: not checked (--no-timestamps)")
    check_reveals(root_dir, lines, rep)
    return rep


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check LosEnergy's public register (SPEC.md v0.1).")
    parser.add_argument("register", nargs="?", default=str(Path(__file__).resolve().parent))
    parser.add_argument("--self-test", metavar="VECTORS", help="check this program against the spec's test vectors")
    parser.add_argument("--no-timestamps", action="store_true", help="skip the RFC 3161 checks")
    parser.add_argument("--min-tokens", type=int, default=1, help="RFC 3161 tokens required per root (default 1)")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test(Path(args.self_test))
    root_dir = Path(args.register)
    print(f"Checking {root_dir}")
    rep = verify(root_dir, timestamps=not args.no_timestamps, min_tokens=args.min_tokens)
    rep.print()
    return 0 if not rep.failures else 1


if __name__ == "__main__":
    sys.exit(main())
