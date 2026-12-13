#!/usr/bin/env python3
"""Check the LosEnergy public register, sealed-record format version 1.

Written from SEALING_FORMAT.md and sealing_test_vectors.json alone, without
reading the sealing code. Needs only Python's standard library and, for the
timestamp check, the openssl command.

Usage:
  python3 verify.py [--root DIR]                check the register in DIR (default: here)
  python3 verify.py --self-test VECTORS.json    reproduce every value in the test vectors
  python3 verify.py --tamper-test [--root DIR]  change one thing at a time; each must be caught

Options:
  --no-timestamps   skip check 6 (no openssl needed)
  --strict          count warnings (a missing day, a single authority, an unconfirmed
                    OpenTimestamps proof) as failures

Exit codes: 0 every check passed; 1 a check failed; 2 it could not run.
"""

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

ZERO = "0" * 64
HEX64 = re.compile(r"^[0-9a-f]{64}$")
TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
DECIMAL = re.compile(r"^-?(0|[1-9][0-9]*)(\.[0-9]+)?$")
KEY = re.compile(r"^[A-Za-z0-9_]+$")
KINDS = {"estimate", "call", "flag", "rule", "test", "decision", "document"}
MAX_INT = 2**53 - 1

ENTRY_FIELDS = {"schema", "seq", "registered_at", "label", "commitment", "prev", "entry_hash"}
DAY_FIELDS = {"schema", "date", "first_seq", "last_seq", "merkle_root", "register_head",
              "prev_day", "made_at"}
REVEAL_FIELDS = {"record", "salt", "schema", "seq"}

CHECKS = {1: "canonical lines", 2: "sequence", 3: "chain", 4: "time order",
          5: "statements", 6: "stamps", 7: "reveals"}


# ------------------------------------------------------------------ the format

class FormatError(ValueError):
    pass


def _no_float(text):
    raise FormatError(f"floating-point number {text} is not allowed")


def _no_constant(text):
    raise FormatError(f"{text} is not allowed")


def _no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise FormatError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _check_values(value, where="$"):
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if not -MAX_INT <= value <= MAX_INT:
            raise FormatError(f"{where}: integer outside the allowed range")
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check_values(item, f"{where}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not KEY.match(key):
                raise FormatError(f"{where}: key {key!r} is not ASCII letters, digits and underscores")
            _check_values(item, f"{where}.{key}")
        return
    raise FormatError(f"{where}: a {type(value).__name__} is not allowed")


def parse(text):
    """Parse JSON text, keeping to the value types of section 1."""
    obj = json.loads(text, parse_float=_no_float, parse_constant=_no_constant,
                     object_pairs_hook=_no_duplicates)
    _check_values(obj)
    return obj


def canonical(obj):
    """RFC 8785 for the values section 1 allows (section 2)."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise FormatError(f"text that is not valid Unicode: {exc}") from exc


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def commitment(salt_hex, record):
    """Section 3: the salt enters as its 64-character hex text."""
    return sha256_hex(b"losenergy/commit/v1\n" + salt_hex.encode("ascii") + b"\n" + canonical(record))


def entry_hash(entry):
    """Section 4: the hash of the entry without its own entry_hash."""
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return sha256_hex(b"losenergy/entry/v1\n" + canonical(body))


def merkle_root(leaves):
    """RFC 6962 Merkle Tree Hash over a list of byte strings (section 5)."""
    def mth(items):
        n = len(items)
        if n == 0:
            return hashlib.sha256(b"").digest()
        if n == 1:
            return hashlib.sha256(b"\x00" + items[0]).digest()
        k = 1
        while k * 2 < n:
            k *= 2
        return hashlib.sha256(b"\x01" + mth(items[:k]) + mth(items[k:])).digest()
    return mth(list(leaves)).hex()


def record_problems(record):
    """What in a record breaks section 1, as a list of sentences."""
    if not isinstance(record, dict):
        return ["the record is not an object"]
    out = []
    for field in ("schema", "kind", "subject", "made_at"):
        if field not in record:
            out.append(f"the record has no {field}")
    if "schema" in record and record["schema"] != "losenergy.record/1":
        out.append(f"record schema is {record['schema']!r}, not 'losenergy.record/1'")
    if "kind" in record and record["kind"] not in KINDS:
        out.append(f"record kind {record['kind']!r} is not one of {', '.join(sorted(KINDS))}")
    if "subject" in record and not (isinstance(record["subject"], str) and record["subject"]):
        out.append("record subject is not a non-empty string")
    if "made_at" in record and not (isinstance(record["made_at"], str) and TIME.match(record["made_at"])):
        out.append("record made_at is not YYYY-MM-DDTHH:MM:SSZ")
    for field in ("quantity", "value"):
        value = record.get(field)
        if field == "value" and value is not None and not (isinstance(value, str) and DECIMAL.match(value)):
            out.append(f"record value {value!r} is not a decimal string")
    for field in ("period_start", "period_end"):
        value = record.get(field)
        if value is not None and not (isinstance(value, str) and DATE.match(value)):
            out.append(f"record {field} is not YYYY-MM-DD or null")
    value = record.get("document_sha256")
    if value is not None and not (isinstance(value, str) and HEX64.match(value)):
        out.append("record document_sha256 is not 64 lowercase hex characters")
    refs = record.get("refs")
    if refs is not None and not (isinstance(refs, list) and all(
            isinstance(r, int) and not isinstance(r, bool) and r >= 1 for r in refs)):
        out.append("record refs is not a list of seq numbers")
    return out


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _date(text):
    return dt.date.fromisoformat(text)


def _time(text):
    return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


# ------------------------------------------------------------------ reporting

class Report:
    def __init__(self):
        self.failures = {n: [] for n in CHECKS}
        self.warnings = []
        self.summary = {}
        self.skipped = set()

    def fail(self, check, message):
        self.failures[check].append(message)

    def warn(self, message):
        self.warnings.append(message)

    def failed(self, strict=False):
        return any(self.failures.values()) or (strict and bool(self.warnings))

    def print(self, root, strict=False, out=sys.stdout):
        print(f"LosEnergy register check (sealed-record format 1): {root}", file=out)
        for n, name in CHECKS.items():
            if n in self.skipped:
                status = "SKIPPED"
            else:
                status = "FAIL" if self.failures[n] else "OK"
            detail = self.summary.get(n, "")
            print(f"  {n} {name:<16} {status:<7} {detail}".rstrip(), file=out)
            for message in self.failures[n][:25]:
                print(f"      - {message}", file=out)
            if len(self.failures[n]) > 25:
                print(f"      - and {len(self.failures[n]) - 25} more", file=out)
        if self.warnings:
            print("  Warnings:", file=out)
            for message in self.warnings:
                print(f"      - {message}", file=out)
        verdict = "FAIL" if self.failed(strict) else "PASS"
        print(f"  Result: {verdict}", file=out)


# ------------------------------------------------------------------ files

def _read_canonical_file(path, report, check):
    """A file holding one canonical JSON object and one LF. Returns (object, raw bytes)."""
    raw = path.read_bytes()
    if not raw.endswith(b"\n") or raw.endswith(b"\n\n"):
        report.fail(check, f"{path.name}: does not end with exactly one LF")
    body = raw[:-1] if raw.endswith(b"\n") else raw
    try:
        obj = parse(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        report.fail(check, f"{path.name}: not valid JSON under section 1 ({exc})")
        return None, raw
    try:
        if canonical(obj) != body:
            report.fail(check, f"{path.name}: not in canonical form")
    except FormatError as exc:
        report.fail(check, f"{path.name}: {exc}")
    return obj, raw


def load_entries(path, report):
    """Checks 1 to 4 on register/entries.jsonl. Returns the parsed entries."""
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        report.fail(1, "the last line does not end with LF")
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    entries = []
    for number, line in enumerate(lines, 1):
        try:
            entry = parse(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            report.fail(1, f"line {number}: not valid JSON under section 1 ({exc})")
            entries.append(None)
            continue
        if not isinstance(entry, dict):
            report.fail(1, f"line {number}: not an object")
            entries.append(None)
            continue
        try:
            if canonical(entry) != line:
                report.fail(1, f"line {number}: does not re-serialise to its own bytes")
        except FormatError as exc:
            report.fail(1, f"line {number}: {exc}")
        missing = ENTRY_FIELDS - entry.keys()
        if missing:
            report.fail(1, f"line {number}: missing {', '.join(sorted(missing))}")
        unknown = entry.keys() - ENTRY_FIELDS - {"supersedes"}
        if unknown:
            report.warn(f"line {number}: fields the format does not name: {', '.join(sorted(unknown))}")
        if entry.get("schema") != "losenergy.entry/1":
            report.fail(1, f"line {number}: schema is not 'losenergy.entry/1'")
        label = entry.get("label")
        if not (isinstance(label, str) and 1 <= len(label) <= 200 and "\n" not in label and "\r" not in label):
            report.fail(1, f"line {number}: label is not one line of 1 to 200 characters")
        for field in ("commitment", "prev", "entry_hash"):
            if not (isinstance(entry.get(field), str) and HEX64.match(entry[field])):
                report.fail(1, f"line {number}: {field} is not 64 lowercase hex characters")
        if not (isinstance(entry.get("registered_at"), str) and TIME.match(entry["registered_at"])):
            report.fail(1, f"line {number}: registered_at is not YYYY-MM-DDTHH:MM:SSZ")
        entries.append(entry)

    previous_hash, previous_time = ZERO, None
    for number, entry in enumerate(entries, 1):
        if entry is None:
            previous_hash = None
            continue
        if entry.get("seq") != number or not _is_int(entry.get("seq")):
            report.fail(2, f"line {number}: seq is {entry.get('seq')!r}, not {number}")
        if "supersedes" in entry:
            target = entry["supersedes"]
            if not (_is_int(target) and 1 <= target < number):
                report.fail(2, f"seq {number}: supersedes {target!r}, which is not an earlier seq")
        if previous_hash is not None and entry.get("prev") != previous_hash:
            report.fail(3, f"seq {number}: prev does not equal the entry_hash before it")
        try:
            if entry_hash(entry) != entry.get("entry_hash"):
                report.fail(3, f"seq {number}: entry_hash does not recompute")
        except FormatError as exc:
            report.fail(3, f"seq {number}: {exc}")
        previous_hash = entry.get("entry_hash")
        stamp = entry.get("registered_at")
        if isinstance(stamp, str) and TIME.match(stamp):
            if previous_time is not None and stamp < previous_time:
                report.fail(4, f"seq {number}: registered_at {stamp} is earlier than the line before")
            previous_time = stamp
    report.summary[1] = f"{len(entries)} lines"
    report.summary[2] = f"seq 1 to {len(entries)}" if entries else "empty register"
    return entries


def check_statements(roots, entries, report):
    """Check 5. Returns the statements in date order as (path, statement, raw bytes)."""
    files = sorted(p for p in roots.glob("*.json") if re.match(r"^\d{4}-\d{2}-\d{2}\.json$", p.name))
    if not files:
        if entries:
            report.fail(5, "no daily statements in roots/")
        report.summary[5] = "no statements"
        return []
    statements = []
    expected_first, previous_hash, previous_date = 1, ZERO, None
    for path in files:
        stmt, raw = _read_canonical_file(path, report, 5)
        if not isinstance(stmt, dict):
            if stmt is not None:
                report.fail(5, f"{path.name}: not an object")
            expected_first, previous_hash, previous_date = None, sha256_hex(raw), None
            continue
        name = path.name
        missing = DAY_FIELDS - stmt.keys()
        if missing:
            report.fail(5, f"{name}: missing {', '.join(sorted(missing))}")
            continue
        unknown = stmt.keys() - DAY_FIELDS
        if unknown:
            report.warn(f"{name}: fields the format does not name: {', '.join(sorted(unknown))}")
        if stmt["schema"] != "losenergy.day/1":
            report.fail(5, f"{name}: schema is not 'losenergy.day/1'")
        if stmt["date"] != path.stem:
            report.fail(5, f"{name}: date is {stmt['date']!r}")
        if not (isinstance(stmt["made_at"], str) and TIME.match(stmt["made_at"])):
            report.fail(5, f"{name}: made_at is not YYYY-MM-DDTHH:MM:SSZ")
        elif stmt["made_at"][:10] != path.stem:
            report.warn(f"{name}: made_at {stmt['made_at']} is not on the statement's date")
        first, last = stmt["first_seq"], stmt["last_seq"]
        if not (_is_int(first) and _is_int(last) and first >= 1 and last >= first - 1):
            report.fail(5, f"{name}: first_seq {first!r} and last_seq {last!r} are not a range")
            continue
        if expected_first is not None and first != expected_first:
            report.fail(5, f"{name}: starts at seq {first}, but the register needs {expected_first} next "
                           "(a gap or an overlap)")
        if last > len(entries):
            report.fail(5, f"{name}: covers up to seq {last}, but the register has {len(entries)} entries")
        else:
            covered = entries[first - 1:last]
            if any(e is None or not isinstance(e.get("entry_hash"), str) or not HEX64.match(e["entry_hash"])
                   for e in covered):
                report.fail(5, f"{name}: covers entries that could not be read")
            else:
                root = merkle_root([bytes.fromhex(e["entry_hash"]) for e in covered])
                if root != stmt["merkle_root"]:
                    report.fail(5, f"{name}: merkle_root does not recompute")
                head = ZERO if last == 0 else (entries[last - 1] or {}).get("entry_hash")
                if head != stmt["register_head"]:
                    report.fail(5, f"{name}: register_head is not the entry_hash of seq {last}")
        if previous_hash is not None and stmt["prev_day"] != previous_hash:
            report.fail(5, f"{name}: prev_day does not equal the hash of the statement before it")
        if DATE.match(path.stem):
            day = _date(path.stem)
            if previous_date is not None and day != previous_date + dt.timedelta(days=1):
                gap_from = previous_date + dt.timedelta(days=1)
                gap_to = day - dt.timedelta(days=1)
                span = gap_from.isoformat() if gap_from == gap_to else f"{gap_from} to {gap_to}"
                report.warn(f"no daily statement for {span}")
            previous_date = day
        expected_first, previous_hash = last + 1, sha256_hex(raw)
        statements.append((path, stmt, raw))
    if statements and expected_first is not None and expected_first <= len(entries):
        report.warn(f"entries {expected_first} to {len(entries)} are not yet covered by a daily statement")
    if statements:
        n = len(statements)
        span = statements[0][1]["date"] if n == 1 else f"{statements[0][1]['date']} to {statements[-1][1]['date']}"
        report.summary[5] = f"{n} day{'s' if n != 1 else ''}, {span}"
    return statements


# ------------------------------------------------------------------ check 6: stamps

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _openssl(args):
    return subprocess.run(["openssl", *args], capture_output=True, text=True)


def token_facts(token):
    """Time, hash algorithm and imprint of an RFC 3161 response, as openssl prints them."""
    out = _openssl(["ts", "-reply", "-in", str(token), "-text"])
    if out.returncode != 0:
        return None
    text = out.stdout
    facts = {}
    m = re.search(r"Time stamp: (\w{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)? (\d{4}) GMT", text)
    if m and m.group(1) in MONTHS:
        facts["time"] = dt.datetime(int(m.group(6)), MONTHS[m.group(1)], int(m.group(2)),
                                    int(m.group(3)), int(m.group(4)), int(m.group(5)),
                                    tzinfo=dt.timezone.utc)
    m = re.search(r"Hash Algorithm: (\S+)", text)
    if m:
        facts["algorithm"] = m.group(1).lower()
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == "Message data:":
            hex_pairs = []
            for row in lines[i + 1:]:
                m = re.match(r"^\s+[0-9a-f]{4} - ((?:[0-9a-f]{2}[ -]?){1,16})", row)
                if not m:
                    break
                hex_pairs += re.findall(r"[0-9a-f]{2}", m.group(1))
            facts["imprint"] = "".join(hex_pairs)
            break
    return facts


def _trust_files(root, authority):
    folder = root / "tsa" / authority
    ca = next((folder / n for n in ("root.pem", "cacert.pem") if (folder / n).is_file()), None)
    untrusted = next((folder / n for n in ("chain.pem", "tsa.crt") if (folder / n).is_file()), None)
    return ca, untrusted


def _system_trust():
    paths = ssl.get_default_verify_paths()
    if paths.cafile and Path(paths.cafile).is_file():
        return ["-CAfile", paths.cafile]
    if paths.capath and Path(paths.capath).is_dir():
        return ["-CApath", paths.capath]
    return []


def _attime_unsupported(out):
    """openssl refused -attime itself (LibreSSL's ts, as on macOS), rather than the token."""
    text = (out.stderr or "") + (out.stdout or "")
    return "attime" in text and ("unknown option" in text.lower() or "usage" in text.lower()
                                 or "invalid" in text.lower())


def verify_token(root, statement_path, token, authority):
    """(verified, facts, message) for one token over one statement file.

    The certificates are checked as they stood when the authority signed (-attime, the token's
    own time), as RFC 3161 intends: a certificate that expires later does not undo a stamp made
    while it was valid. Checked at today's date instead, every DigiCert token would fail from
    November 2031, when its chain's root expires, and every token from 2038. An openssl that does
    not know -attime is asked again without it, and the result says so."""
    ca, untrusted = _trust_files(root, authority)
    facts = token_facts(token) or {}
    args = ["ts", "-verify", "-data", str(statement_path), "-in", str(token)]
    args += ["-CAfile", str(ca)] if ca else _system_trust()
    if untrusted:
        args += ["-untrusted", str(untrusted)]
    when = facts.get("time")
    note = ""
    out = _openssl(args + (["-attime", str(int(when.timestamp()))] if when else []))
    if when and out.returncode != 0 and _attime_unsupported(out):
        out = _openssl(args)
        note = " (this openssl cannot check at the stamp's time; checked at today's date)"
    if out.returncode != 0 or "Verification: OK" not in out.stdout:
        reason = (out.stderr.strip().splitlines() or ["no reason given"])[-1]
        return False, facts, reason + note
    return True, facts, note


OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_BITCOIN = bytes.fromhex("0588960d73d71901")
OTS_PENDING = bytes.fromhex("83dfe30d2ef90c8e")


class _Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, n):
        if self.at + n > len(self.data):
            raise ValueError("the proof ends early")
        chunk = self.data[self.at:self.at + n]
        self.at += n
        return chunk

    def byte(self):
        return self.take(1)[0]

    def varuint(self):
        value, shift = 0, 0
        while True:
            b = self.byte()
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7

    def varbytes(self):
        return self.take(self.varuint())


def _ots_unary(tag, msg):
    if msg is None:
        return None
    if tag == 0x08:
        return hashlib.sha256(msg).digest()
    if tag == 0x02:
        return hashlib.sha1(msg).digest()
    if tag == 0x03:
        try:
            return hashlib.new("ripemd160", msg).digest()
        except ValueError:
            return None
    if tag == 0x67:
        return None  # keccak-256 is not in the standard library; the structure is still read
    if tag == 0xF2:
        return msg[::-1]
    if tag == 0xF3:
        return msg.hex().encode("ascii")
    raise ValueError(f"unknown operation 0x{tag:02x}")


def ots_status(path, digest_hex):
    """('complete' | 'pending' | 'invalid', detail) for an OpenTimestamps proof.

    'complete' means a Bitcoin attestation is present; checking it against the
    block chain needs a Bitcoin node, which `ots verify` uses.
    """
    try:
        reader = _Reader(path.read_bytes())
        if reader.take(len(OTS_MAGIC)) != OTS_MAGIC:
            return "invalid", "not an OpenTimestamps proof"
        reader.varuint()  # proof format version
        if reader.byte() != 0x08:
            return "invalid", "the file hash is not SHA-256"
        if reader.take(32).hex() != digest_hex:
            return "invalid", "the proof is for another file"
        found = []

        def walk(msg):
            tag = reader.byte()
            while tag == 0xFF:
                step(reader.byte(), msg)
                tag = reader.byte()
            step(tag, msg)

        def step(tag, msg):
            if tag == 0x00:
                kind, payload = reader.take(8), reader.varbytes()
                if kind == OTS_BITCOIN:
                    found.append(("bitcoin", str(_Reader(payload).varuint())))
                elif kind == OTS_PENDING:
                    found.append(("pending", _Reader(payload).varbytes().decode("utf-8", "replace")))
                else:
                    found.append(("other", kind.hex()))
            elif tag in (0xF0, 0xF1):
                arg = reader.varbytes()
                walk(None if msg is None else (msg + arg if tag == 0xF0 else arg + msg))
            else:
                walk(_ots_unary(tag, msg))

        walk(bytes.fromhex(digest_hex))
    except (ValueError, OSError, RecursionError) as exc:
        return "invalid", str(exc)
    blocks = sorted({v for k, v in found if k == "bitcoin"}, key=int)
    if blocks:
        return "complete", f"Bitcoin block {', '.join(blocks)} (check it against the chain with `ots verify`)"
    if any(k == "pending" for k, _ in found):
        return "pending", "waiting for Bitcoin (calendars: " + ", ".join(v for k, v in found if k == "pending") + ")"
    return "invalid", "no attestation in the proof"


def check_stamps(root, statements, report):
    """Check 6. Returns {date: earliest verified stamp time}."""
    if shutil.which("openssl") is None:
        report.fail(6, "openssl is not installed (or run with --no-timestamps)")
        return {}
    roots = root / "roots"
    stamped, two_authorities, ots_counts = {}, 0, {"complete": 0, "pending": 0, "missing": 0, "invalid": 0}
    for path, stmt, raw in statements:
        date, digest = stmt["date"], sha256_hex(raw)
        verified = []
        for token in sorted(roots.glob(f"{date}.*.tsr")):
            authority = token.name[len(date) + 1:-len(".tsr")]
            ok, facts, reason = verify_token(root, path, token, authority)
            if not ok:
                report.fail(6, f"{token.name}: does not verify ({reason})")
                continue
            if reason:
                report.warn(f"{token.name}: verifies{reason}")
            if facts.get("algorithm") not in (None, "sha256"):
                report.fail(6, f"{token.name}: imprint uses {facts['algorithm']}, not sha256")
            if "imprint" in facts and facts["imprint"] != digest:
                report.fail(6, f"{token.name}: imprint is not the statement hash")
            when = facts.get("time")
            if when is None:
                report.fail(6, f"{token.name}: could not read its time")
                continue
            if when.date() < _date(date):
                report.fail(6, f"{token.name}: stamped {when:%Y-%m-%d %H:%M:%S}Z, before the statement's date")
            if isinstance(stmt.get("made_at"), str) and TIME.match(stmt["made_at"]) and when < _time(stmt["made_at"]):
                report.fail(6, f"{token.name}: stamped before the statement's made_at")
            verified.append((authority, when))
        if not verified:
            report.fail(6, f"{date}: no RFC 3161 token verifies")
        else:
            stamped[date] = min(w for _, w in verified)
            names = sorted({a for a, _ in verified})
            if len(names) >= 2:
                two_authorities += 1
            else:
                report.warn(f"{date}: stamped by one authority only ({names[0]}); two are expected")
        ots = roots / f"{date}.json.ots"
        if not ots.is_file():
            ots_counts["missing"] += 1
            report.warn(f"{date}: no OpenTimestamps proof")
        else:
            status, detail = ots_status(ots, digest)
            ots_counts[status] += 1
            if status == "invalid":
                report.fail(6, f"{ots.name}: {detail}")
            elif status == "pending":
                report.warn(f"{ots.name}: {detail}")
    parts = [f"{len(stamped)} of {len(statements)} days stamped, {two_authorities} by two authorities"]
    parts.append("OpenTimestamps: " + ", ".join(f"{n} {k}" for k, n in ots_counts.items() if n))
    report.summary[6] = "; ".join(parts)
    return stamped


# ------------------------------------------------------------------ check 7: reveals

def check_reveals(root, entries, statements, stamped, report):
    files = sorted((root / "reveals").glob("*.json")) if (root / "reveals").is_dir() else []
    revealed = 0
    for path in files:
        if not re.match(r"^\d{6}\.json$", path.name):
            report.warn(f"reveals/{path.name}: not named NNNNNN.json, not checked")
            continue
        obj, _ = _read_canonical_file(path, report, 7)
        if not isinstance(obj, dict):
            continue
        name = f"reveals/{path.name}"
        if set(obj.keys()) != REVEAL_FIELDS:
            report.fail(7, f"{name}: fields are {', '.join(sorted(obj.keys()))}, not record, salt, schema, seq")
            continue
        if obj["schema"] != "losenergy.reveal/1":
            report.fail(7, f"{name}: schema is not 'losenergy.reveal/1'")
        seq = obj["seq"]
        if not _is_int(seq) or seq != int(path.stem):
            report.fail(7, f"{name}: seq is {seq!r}")
            continue
        if not (isinstance(obj["salt"], str) and HEX64.match(obj["salt"])):
            report.fail(7, f"{name}: salt is not 64 lowercase hex characters")
            continue
        for problem in record_problems(obj["record"]):
            report.fail(7, f"{name}: {problem}")
        if seq > len(entries) or entries[seq - 1] is None:
            report.fail(7, f"{name}: the register has no readable entry {seq}")
            continue
        if commitment(obj["salt"], obj["record"]) != entries[seq - 1].get("commitment"):
            report.fail(7, f"{name}: its commitment does not equal entry {seq}'s")
            continue
        revealed += 1
        covering = next((s for _, s, _ in statements if s["first_seq"] <= seq <= s["last_seq"]), None)
        if covering is None:
            report.fail(7, f"{name}: entry {seq} is not covered by any daily statement")
    report.summary[7] = f"{revealed} of {len(files)} reveals match their entries"


# ------------------------------------------------------------------ the whole check

def verify(root, timestamps=True):
    root = Path(root)
    report = Report()
    register = root / "register" / "entries.jsonl"
    if not register.is_file():
        raise FileNotFoundError(f"no register/entries.jsonl in {root}")
    entries = load_entries(register, report)
    statements = check_statements(root / "roots", entries, report) if (root / "roots").is_dir() else []
    if not (root / "roots").is_dir() and entries:
        report.fail(5, "no roots/ folder")
    if timestamps:
        stamped = check_stamps(root, statements, report)
    else:
        stamped = {}
        report.skipped.add(6)
        report.warn("timestamps not checked (--no-timestamps)")
    check_reveals(root, entries, statements, stamped, report)
    return report


# ------------------------------------------------------------------ self-test against the vectors

def self_test(vectors_path, out=sys.stdout):
    v = json.loads(Path(vectors_path).read_text(encoding="utf-8"))
    problems, counted = [], 0

    def expect(condition, message):
        nonlocal counted
        counted += 1
        if not condition:
            problems.append(message)

    records = v["records"]
    for i, item in enumerate(records, 1):
        record = item["record"]
        expect(canonical(record).decode("utf-8") == item["canonical_text"], f"record {i}: canonical text differs")
        expect(item["salt"] == sha256_hex(f"losenergy test salt {i}".encode()), f"record {i}: test salt differs")
        expect(commitment(item["salt"], record) == item["commitment"], f"record {i}: commitment differs")
        expect(not record_problems(record), f"record {i}: {record_problems(record)}")
    entries, previous = [], ZERO
    for i, line in enumerate(v["register_lines"], 1):
        expect(line.endswith("\n") and not line.endswith("\n\n"), f"line {i}: not one LF at the end")
        entry = parse(line[:-1])
        expect(canonical(entry).decode("utf-8") + "\n" == line, f"line {i}: not canonical")
        expect(entry["seq"] == i, f"line {i}: seq")
        expect(entry["prev"] == previous, f"line {i}: prev")
        expect(entry_hash(entry) == entry["entry_hash"] == v["entry_hashes"][i - 1], f"line {i}: entry_hash")
        expect(entry["commitment"] == records[i - 1]["commitment"], f"line {i}: commitment")
        previous = entry["entry_hash"]
        entries.append(entry)
    previous_day = ZERO
    for day in v["days"]:
        raw = day["file_text"].encode("utf-8")
        stmt = parse(day["file_text"].rstrip("\n"))
        label = stmt["date"]
        expect(raw == canonical(stmt) + b"\n", f"day {label}: not canonical with one LF")
        expect(sha256_hex(raw) == day["statement_hash"], f"day {label}: statement hash")
        covered = entries[stmt["first_seq"] - 1:stmt["last_seq"]]
        expect(merkle_root([bytes.fromhex(e["entry_hash"]) for e in covered]) == stmt["merkle_root"],
               f"day {label}: merkle_root")
        head = ZERO if stmt["last_seq"] == 0 else entries[stmt["last_seq"] - 1]["entry_hash"]
        expect(head == stmt["register_head"], f"day {label}: register_head")
        expect(stmt["prev_day"] == previous_day, f"day {label}: prev_day")
        previous_day = day["statement_hash"]
    for item in v["reveals"]:
        reveal = parse(item["file_text"].rstrip("\n"))
        seq = reveal["seq"]
        expect(canonical(reveal) + b"\n" == item["file_text"].encode("utf-8"), f"reveal {seq}: not canonical")
        expect(commitment(reveal["salt"], reveal["record"]) == entries[seq - 1]["commitment"],
               f"reveal {seq}: commitment")
        expect(reveal["record"] == records[seq - 1]["record"], f"reveal {seq}: record differs from vector")
    for item in v["merkle"]:
        leaves = [bytes.fromhex(x) for x in item["leaves_hex"]]
        expect(merkle_root(leaves) == item["root"], f"merkle root over {len(leaves)} leaves")
    reference = [b"", b"\x00", b"\x10", bytes.fromhex("2021"), bytes.fromhex("3031"),
                 bytes.fromhex("40414243"), bytes.fromhex("5051525354555657"),
                 bytes.fromhex("606162636465666768696a6b6c6d6e6f")]
    expect(merkle_root(reference) == "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
           "Certificate Transparency's reference root for eight leaves")
    for message in problems:
        print(f"  FAIL {message}", file=out)
    print(f"Self-test: {counted - len(problems)} of {counted} values reproduced", file=out)
    return not problems


# ------------------------------------------------------------------ tamper tests (T1)

def _flip_hex_in_field(text, field):
    """Change one hex character inside the value of `field`, keeping the JSON valid."""
    m = re.search(rf'"{field}":"([0-9a-f]+)"', text)
    if not m:
        return None
    i = m.start(1) + len(m.group(1)) // 2
    return text[:i] + ("0" if text[i] != "0" else "1") + text[i + 1:]


def tamper_test(root, timestamps=True, out=sys.stdout):
    root = Path(root)
    base = verify(root, timestamps)
    if base.failed():
        print("The register must pass before the tamper tests can run.", file=out)
        return False
    cases = []
    entries_path = root / "register" / "entries.jsonl"
    lines = entries_path.read_text(encoding="utf-8").splitlines(keepends=True)
    if lines:
        cases.append(("one character of a commitment in the last register line",
                      lambda tmp: _rewrite_line(tmp, len(lines) - 1, "commitment"), {3}))
        cases.append(("one byte of the first register line",
                      lambda tmp: _flip_byte(tmp / "register" / "entries.jsonl", 10), {1, 3}))
    days = sorted(p for p in (root / "roots").glob("*.json") if re.match(r"^\d{4}-\d{2}-\d{2}\.json$", p.name))
    if days:
        last = days[-1].name
        expected = {5, 6} if timestamps else {5}
        cases.append((f"one character of merkle_root in {last}",
                      lambda tmp: _rewrite_file(tmp / "roots" / last, "merkle_root"), expected))
    reveals = sorted((root / "reveals").glob("*.json")) if (root / "reveals").is_dir() else []
    if reveals:
        name = reveals[0].name
        cases.append((f"one character of the salt in reveals/{name}",
                      lambda tmp: _rewrite_file(tmp / "reveals" / name, "salt"), {7}))
    removal = None
    if timestamps and days:
        for day in days:
            tokens = sorted((root / "roots").glob(f"{day.stem}.*.tsr"))
            authorities = {t.name[len(day.stem) + 1:-4] for t in tokens}
            if len(authorities) >= 2:
                removal = tokens[0]
                break
    all_ok = True
    for description, mutate, expected in cases:
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "register"
            shutil.copytree(root, copy)
            mutate(copy)
            report = verify(copy, timestamps)
            failed_checks = {n for n, msgs in report.failures.items() if msgs}
            caught = bool(failed_checks & expected)
            all_ok &= caught
            where = ", ".join(str(n) for n in sorted(failed_checks)) or "none"
            print(f"  {'OK  ' if caught else 'MISS'} {description}: failed at check {where}", file=out)
    if removal is not None:
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "register"
            shutil.copytree(root, copy)
            (copy / "roots" / removal.name).unlink()
            report = verify(copy, timestamps)
            passed = not report.failed()
            all_ok &= passed
            print(f"  {'OK  ' if passed else 'MISS'} without {removal.name}: "
                  f"{'still passes on the other authority' if passed else 'fails'}", file=out)
    elif timestamps:
        print("  (no day has two authorities, so the token-removal test was not run)", file=out)
    print(f"Tamper tests: {'all caught' if all_ok else 'SOMETHING WAS NOT CAUGHT'}", file=out)
    return all_ok


def _rewrite_line(tmp, index, field):
    path = tmp / "register" / "entries.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    lines[index] = _flip_hex_in_field(lines[index], field)
    path.write_text("".join(lines), encoding="utf-8")


def _rewrite_file(path, field):
    path.write_text(_flip_hex_in_field(path.read_text(encoding="utf-8"), field), encoding="utf-8")


def _flip_byte(path, offset):
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


# ------------------------------------------------------------------ main

def main(argv=None):
    parser = argparse.ArgumentParser(description="Check the LosEnergy public register.")
    parser.add_argument("--root", default=".", help="the register's folder (default: here)")
    parser.add_argument("--self-test", metavar="VECTORS", help="reproduce the values in a test-vector file")
    parser.add_argument("--tamper-test", action="store_true", help="check that tampering is caught")
    parser.add_argument("--no-timestamps", action="store_true", help="skip check 6")
    parser.add_argument("--strict", action="store_true", help="count warnings as failures")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            return 0 if self_test(args.self_test) else 1
        if args.tamper_test:
            return 0 if tamper_test(args.root, not args.no_timestamps) else 1
        report = verify(args.root, not args.no_timestamps)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Could not run: {exc}", file=sys.stderr)
        return 2
    report.print(Path(args.root).resolve(), args.strict)
    return 1 if report.failed(args.strict) else 0


if __name__ == "__main__":
    sys.exit(main())
