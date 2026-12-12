"""Tests for verify.py against sealed-record format version 1.

The format itself is checked by the self-test against sealing_test_vectors.json.
Here a small register is built with verify.py's own format functions (which the
self-test has already checked), stamped by two local timestamp authorities made
on the spot, and then checked whole, tampered with, and checked again.
"""

import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify  # noqa: E402

VECTORS = HERE.parent / "sealing_test_vectors.json"
HAVE_OPENSSL = shutil.which("openssl") is not None

TSA_CONFIG = """[ tsa ]
default_tsa = tsa1
[ tsa1 ]
serial = {serial}
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
"""


def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


def make_authority(folder, name):
    """A local CA and timestamp signer: tsa/<name>/root.pem and chain.pem, plus the key."""
    folder.mkdir(parents=True)
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    run("openssl", "req", "-x509", *ec, "-keyout", "ca.key", "-out", "root.pem", "-days", "30",
        "-subj", f"/CN=Test CA {name}", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=folder)
    run("openssl", "req", *ec, "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", f"/CN=Test TSA {name}",
        cwd=folder)
    (folder / "ext.cnf").write_text("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                    "extendedKeyUsage=critical,timeStamping\n")
    run("openssl", "x509", "-req", "-in", "tsa.csr", "-CA", "root.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "chain.pem", "-days", "30", "-extfile", "ext.cnf", cwd=folder)
    (folder / "serial").write_text("01\n")
    (folder / "tsa.cnf").write_text(TSA_CONFIG.format(serial=folder / "serial"))


def stamp(statement, authority_folder, name):
    query = statement.with_suffix(f".{name}.tsq")
    run("openssl", "ts", "-query", "-data", str(statement), "-sha256", "-cert", "-out", str(query))
    run("openssl", "ts", "-reply", "-queryfile", str(query), "-signer", str(authority_folder / "chain.pem"),
        "-inkey", str(authority_folder / "tsa.key"), "-config", str(authority_folder / "tsa.cnf"),
        "-out", str(statement.parent / f"{statement.stem}.{name}.tsr"))
    query.unlink()


def build_register(root, day, made_at, authorities=("alpha", "beta"), keys=None):
    """Five entries from the vectors' records, one daily statement, five reveals."""
    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    (root / "register").mkdir(parents=True)
    (root / "roots").mkdir()
    (root / "reveals").mkdir()
    lines, entries, previous = [], [], verify.ZERO
    for i, item in enumerate(vectors["records"], 1):
        entry = {"schema": "losenergy.entry/1", "seq": i, "registered_at": made_at,
                 "label": f"Test entry {i} · {item['record']['kind']}",
                 "commitment": verify.commitment(item["salt"], item["record"]), "prev": previous}
        entry["entry_hash"] = verify.entry_hash(entry)
        previous = entry["entry_hash"]
        entries.append(entry)
        lines.append(verify.canonical(entry) + b"\n")
        reveal = {"record": item["record"], "salt": item["salt"], "schema": "losenergy.reveal/1", "seq": i}
        (root / "reveals" / f"{i:06d}.json").write_bytes(verify.canonical(reveal) + b"\n")
    (root / "register" / "entries.jsonl").write_bytes(b"".join(lines))
    statement = {"schema": "losenergy.day/1", "date": day, "first_seq": 1, "last_seq": len(entries),
                 "merkle_root": verify.merkle_root([bytes.fromhex(e["entry_hash"]) for e in entries]),
                 "register_head": entries[-1]["entry_hash"], "prev_day": verify.ZERO, "made_at": made_at}
    path = root / "roots" / f"{day}.json"
    path.write_bytes(verify.canonical(statement) + b"\n")
    for name in authorities:
        stamp(path, keys / name, name)
        (root / "tsa" / name).mkdir(parents=True, exist_ok=True)
        for f in ("root.pem", "chain.pem"):
            shutil.copy(keys / name / f, root / "tsa" / name / f)
    return path


def ots_proof(digest_hex, bitcoin_height=None):
    """A minimal OpenTimestamps proof: pending, or with one Bitcoin attestation."""
    def varuint(n):
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            out.append(b | 0x80 if n else b)
            if not n:
                return bytes(out)

    def varbytes(b):
        return varuint(len(b)) + b

    body = verify.OTS_MAGIC + varuint(1) + b"\x08" + bytes.fromhex(digest_hex)
    if bitcoin_height is None:
        body += b"\x00" + verify.OTS_PENDING + varbytes(varbytes(b"https://alice.btc.calendar.opentimestamps.org"))
    else:
        body += b"\xf0" + varbytes(b"\x01\x02") + b"\x08"
        body += b"\x00" + verify.OTS_BITCOIN + varbytes(varuint(bitcoin_height))
    return body


class TestFormat(unittest.TestCase):
    def test_vectors(self):
        with open("/dev/null", "w") as quiet:
            self.assertTrue(verify.self_test(VECTORS, out=quiet))

    def test_floats_duplicates_and_bad_keys_are_refused(self):
        for text in ('{"a":1.5}', '{"a":1e3}', '{"a":1,"a":2}', '{"a-b":1}', '{"a":NaN}',
                     '{"a":9007199254740992}'):
            with self.assertRaises(ValueError, msg=text):
                verify.parse(text)

    def test_canonical_escapes(self):
        self.assertEqual(verify.canonical({"b": "é\u001f\n", "a": 1}), '{"a":1,"b":"é\\u001f\\n"}'.encode())

    def test_record_problems(self):
        good = {"schema": "losenergy.record/1", "kind": "estimate", "subject": "LON:UKW",
                "made_at": "2026-12-31T05:20:00Z", "value": "5123456.7"}
        self.assertEqual(verify.record_problems(good), [])
        self.assertTrue(verify.record_problems(dict(good, value="1e5")))
        self.assertTrue(verify.record_problems(dict(good, kind="backfill")))


class TestOpenTimestamps(unittest.TestCase):
    def test_pending_complete_and_wrong_file(self):
        digest = hashlib.sha256(b"statement").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "d.json.ots"
            path.write_bytes(ots_proof(digest))
            self.assertEqual(verify.ots_status(path, digest)[0], "pending")
            path.write_bytes(ots_proof(digest, bitcoin_height=927_000))
            status, detail = verify.ots_status(path, digest)
            self.assertEqual(status, "complete")
            self.assertIn("927000", detail)
            self.assertEqual(verify.ots_status(path, "00" * 32)[0], "invalid")


@unittest.skipUnless(HAVE_OPENSSL, "openssl is not installed")
class TestWholeRegister(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = Path(tempfile.mkdtemp())
        for name in ("alpha", "beta"):
            make_authority(cls.keys / name, name)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.keys)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "register"
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0) - dt.timedelta(seconds=5)
        self.day, self.made_at = now.date().isoformat(), now.strftime("%Y-%m-%dT%H:%M:%SZ")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def failures(self, report):
        return {n: m for n, m in report.failures.items() if m}

    def test_a_good_register_passes(self):
        statement = build_register(self.root, self.day, self.made_at, keys=self.keys)
        (self.root / "roots" / f"{self.day}.json.ots").write_bytes(
            ots_proof(hashlib.sha256(statement.read_bytes()).hexdigest(), 927_000))
        report = verify.verify(self.root)
        self.assertEqual(self.failures(report), {})
        self.assertEqual(report.warnings, [])

    def test_tampering_is_caught_and_one_authority_is_enough(self):
        build_register(self.root, self.day, self.made_at, keys=self.keys)
        with open("/dev/null", "w") as quiet:
            self.assertTrue(verify.tamper_test(self.root, out=quiet))

    def test_one_authority_is_a_warning(self):
        build_register(self.root, self.day, self.made_at, authorities=("alpha",), keys=self.keys)
        report = verify.verify(self.root)
        self.assertEqual(self.failures(report), {})
        self.assertTrue(any("one authority" in w for w in report.warnings))
        self.assertTrue(report.failed(strict=True))

    def test_a_stamp_before_the_statements_date_fails(self):
        tomorrow = (dt.date.fromisoformat(self.day) + dt.timedelta(days=1)).isoformat()
        build_register(self.root, tomorrow, self.made_at, keys=self.keys)
        report = verify.verify(self.root)
        self.assertTrue(any("before the statement's date" in m for m in report.failures[6]))

    def test_a_token_from_an_unknown_authority_fails(self):
        build_register(self.root, self.day, self.made_at, keys=self.keys)
        shutil.copy(self.keys / "alpha" / "root.pem", self.root / "tsa" / "beta" / "root.pem")
        report = verify.verify(self.root)
        self.assertTrue(any("beta.tsr: does not verify" in m for m in report.failures[6]))

    def test_a_missing_day_is_reported(self):
        statement = build_register(self.root, self.day, self.made_at, keys=self.keys)
        first = json.loads(statement.read_text())
        later = (dt.date.fromisoformat(self.day) + dt.timedelta(days=2)).isoformat()
        nxt = {"schema": "losenergy.day/1", "date": later, "first_seq": 6, "last_seq": 5,
               "merkle_root": verify.merkle_root([]), "register_head": first["register_head"],
               "prev_day": hashlib.sha256(statement.read_bytes()).hexdigest(), "made_at": f"{later}T05:22:00Z"}
        (self.root / "roots" / f"{later}.json").write_bytes(verify.canonical(nxt) + b"\n")
        report = verify.verify(self.root, timestamps=False)
        self.assertEqual(self.failures(report), {})
        self.assertTrue(any("no daily statement for" in w for w in report.warnings))


class TestStampTime(unittest.TestCase):
    """A token is checked as its certificates stood when it was signed (-attime), so a chain that
    expires later does not undo it; an openssl without -attime is asked again, with a warning."""

    def setUp(self):
        self.when = dt.datetime(2026, 12, 12, 7, 31, 4, tzinfo=dt.timezone.utc)
        self.calls = []
        self._openssl, self._facts = verify._openssl, verify.token_facts
        verify.token_facts = lambda token: {"time": self.when, "algorithm": "sha256", "imprint": "00"}

    def tearDown(self):
        verify._openssl, verify.token_facts = self._openssl, self._facts

    def fake(self, refuse_attime=False):
        def run(args):
            self.calls.append(list(args))
            if refuse_attime and "-attime" in args:
                return subprocess.CompletedProcess(args, 1, "", "ts: Unknown option: -attime\nusage: ts -verify ...")
            return subprocess.CompletedProcess(args, 0, "Verification: OK\n", "")
        verify._openssl = run

    def test_the_chain_is_checked_at_the_stamps_own_time(self):
        self.fake()
        ok, facts, note = verify.verify_token(Path("."), Path("d.json"), Path("d.alpha.tsr"), "alpha")
        self.assertTrue(ok)
        self.assertEqual(note, "")
        args = self.calls[-1]
        self.assertEqual(args[args.index("-attime") + 1], str(int(self.when.timestamp())))

    def test_an_openssl_without_attime_is_asked_again_and_says_so(self):
        self.fake(refuse_attime=True)
        ok, facts, note = verify.verify_token(Path("."), Path("d.json"), Path("d.alpha.tsr"), "alpha")
        self.assertTrue(ok)
        self.assertEqual(len(self.calls), 2)
        self.assertNotIn("-attime", self.calls[-1])
        self.assertIn("today's date", note)


if __name__ == "__main__":
    unittest.main()
