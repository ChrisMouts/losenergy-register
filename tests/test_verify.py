"""Tests for verify.py, including the three checks of test T1 (SPEC.md, section 8).

    python3 -m unittest discover -s tests
"""
import io
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import verify  # noqa: E402
import build_example  # noqa: E402


def run_verify(path: Path) -> verify.Report:
    with redirect_stdout(io.StringIO()):
        return verify.verify(path)


class Vectors(unittest.TestCase):
    def test_self_test_passes(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(verify.self_test(HERE / "test_vectors.json"), 0)


class ExampleRegister(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.base = cls.tmp / "base"
        build_example.build(cls.base)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def copy(self, name: str) -> Path:
        target = self.tmp / name
        shutil.copytree(self.base, target)
        return target

    def test_t1_a_the_example_verifies(self):
        rep = run_verify(self.base)
        self.assertEqual(rep.failures, [])
        self.assertEqual(rep.warnings, [])

    def test_t1_b_one_changed_byte_in_any_file_fails(self):
        files = [p.relative_to(self.base) for p in sorted(self.base.rglob("*"))
                 if p.is_file() and p.suffix in {".jsonl", ".json", ".tsr"}]
        self.assertGreater(len(files), 10)
        for rel in files:
            with self.subTest(file=str(rel)):
                target = self.copy("tamper-" + str(rel).replace("/", "_"))
                data = bytearray((target / rel).read_bytes())
                # A token's signed bytes end with its signature; its unsigned parts (an embedded
                # copy of the authority's certificate) can change without touching the proof,
                # because the check uses the chain kept in tsa/. Data files: any byte.
                i = len(data) - 1 if rel.suffix == ".tsr" else len(data) // 2
                data[i] = ord("0") if data[i] != ord("0") else ord("1")
                (target / rel).write_bytes(bytes(data))
                self.assertNotEqual(run_verify(target).failures, [], f"a change to {rel} went unnoticed")

    def test_t1_c_one_authority_removed_still_verifies(self):
        target = self.copy("one-authority")
        for tsr in (target / "roots").glob("*.test-b.tsr"):
            tsr.unlink()
        self.assertEqual(run_verify(target).failures, [])

    def test_no_token_at_all_fails(self):
        target = self.copy("no-tokens")
        for tsr in (target / "roots").glob("*.tsr"):
            tsr.unlink()
        self.assertNotEqual(run_verify(target).failures, [])

    def test_a_deleted_root_breaks_the_chain(self):
        target = self.copy("deleted-root")
        for f in (target / "roots").glob("2027-01-02*"):
            f.unlink()
        self.assertNotEqual(run_verify(target).failures, [])

    def test_a_dropped_register_line_fails(self):
        target = self.copy("dropped-line")
        lines = (target / "register.jsonl").read_bytes().split(b"\n")
        (target / "register.jsonl").write_bytes(b"\n".join([lines[0], lines[2], b""]))
        self.assertNotEqual(run_verify(target).failures, [])

    def test_whitespace_in_a_line_fails(self):
        target = self.copy("whitespace")
        raw = (target / "register.jsonl").read_bytes().replace(b'","prev"', b'", "prev"', 1)
        (target / "register.jsonl").write_bytes(raw)
        self.assertNotEqual(run_verify(target).failures, [])

    def test_a_missed_day_is_a_warning_not_a_failure(self):
        target = self.tmp / "gap"
        build_example.build(target, gap=True)
        rep = run_verify(target)
        self.assertEqual(rep.failures, [])
        self.assertTrue(any("without a root" in w for w in rep.warnings))


if __name__ == "__main__":
    unittest.main()
