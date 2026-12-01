"""Build an example register from the spec's test vectors, stamped by two local TEST authorities.

    python3 tests/build_example.py OUT_DIR [--gap]

The example shows what verify.py checks. Its timestamp authorities are throwaway local
ones made with OpenSSL, not real ones: their tokens prove nothing about real time.
--gap dates the third root two days later, to show a missed day.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify  # noqa: E402

TSA_CONF = """[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
dir = {dir}
serial = $dir/serial
crypto_device = builtin
signer_cert = $dir/tsa.crt
certs = $dir/cacert.pem
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
"""


def run(*cmd, cwd=None):
    subprocess.run(cmd, cwd=cwd, check=True, capture_output=True)


def make_tsa(work: Path, name: str) -> Path:
    d = work / name
    d.mkdir()
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "cacert.pem",
        "-subj", f"/CN=LosEnergy TEST authority {name} CA", "-days", "3650", cwd=d)
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr",
        "-subj", f"/CN=LosEnergy TEST authority {name}", cwd=d)
    (d / "ext.cnf").write_text("extendedKeyUsage = critical,timeStamping\nkeyUsage = critical,digitalSignature\n")
    run("openssl", "x509", "-req", "-in", "tsa.csr", "-CA", "cacert.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "tsa.crt", "-days", "3650", "-extfile", "ext.cnf", cwd=d)
    (d / "serial").write_text("01\n")
    (d / "tsa.cnf").write_text(TSA_CONF.format(dir=d))
    return d


def stamp(tsa: Path, data: Path, out: Path) -> None:
    query = tsa / "q.tsq"
    run("openssl", "ts", "-query", "-data", str(data), "-sha256", "-cert", "-no_nonce", "-out", str(query))
    run("openssl", "ts", "-reply", "-config", str(tsa / "tsa.cnf"), "-queryfile", str(query), "-out", str(out))


def build(out: Path, gap: bool = False) -> None:
    v = json.loads((HERE / "test_vectors.json").read_text(encoding="utf-8"))
    (out / "roots").mkdir(parents=True)
    (out / "reveals").mkdir()
    (out / "register.jsonl").write_bytes("".join(e["line"] + "\n" for e in v["register"]).encode("utf-8"))
    lines = [json.loads(e["line"]) for e in v["register"]]
    dates = ["2027-01-01", "2027-01-02", "2027-01-05" if gap else "2027-01-03"]
    covers = [2, 3, 3]
    prev_root, prev_last, root_files = verify.ZERO, 0, []
    for date, last in zip(dates, covers):
        leaves = [prev_root] + [bytes.fromhex(lines[i]["c"]) for i in range(prev_last, last)]
        root = verify.merkle_root(leaves)
        obj = {"count": str(last - prev_last), "date": date, "last_seq": str(last),
               "prev_root": prev_root.hex(), "root": root.hex()}
        path = out / "roots" / f"{date}.json"
        path.write_bytes(verify.canonical(obj))
        root_files.append(path)
        prev_root, prev_last = root, last
    for seq, key in enumerate(("v1", "v2", "v3"), start=1):
        reveal = {"record": v[key]["record"], "salt": v[key]["salt"], "seq": str(seq)}
        (out / "reveals" / f"{seq}.json").write_bytes(verify.canonical(reveal))
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("test-a", "test-b"):
            tsa = make_tsa(Path(tmp), name)
            chain = out / "tsa" / name
            chain.mkdir(parents=True)
            (chain / "cacert.pem").write_bytes((tsa / "cacert.pem").read_bytes())
            (chain / "tsa.crt").write_bytes((tsa / "tsa.crt").read_bytes())
            for path in root_files:
                stamp(tsa, path, path.with_name(f"{path.stem}.{name}.tsr"))
    (out / "README.md").write_text(
        "# Example register (TEST)\n\nBuilt by `tests/build_example.py` from the test vectors of SPEC.md. "
        "Every record is fictitious, and the two timestamp authorities are local test authorities, not real ones.\n\n"
        "    python3 verify.py examples\n", encoding="utf-8")


if __name__ == "__main__":
    target = Path(sys.argv[1])
    if target.exists() and any(target.iterdir()):
        sys.exit(f"{target} is not empty")
    build(target, gap="--gap" in sys.argv)
    print(f"built {target}")
