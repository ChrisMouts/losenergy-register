# LosEnergy public register

Every estimate, flag, call and document that LosEnergy seals is committed here **before** the truth is known, and revealed here **after**. Anyone can check that a number existed on a given day and has not changed since, without seeing it in advance.

This repository holds register files only, never data. Records and their salts stay private until they are revealed.

**Status:** empty until the first sealing run of 2027. Earlier ledger rows, kept since 13 November 2026, enter as backfills labelled "first independently timestamped on <date>; earlier dates self-asserted".

## What is here

| Path | What it holds |
| --- | --- |
| `register.jsonl` | One line per entry: its number, time, commitment, and the hash of the line before |
| `roots/` | One root a day over the new commitments, with its RFC 3161 timestamp tokens and its OpenTimestamps proof |
| `reveals/` | For each revealed entry, its record and salt |
| `tsa/` | The certificate chains of the timestamp authorities |
| `verify.py` | The checker |
| `SPEC.md` | The sealing specification (v0.1) |
| `examples/` | A test register built from the specification's test vectors, stamped by local test authorities |

## Check it yourself

You need Python 3.9 or later and OpenSSL. The OpenTimestamps client (`pip install opentimestamps-client`) is optional.

```
git clone <this repository>
cd losenergy-register
python3 verify.py                                       # the register
python3 verify.py examples                              # the test register
python3 verify.py --self-test tests/test_vectors.json   # the checker against the spec's vectors
python3 -m unittest discover -s tests                   # the T1 tests
```

`verify.py` prints PASS, or each problem it finds, and exits with a non-zero status when there is one.

**A PASS means** that every entry is chained to the one before it, every daily root matches the register, each root was stamped by at least one independent authority no later than the day after its date, and every reveal opens its commitment. **It does not mean** that an estimate was right: the scorecard on [losenergy.eu](https://losenergy.eu) shows that.

`verify.py` was written from `SPEC.md` alone, without reading the sealing code.
