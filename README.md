# LosEnergy public register

LosEnergy seals its estimates, calls, rules and tests before the facts they are about are known, so that anyone can check later that they were not changed after the event.

- **Each sealed item** is one line in `register/entries.jsonl`. The line shows a public label and a salted commitment, never the value itself. The lines are numbered and hash-chained, so nothing can be removed or reordered without it showing.
- **Each day**, a statement in `roots/` fixes the register as it stands. Two independent RFC 3161 timestamp authorities stamp it, and so does OpenTimestamps, which anchors it in Bitcoin.
- **When the truth arrives** (the company reports, a later settlement run, the index settles), the record and its salt are published in `reveals/`. Anyone can then recompute the commitment and see that it matches the line sealed earlier.

The format is `SEALING_FORMAT.md` (version 1).

## Check it yourself

You need Python 3 and `openssl`. Nothing else is installed, and none of our code is needed.

```
python3 verify.py                                     # every check below
python3 verify.py --tamper-test                       # change one thing at a time; each must be caught
python3 verify.py --self-test sealing_test_vectors.json
```

`verify.py` checks seven things:

1. Every register line is in canonical form.
2. The sequence numbers have no gaps.
3. The hash chain recomputes, line by line.
4. Registration times never go backwards.
5. The daily statements cover the register with no gap or overlap. Their Merkle roots and register heads recompute, and they chain day to day. A missing day is reported.
6. Each statement carries at least one valid RFC 3161 token over its exact bytes, stamped on or after its date; two authorities are expected. The OpenTimestamps proof is reported as complete or pending. To check it against Bitcoin, run `ots verify`.
7. Each reveal is canonical, and its commitment equals the one sealed in its line.

It exits with 0 if every check passes, 1 if one fails (listing each failure), and 2 if it could not run. `--strict` also counts warnings, such as a missing day or a single authority, as failures.

### By hand

```
printf 'losenergy/commit/v1\n%s\n%s' "$SALT" "$CANONICAL_RECORD" | sha256sum      # a commitment
openssl ts -verify -data roots/DATE.json -in roots/DATE.digicert.tsr -CAfile tsa/digicert/root.pem -untrusted tsa/digicert/chain.pem
openssl ts -reply -in roots/DATE.digicert.tsr -text | grep "Time stamp"
ots verify roots/DATE.json.ots
```

## Who wrote what

The sealing step runs on LosEnergy's server and is written by Vardis. `verify.py` is written by Chris from `SEALING_FORMAT.md` and `sealing_test_vectors.json` alone, without reading the sealing code. The two sides agree only if both follow the format. `python3 verify.py --self-test sealing_test_vectors.json` reproduces every value in the vectors from their inputs.

## What is never here

A value or a salt before its reveal, data files, owner names, or anything about a natural person.
