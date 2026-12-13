# LosEnergy public register

LosEnergy seals its estimates, calls, rules and tests before the facts they are about are known, so that anyone can check later that they were not changed after the event.

- **Each sealed item** is one line in `register/entries.jsonl`. The line shows a public label and a salted commitment, never the value itself. The lines are numbered and hash-chained, so nothing can be removed or reordered without it showing.
- **Each day**, a statement in `roots/` fixes the register as it stands. Two independent RFC 3161 timestamp authorities stamp it, and so does OpenTimestamps, which anchors it in Bitcoin.
- **When the truth arrives** (the company reports, a later settlement run, the index settles), the record and its salt are published in `reveals/`. Anyone can then recompute the commitment and see that it matches the line sealed earlier.
- **Rules, tests and documents** are revealed as soon as they are sealed. Their reveal gives the document's path and SHA-256, so a copy shown later can be checked against what was fixed.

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
6. Each statement carries at least one valid RFC 3161 token over its exact bytes, stamped on or after its date; two authorities are expected. Each token's certificates are checked as they stood when it was signed, so a certificate that expires later does not undo it. The OpenTimestamps proof is reported as complete or pending. To check it against Bitcoin, run `ots verify`.
7. Each reveal is canonical, and its commitment equals the one sealed in its line.

It exits with 0 if every check passes, 1 if one fails (listing each failure), and 2 if it could not run. `--strict` also counts warnings, such as a missing day or a single authority, as failures.

### By hand

```
printf 'losenergy/commit/v1\n%s\n%s' "$SALT" "$CANONICAL_RECORD" | sha256sum      # a commitment
openssl ts -reply -in roots/DATE.digicert.tsr -text | grep "Time stamp"
openssl ts -verify -data roots/DATE.json -in roots/DATE.digicert.tsr -CAfile tsa/digicert/root.pem -untrusted tsa/digicert/chain.pem -attime SECONDS
ots verify roots/DATE.json.ots
```

`SECONDS` is the stamp's time from the line before, in seconds since 1970 (for the stamp of 12 December 2026, `date -u -d "Dec 12 07:30:25 2026" +%s` gives 1797060625). Without `-attime` the certificates are checked at today's date, and DigiCert's chain expires in November 2031.

## Two independent sides

The sealing step runs on LosEnergy's server; that side is Vardis's. `verify.py` is the other side, Chris's: it was written from `SEALING_FORMAT.md` and `sealing_test_vectors.json` alone, without reading the sealing code. The two sides agree only if both follow the format. `python3 verify.py --self-test sealing_test_vectors.json` reproduces every value in the vectors from their inputs.

## History

The register started on 11 December 2026. The first daily statement, dated that day, covers entries 1 to 28; from then on each day's statement is timestamped by two authorities and OpenTimestamps.

Entries 6 to 28 are the estimates for the first nine months of 2026 that we had recorded in our private repository in November. Their labels give those November times, which are our own claim: the independent proof for them starts with the statement of 11 December 2026.

Commits made before 12 December 2026 hold only the checker and a fictitious example register. The real register is copied in from the sealing step every day.

## What is never here

A value or a salt before its reveal, data files, or anything about a natural person. Labels name the listed companies an item is about, never a person.
