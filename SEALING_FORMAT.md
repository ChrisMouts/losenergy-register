# The sealed-record format, version 1

*Written 10 December 2026. This is the contract between the sealing step on the server (Vardis) and `verify.py` in the public register repository (Chris). The two sides are written independently: `verify.py` is written from this document and `docs/sealing_test_vectors.json` alone, without reading `src/power_nowcast/sealing/format.py`.*

## What it proves, and what it does not

**Proves**
- **Existence before a time.** A number existed, unchanged, before a time that neither of us controls. That time comes from two independent RFC 3161 timestamp authorities and from OpenTimestamps (anchored in Bitcoin).
- **Completeness.** Nothing sealed has been quietly removed or reordered: the register is numbered and hash-chained.

**Does not prove**
- **That the number was good.** Scoring does that, after the reveal.
- **That we sealed every estimate we ever made.** The register shows everything we sealed, not everything we computed. The rule that every registration is sealed is a policy, which the daily statement makes visible: one statement per day, even when there were no new entries.

**Why not a bare hash.** An estimate has few plausible values, so `SHA-256("5123456.7")` can be found by trying them. A 256-bit random salt makes each commitment unguessable until we reveal the salt.

## 1. Records

A **record** is one JSON object: an estimate, a call, a flag, a rule, a test, a decision or a document.

- **Allowed value types:** strings, integers between −(2^53 − 1) and 2^53 − 1, `true`, `false`, `null`, arrays and objects.
- **No floating-point numbers.** Quantities are decimal strings: `"5123456.7"`, never `5123456.7`. The pattern is `^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`.
- **Keys** use ASCII letters, digits and underscores only.

**Required fields**

| Field | Value |
|---|---|
| `schema` | `"losenergy.record/1"` |
| `kind` | one of `estimate`, `call`, `flag`, `rule`, `test`, `decision`, `document` |
| `subject` | what it is about: `"LON:UKW"`, `"farm:Hornsea 1"`, `"LosEnergy"` |
| `made_at` | UTC, `YYYY-MM-DDTHH:MM:SSZ` |

**Usual fields** (verification never depends on them): `quantity`, `unit`, `value`, `period_start` and `period_end` (`YYYY-MM-DD` or null), `method`, `method_version`, `code_commit`, `data_versions` (an object mapping names to strings), `title`, `document_path`, `document_sha256`, `notes`, `refs` (an array of earlier `seq` numbers).

## 2. Canonical form

The canonical form of any object in this format is **RFC 8785 (JSON Canonicalization Scheme)**. For values that section 1 allows, that is exactly:

- keys sorted by code point, no whitespace, `,` and `:` as separators;
- strings escape only `"`, `\` and control characters, using `\b \f \n \r \t` and `\u00XX` (lowercase hex) for the others;
- every other character is written as UTF-8, not escaped;
- integers in plain decimal; `true`, `false` and `null` in lowercase;
- encoded as UTF-8, with no byte-order mark.

In Python this is `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`. Any RFC 8785 library gives the same bytes; the test vectors were checked against one.

## 3. Salt and commitment

- **Salt:** 32 bytes from a cryptographically secure random generator, written as 64 lowercase hex characters.
- **Commitment:** the lowercase hex SHA-256 of the UTF-8 bytes of

```
"losenergy/commit/v1" + "\n" + salt_hex + "\n" + canonical(record)
```

The salt enters as its 64-character hex text, not as raw bytes. That way anyone can redo it with shell tools:

```
printf 'losenergy/commit/v1\n%s\n%s' "$SALT" "$CANONICAL_RECORD" | sha256sum
```

## 4. The register

**`register/entries.jsonl`.** One entry per line. Each line is the canonical JSON of the full entry followed by exactly one LF (`\n`).

| Field | Value |
|---|---|
| `schema` | `"losenergy.entry/1"` |
| `seq` | 1, 2, 3 … with no gaps; line *n* has `seq` *n* |
| `registered_at` | UTC `YYYY-MM-DDTHH:MM:SSZ`, never earlier than the line before |
| `label` | one line, 1–200 characters, saying publicly what was sealed (never the value) |
| `commitment` | from section 3 |
| `prev` | the `entry_hash` of the line before; for seq 1, sixty-four `0`s |
| `supersedes` | optional: the `seq` of an earlier entry this one restates |
| `entry_hash` | lowercase hex SHA-256 of `"losenergy/entry/v1\n" + canonical(entry without entry_hash)` |

**A restatement is a new entry, never an edit.** A re-run on a later settlement run gets a new `seq` with `supersedes`. The original stays in the register and is still scored as sealed.

## 5. The daily statement

Every UTC day the sealing step runs, it writes `roots/YYYY-MM-DD.json`: the canonical JSON of the statement followed by one LF. It writes one every day, even a day with no new entries.

| Field | Value |
|---|---|
| `schema` | `"losenergy.day/1"` |
| `date` | `YYYY-MM-DD` |
| `first_seq`, `last_seq` | the entries this statement covers, inclusive. A day with none has `last_seq = first_seq − 1` |
| `merkle_root` | the RFC 6962 Merkle Tree Hash (below) over those entries' `entry_hash` values, as 32 raw bytes each, in `seq` order |
| `register_head` | the `entry_hash` of the newest entry in the register at that moment (sixty-four `0`s if there is none) |
| `prev_day` | the statement hash of the previous statement (sixty-four `0`s for the first) |
| `made_at` | UTC `YYYY-MM-DDTHH:MM:SSZ` |

**The statement hash** is the SHA-256 of the file's bytes, which is what `sha256sum roots/2026-12-31.json` prints. It is also what the timestamp authorities stamp.

**The Merkle Tree Hash** (RFC 6962, section 2.1):

```
MTH([])     = SHA-256("")                      (empty input)
MTH([d])    = SHA-256(0x00 || d)
MTH(D[0:n]) = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))
              where k is the largest power of two smaller than n
```

`register_head` lets a verifier check the whole chain up to that day. `merkle_root` will later let a customer check one entry with a short proof, without the whole register.

## 6. Timestamps

Each `roots/DATE.json` gets **two RFC 3161 tokens from two different authorities** and an OpenTimestamps proof:

| File | From |
|---|---|
| `roots/DATE.<authority>.tsr` | RFC 3161 response from an authority, named after it. The server asks them in this order until two different ones have answered: DigiCert (`http://timestamp.digicert.com`), Sectigo (`http://timestamp.sectigo.com`), FreeTSA (`https://freetsa.org/tsr`), GlobalSign (`http://timestamp.globalsign.com/tsa/r6advanced1`) |
| `roots/DATE.json.ots` | OpenTimestamps proof, upgraded once Bitcoin confirms it (usually within a day) |

**Read whichever tokens are there.** A verifier takes every `roots/DATE.*.tsr` and the certificates in `tsa/<authority>/`; it never assumes which authorities answered. *(Changed 10 December 2026, before the first statement. FreeTSA was planned first, and it failed the server's first test with HTTP 500. DigiCert and Sectigo answered and verified: their timestamp services carry the world's code signing, and their roots are in every system trust store. FreeTSA stays as a fallback.)*

**How the server requests a stamp:** a SHA-256 imprint of the file's bytes, a random nonce, and the certificate requested (`-cert`):

```
openssl ts -query -data roots/DATE.json -sha256 -cert -out DATE.tsq
curl -s -H "Content-Type: application/timestamp-query" --data-binary @DATE.tsq http://timestamp.digicert.com -o roots/DATE.digicert.tsr
```

**How anyone checks it:**

```
openssl ts -verify -data roots/DATE.json -in roots/DATE.digicert.tsr -CAfile tsa/digicert/root.pem -untrusted tsa/digicert/chain.pem
openssl ts -verify -data roots/DATE.json -in roots/DATE.freetsa.tsr -CAfile tsa/freetsa/cacert.pem -untrusted tsa/freetsa/tsa.crt
openssl ts -reply -in roots/DATE.digicert.tsr -text       # prints "Time stamp: ..."
ots verify roots/DATE.json.ots                            # OpenTimestamps
```

**Check each token at its own time.** Add `-attime` with the token's time, in seconds since 1970, to `openssl ts -verify`, so the certificates are checked as they stood when the authority signed. A certificate that expires later does not undo a stamp made while it was valid. Checked at today's date instead, every DigiCert token fails from November 2031, when its chain's root expires, and every token from 2038. *(Added 12 December 2026, from the checker's side; nothing in the sealing changes.)*

**Each authority's certificates** are kept in `tsa/<authority>/`, with `SOURCE.txt` giving each file, where it came from and its sha256:
- **FreeTSA:** its root (`cacert.pem`) and signing certificate (`tsa.crt`), from freetsa.org.
- **The others:** the certificates inside the token (`chain.pem`), and the root (`root.pem`) from the address the chain itself names. These roots are also in every system trust store, so `-CAfile` can point there instead.

## 7. Reveals

When the truth arrives (the company reports, a later settlement run, the index settles), we write `reveals/NNNNNN.json`, with the seq zero-padded to six digits. It holds the canonical JSON of the following, plus one LF:

```
{"record": {...}, "salt": "<64 hex>", "schema": "losenergy.reveal/1", "seq": n}
```

**A reveal is valid when** `commitment(salt, record)` equals the `commitment` of register entry `seq`, and that entry is covered by a timestamped statement whose stamped time is earlier than the event it was sealed against.

## 8. What verify.py checks

**Exit codes:** 0 if every check passes; 1 if any fails (it lists each failure); 2 if it could not run.

1. **Canonical lines.** Every line of `register/entries.jsonl` re-serialises to exactly its own bytes.
2. **Sequence.** `seq` runs 1, 2, 3 … with no gaps, and line *n* has `seq` *n*.
3. **Chain.** Each `prev` equals the `entry_hash` before it, and each `entry_hash` recomputes.
4. **Time order.** `registered_at` never goes backwards.
5. **Statements.**
   - Every `roots/*.json` is canonical.
   - Their ranges tile the register with no gap and no overlap.
   - `merkle_root` and `register_head` recompute.
   - `prev_day` chains; dates are consecutive, and any missing day is reported.
6. **Stamps.**
   - Each statement has at least one RFC 3161 token that verifies against the stored certificates (or the system trust store), and two from different authorities are expected; the token's imprint equals the statement hash.
   - The stamped time is on the statement's date or later, and not before `made_at`.
   - The OpenTimestamps proof is reported as verified, pending or missing.
7. **Reveals.** Each `reveals/*.json` is canonical, and its commitment equals the entry's.
8. **Tamper tests (T1).** Change one byte of any line, statement or reveal: verification must fail at the right check. Remove one timestamp authority's token: verification must still pass on the other.

`verify.py` uses only Python's standard library and the `openssl` command, so anyone can run it without installing our code.

## 9. The public repository

`losenergy-register` (public) holds:

```
README.md                 what this is, how to verify, this format (copied)
register/entries.jsonl    the register
roots/                    daily statements, their .tsr tokens and .ots proofs
reveals/                  reveals
tsa/<name>/               each authority's certificates and SOURCE.txt
verify.py                 Chris's verifier
sealing_test_vectors.json the vectors below
```

**Where it comes from.** The sealing step writes the same layout under `public/` on the `seal` branch of the private repository (`scripts/seal_daily.py`); the public repository mirrors that folder from its first commit, so its register history starts with entry 1. Beside it, `private/` holds each record's salt and never leaves the private repository.

**Never in it:**
- a value or salt before its reveal;
- data files;
- owner names;
- anything about a natural person.

## 10. Test vectors

`docs/sealing_test_vectors.json` holds the following, each computed from fixed inputs:
- **5 records** with their canonical text, test salts and commitments;
- **the register** built from them: 5 lines and their entry hashes;
- **3 daily statements:** 3 entries, 2 entries, and an empty day;
- **5 reveals**;
- **Merkle roots** for 0 to 8 leaves.

The canonical form was checked against an RFC 8785 library. The Merkle code reproduces Certificate Transparency's published reference roots: for the leaves `""`, `00`, `10`, `2021`, `3031`, `40414243`, `5051…57` and `6061…6f`, the root of all eight is `5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328`.

The test salts are SHA-256 of `"losenergy test salt N"`, so anyone can recompute them. **Real salts are random.**

**A verifier is done when it reproduces every value in the file from the inputs alone.**

## 11. What enters the register

**Every row of the three ledgers** becomes one record, with the row itself inside it (`source`: the file and every field as the CSV holds it, as strings):

| Ledger | `kind` | `quantity`, `unit` | `value` |
|---|---|---|---|
| `predictions/ledger.csv` (company totals) | `"estimate"` | `"generation"`, `"MWh"` | `cumulative_mwh` |
| `predictions/ledger_rows.csv` (row-by-row companies) | `"estimate"` | `"generation"`, `"MWh"` | `cumulative_mwh` |
| `predictions/budget_calls.csv` (budget calls) | `"call"` | `"generation_vs_budget"`, `"percent"` | `predicted_variance_pct` |

- `subject`: the ticker. `period_start` and `period_end`: the row's window.
- `value`: a decimal string; left out when the row has no number.
- `method` and `method_version`: copied from the row (`"budget_call"` for a budget call).
- `code_commit`: empty; the row's fingerprints (`code_sha256`, `method_sha256` …) are in `data_versions`.
- `made_at`: the row's `registered_at_utc`.
- **A later registration** of the same window and method is a new entry with `supersedes` naming the earlier one.

**Documents** listed in `config/seal_queue.yaml` and marked ready: `kind` `rule`, `test`, `decision` or `document`, with `title`, `document_path` and `document_sha256`. The exact bytes are kept on the private side. A changed file is sealed again and supersedes the earlier version.

**Late rows.** A row registered on an earlier UTC day than it is sealed — every row before the first run, and any row a failed morning left behind — has a label ending with `"(first independently timestamped on DATE; earlier time self-asserted)"`.

**New rows** are sealed by the daily step the morning they are registered, after the ledger push.

## 12. When we reveal

- **An estimate or a call:** once the company has published its figure for the exact window, and **at the latest 150 days after the window ends**, so that nothing stays sealed for ever.
- **A document:** as its queue item says — the same morning, when the point is the date, or on a stated date.
- **Every entry is revealed in the end.** An entry still sealed past its date is a failure anyone can see.
