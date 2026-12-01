# Sealing specification (v0.1, draft)

*Status: draft for review, 1 December 2026. Roadmap step 0.2. Proposed by Chris, with Claude, while Vardis is away; Vardis reviews it before anything is built. Once agreed it is frozen as v1, copied into the public register repository, and changed only by a new version. Test vectors: `tests/test_vectors.json` (in the main repository: `docs/sealing/test_vectors.json`).*

## 1. What a seal proves

A seal lets anyone, using public files only, check three things about an estimate, a flag, a call or a document:

1. **It existed at a time:** independent timestamp authorities stamped it on that day.
2. **It has not changed since:** one changed byte breaks the check.
3. **Nothing was dropped or reordered:** every entry is chained to the one before it.

Until we reveal it, a seal shows nothing about the content. The register publishes only commitments, roots and timestamp proofs. The content and its salt are revealed when the truth arrives (a company reports, a month settles).

## 2. The record

A record is a JSON object whose values are **all strings**, or objects of strings. There are no numbers, booleans or nulls, and an absent optional field is left out.

| Field | Required | Meaning |
| --- | --- | --- |
| `schema` | yes | `losenergy.record.v1` |
| `kind` | yes | `estimate`, `flag`, `call`, `document` or `backfill` |
| `entity` | yes | A ticker (`LON:UKW`), an asset id, or `LOSENERGY` for our own documents |
| `registered_at_utc` | yes | `YYYY-MM-DDTHH:MM:SSZ`, the moment of registration |
| `period_start`, `period_end` | for estimates, flags, calls | `YYYY-MM-DD` |
| `quantity`, `value`, `unit` | for estimates and calls | `value` is the exact decimal string we publish: digits, at most one `.`, an optional leading `-`, no exponent, no thousands separator |
| `method`, `method_version`, `code_commit`, `data_versions` | for estimates and calls | `data_versions` is an object mapping each source to its version string |
| `path`, `sha256` | for documents | The file's path in the repository and the SHA-256 of its exact bytes, in lowercase hex |
| `supersedes` | optional | The `seq` of the entry this one revises |
| `asserted_at_utc` | for backfills | The time the private ledger claims for the row: self-asserted, not independently timestamped |

Further string fields are allowed. A verifier carries them through the hash without interpreting them.

**Canonical bytes.** UTF-8. Keys sorted by Unicode code point at every level. No whitespace between tokens (separators `,` and `:`). Non-ASCII characters are written as themselves, not as `\u` escapes. Strings are in Unicode NFC and contain no control characters; inside them only `"` and `\` are escaped, and `/` is not. In Python:

```
json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

## 3. Salt and commitment

- **Salt:** 32 bytes from a cryptographically secure random generator (Python `secrets.token_bytes(32)`). It is never reused, and it stays private until the reveal.
- **Commitment:** `c = SHA-256(salt ‖ canonical_record)`, where `salt` is the raw 32 bytes. It is written as lowercase hex.

Without the salt, nobody can find a value such as "12.3 GWh" by trying candidates against `c`.

## 4. The register

`register.jsonl` holds one line per entry, in canonical form as in section 2, followed by `\n`. It is append-only:

```
{"c":"<commitment>","prev":"<hash of the previous line>","seq":"<n>","time":"<registered_at_utc>"}
```

- `seq` starts at `1` and rises by exactly 1, with no gaps.
- `time` equals the record's `registered_at_utc` and never decreases.
- `prev` is `SHA-256(canonical bytes of the previous line)` in lowercase hex. For `seq` 1 it is 64 zeros.

## 5. The daily root

Once a day, after the ledger push, the sealing step closes the entries added since the previous root:

- **Leaves:** the previous root (raw 32 bytes; 32 zero bytes for the first root), then the commitments of the new entries in `seq` order (raw 32 bytes each).
- **Tree:** the Merkle Tree Hash of RFC 6962, section 2.1, with SHA-256: `MTH({d}) = SHA-256(0x00 ‖ d)`, and for n > 1, `MTH(D) = SHA-256(0x01 ‖ MTH(D[0:k]) ‖ MTH(D[k:n]))`, where k is the largest power of two smaller than n.
- **Root file** `roots/YYYY-MM-DD.json` (the UTC date of the run), in canonical form:

```
{"count":"<new entries>","date":"YYYY-MM-DD","last_seq":"<highest seq covered>","prev_root":"<hex>","root":"<hex>"}
```

A day with no new entries still gets a root, with `count` `0` and one leaf, the previous root. A missing root file is a missed day, and it is disclosed in the register as a `document` entry.

## 6. Timestamps

The canonical bytes of each root file are timestamped three ways, and every proof is kept next to it:

| Proof | File | Check with |
| --- | --- | --- |
| RFC 3161, FreeTSA | `roots/YYYY-MM-DD.freetsa.tsr` | `openssl ts -verify -data roots/YYYY-MM-DD.json -in <tsr> -CAfile tsa/freetsa/cacert.pem -untrusted tsa/freetsa/tsa.crt` |
| RFC 3161, a second authority (DigiCert or Sectigo) | `roots/YYYY-MM-DD.<name>.tsr` | the same command with that authority's chain in `tsa/<name>/` |
| OpenTimestamps | `roots/YYYY-MM-DD.json.ots` | `ots verify`, after `ots upgrade` once the Bitcoin attestation exists |

Each RFC 3161 request asks for a SHA-256 imprint of the root file's bytes and for the authority's certificate. The certificate chains are kept in `tsa/`, so a check still works if an authority later disappears.

## 7. The reveal

When the truth arrives, `reveals/<seq>.json` is published in canonical form:

```
{"record":{...},"salt":"<64 hex>","seq":"<n>"}
```

It reveals only that entry. Every other commitment stays closed.

## 8. What a verifier checks (verify.py)

1. **Chain:** `seq` runs 1, 2, 3, … with no gap; each `prev` is the hash of the line before; `time` never decreases.
2. **Roots:** each root file's `prev_root` is the previous root, and its `root` is recomputed from the register lines in its range.
3. **Timestamps:** every `.tsr` verifies against its chain in `tsa/`, and its time is no later than the end of the root's date plus one day. The `.ots` verifies with the standard client.
4. **Reveals:** the commitment recomputed from `salt` and the canonical record equals the register line's `c`, and the record's `registered_at_utc` equals that line's `time`.

Test T1 (the outsider check) passes when, using public files only:

- a test entry verifies;
- changing one byte of any file makes verification fail;
- verification still passes with one authority's `.tsr` removed.

## 9. The public register repository

It holds register files only, never data: `README.md` (how to check an entry), `SPEC.md` (this document), `register.jsonl`, `roots/`, `reveals/`, `tsa/` and `verify.py`. Records and salts live in the private ledger repository until their reveal.

## 10. Operations

- **Where it runs:** as its own step after the ledger push, outside the registration scripts, so the method fingerprint does not change.
- **Existing private rows (step 0.5):** each one is committed as a `backfill` entry. Its `asserted_at_utc` carries the ledger's time, and its register `time` is the day it enters. The README says "first independently timestamped on <date>; earlier dates self-asserted".
- **Salts:** kept in the private ledger repository next to their records. A lost salt makes its entry impossible to reveal, so salts are backed up like the ledger itself.
- **Fallback:** if the full step is not ready for the first run after 31 December, that morning's commitments go into `register.jsonl` with a root stamped by FreeTSA and OpenTimestamps only. The second authority joins as soon as it is wired in.

## 11. Test vectors

All values below come from `tests/test_vectors.json`. Every record in it is fictitious.

**Commitment.** Salt `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` (bytes 0x00 to 0x1f, for testing only) with the record of vector 1, whose canonical bytes are:

```
{"code_commit":"0000000000000000000000000000000000000000","data_versions":{"elexon":"test@0000","entsoe":"test@0000"},"entity":"TEST:ALPHA","kind":"estimate","method":"model","method_version":"2026.12-test","period_end":"2026-12-31","period_start":"2026-01-01","quantity":"generation","registered_at_utc":"2027-01-01T03:15:00Z","schema":"losenergy.record.v1","unit":"GWh","value":"1234.5"}
```

give `c = 3267d3739c7d4ed3f567c54e4efe41575279d0faf4a185f1769fcfc168adc6f8`.

**Register.** Three entries: vector 1, a document (vector 2) and a revision (vector 3, superseding `seq` 1):

| seq | Line hash |
| --- | --- |
| 1 | `c6ad51a8c83102498b39932cedf4cdc85bfcde28a6edc9039c2433d2e89f2c83` |
| 2 | `5aff123c40e3bb5c2ad47a82a2e1a868bfde6ed3e02233a98137598e30349215` |
| 3 | `ec788c23a6f076a577cd89a414898a329bdb0b35fe72b8ee16f2fde4f234dca1` |

**Roots.** Day 1 covers seq 1–2, day 2 covers seq 3, day 3 covers nothing:

| Date | Root | SHA-256 of the root file (the timestamp imprint) |
| --- | --- | --- |
| 2027-01-01 | `8affb7a76c37274bb9bc0461fb69eaef1dd47d6dc6b02aa94a2ccabf7f6ce416` | `a25bcc1d950790284bb8f47ef475b19a1fadfe0124f942075312a08ff63d8f80` |
| 2027-01-02 | `dc85933d8e1e9999dc8604a6996a72cb4f3785352c5754e875394ea2e1828864` | `2850fa26ce1fadc24b72398714a6c5af4b78b090385deb8715cb7ae437e08ff7` |
| 2027-01-03 | `5118b44a8d7860fe1f7cc6b492b177098bd2483f9f8040da9a75ae0f8f22714b` | `6b483177c25c9f005baafc879a49a1c30f0c1e29f9c0e94fcbf0bb523f580fc4` |

**RFC 6962 trees** over leaves `SHA-256("0")`, `SHA-256("1")`, …: n=0 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`, n=1 `13a77175e35eb1d9da91ee14df0d7772cea71289800206e2b45c882ecb06efbf`, n=2 `bbb441530bdded54e6e2bfcdc829819ff39b30768eb9f023071dffc16b410f10`, n=3 `8be871f13785b4c81a1700459c76ac2b3ae2caebb7876c376e223c6adff98c47`, n=5 `4e23fb40d8876f1299cca9b3c28432a01b11d1a20126606914612892ff2e09a7`.

## 12. For Vardis to decide

1. The second timestamp authority: DigiCert or Sectigo.
2. Whether one estimate is one record carrying the scored figure, with the cumulative figure as an extra field, or two records.
3. Where salts are stored in the private ledger repository, and their backup.
4. The time of the daily sealing run, and therefore which UTC date its root carries.
