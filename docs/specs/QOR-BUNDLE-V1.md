# QorHub Coupled Proof Bundles (`qor.bundle.v1`), Key Manifests (`qorhub.keys.v1`), and QorTime Hash-Stamp (`qortime.aux.hash_stamp.v1`) Wire Specification

Apache-2.0 wire specification for offline, caller-pinned verification and packaging across `crates/qor-verify-core`, `crates/qor-verify-wasm`, `crates/qor-verify-py`, and `scripts/qorhub_bundle.py`.

All JSON documents in this specification are **strict RFC 8785 JCS** (float-free, integer range `|n| <= 9_007_199_254_740_991`, no duplicate keys, no `-0`/`NaN`/`Infinity`, LF-only UTF-8, no UTF-8 BOM).

---

## 1. Secret-Key Rejection (`PRIVATE_KEY_FORBIDDEN`)

Every parser and packager scans the full parsed JSON tree **before** schema checks and fails closed with `PRIVATE_KEY_FORBIDDEN` if:
- Any object key (case-insensitive) matches: `priv`, `priv_key`, `private`, `private_key`, `private_hex`, `seed`, `secret`, `secret_key`, `signing_key`, `sk`, `pem`, `pkcs8`, `passphrase`, or `mnemonic`.
- Any string value anywhere in the tree contains `"PRIVATE KEY"` (for example, PEM private key blocks).

---

## 2. Caller-Pinned Key Manifest (`qorhub.keys.v1`)

A `qorhub.keys.v1` document holds public caller-pinned Ed25519 keys for offline verification.

### Closed Top-Level Schema

| Field | Required | Type / Rule | Error on Failure |
| --- | --- | --- | --- |
| `schema` | Yes | Exact string `"qorhub.keys.v1"` | `MANIFEST_SCHEMA_INVALID` |
| `label` | Yes | Non-empty trimmed string, `<= 128` UTF-8 bytes, no ASCII control chars | `MANIFEST_SCHEMA_INVALID` |
| `referee` | No | `null` or 64-char lowercase hex Ed25519 public key | `PINNED_PUBKEY_INVALID` |
| `players` | No | Array of closed 2-key objects `{"handle", "pubkey"}`; unique non-empty `handle` (`<= 64` chars, no control chars); 64-hex Ed25519 `pubkey` | `MANIFEST_SCHEMA_INVALID` / `PINNED_PUBKEY_INVALID` |
| `sidecar_pubkey` | No | `null` or 64-char lowercase hex Ed25519 public key | `PINNED_PUBKEY_INVALID` |
| `stamp_pubkey` | No | `null` or 64-char lowercase hex Ed25519 public key | `PINNED_PUBKEY_INVALID` |
| `roles` | No | Array of closed 2-key objects `{"role", "key_id"}` where `role` matches `^[A-Za-z0-9_-]{1,64}$` and `key_id` matches `^ed25519:[0-9a-f]{64}$` | `MANIFEST_SCHEMA_INVALID` / `BAD_KEY_ID` |

- **Unknown keys:** Any extra top-level or nested key fails closed with `MANIFEST_SCHEMA_INVALID`.
- **Non-empty trust root:** If `referee` is absent/`null`, `players` is empty, `sidecar_pubkey` is absent/`null`, `stamp_pubkey` is absent/`null`, and `roles` is empty, verification fails closed with `NO_TRUST_ROOT`.
- **Canonical digest:** `manifest_jcs_sha256 = sha256_hex(JCS(manifest))`.

---

## 3. QorTime Auxiliary Hash-Stamp (`qortime.aux.hash_stamp.v1`)

Offline Ed25519 hash-stamp envelope binding auxiliary timeline/frame/receipt digests.

### Closed Top-Level Schema (5 keys)

| Field | Type / Rule | Error on Failure |
| --- | --- | --- |
| `schema` | Exact string `"qortime.aux.hash_stamp.v1"` | `HASH_STAMP_SCHEMA_INVALID` |
| `public_key` | 64-char lowercase hex Ed25519 pubkey; must equal caller `pinned_pubkey_hex` | `HASH_STAMP_SCHEMA_INVALID` / `INTERFACE_ROLE_KEY_MISMATCH` |
| `stamp_id` | 64-char lowercase hex SHA-256 | `HASH_STAMP_SCHEMA_INVALID` / `STAMP_ID_MISMATCH` |
| `sig` | 128-char lowercase hex Ed25519 signature | `HASH_STAMP_SCHEMA_INVALID` / `BAD_SIGNATURE` |
| `unsigned_payload` | Closed 10-key object below | `HASH_STAMP_SCHEMA_INVALID` |

### Closed `unsigned_payload` (10 keys)

- `schema`: `"qortime.aux.hash_stamp.v1"`
- `service`: `"qortime-aux-hash-stamp"`
- `alg`: `"Ed25519"`
- `claims`: exact pinned QorTime auxiliary hash-stamp `CLAIMS` constant string
- `key_id`: 16-char lowercase hex equal to `sha256_hex(raw_pubkey_bytes)[:16]` (else `BAD_KEY_ID`)
- `client_nonce`: 64-char lowercase hex
- `prev_ledger_sha256`: 64-char lowercase hex
- `issued_wall_ms`, `ledger_seq`: integers in `0..=9_007_199_254_740_991`
- `digests`: closed object with required `hand_timeline_head` (64-hex), `hand_timeline_sha256` (64-hex), and optional `frame_chain_head` (64-hex), `receipt_sha256` (64-hex), `chunks` (`0..=10_000_000`). Any `null` or unknown key fails closed (`HASH_STAMP_SCHEMA_INVALID`).

### Domain-Separated Framing & Verification

Define length-prefixed framing with overflow-checked `u64` big-endian lengths:

```text
frame(label, data) = u64_be(len(label)) || label || u64_be(len(data)) || data
u_bytes            = JCS(unsigned_payload)
```

1. Validate `pinned_pubkey_hex` (64-hex and valid Ed25519 curve point, else `PINNED_PUBKEY_INVALID`) and check `public_key == pinned_pubkey_hex` (else `INTERFACE_ROLE_KEY_MISMATCH`).
2. Verify `stamp_id == sha256_hex(frame(b"QORTIME-AUX-STAMP-ID-v1", u_bytes))` (else `STAMP_ID_MISMATCH`).
3. Verify strict Ed25519 signature `sig` with `pinned_pubkey_hex` over `frame(b"QORTIME-AUX-HASH-STAMP-v1", u_bytes)` (else `BAD_SIGNATURE`).

---

## 4. Coupled Proof Bundle (`qor.bundle.v1`)

A `qor.bundle.v1` envelope packages independently verifiable records and enforces cross-layer digest coupling against a `qorhub.keys.v1` manifest.

### Closed Top-Level Envelope

- **Required:** `"schema": "qor.bundle.v1"`, `"kind": "match" | "agent_log"`
- **Optional:** `"bundle_id"` (non-empty `<= 128` chars, no ASCII control chars), `"created_ms"` (`0..=9_007_199_254_740_991`)
- Unknown keys or wrong types fail closed (`BUNDLE_SCHEMA_INVALID`).

### 4.1 `kind: "match"`

- **Allowed body keys:** required `"receipt"` (`qor-receipt/v0` object); optional `"sidecar"` (`qortrio.sidecar.v1` object, not `null`), `"hash_stamp"` (`qortime.aux.hash_stamp.v1` object, not `null`). Forbids `"log_entries"` and `"commit_sha"`.
- **Cross-layer digest coupling:**
  - `receipt_jcs_sha256 = sha256_hex(JCS(receipt))`
  - If `sidecar` present: `sidecar.parent_receipt_jcs_sha256 == receipt_jcs_sha256` (else `PARENT_HASH_MISMATCH`)
  - If `hash_stamp` present: `hash_stamp.unsigned_payload.digests.receipt_sha256 == receipt_jcs_sha256` (else `STAMP_DIGEST_MISMATCH`)
- **Required pins in `qorhub.keys.v1`:** at least one of `referee` or `players` for `receipt`; `sidecar_pubkey` when `sidecar` is present; `stamp_pubkey` when `hash_stamp` is present (else `NO_TRUST_ROOT`).
- **Honest verdict & scope labels:**
  - If `sidecar` is present: bundle `verdict` mirrors `sidecar.verdict` verbatim (`PASS`, `PARTIAL`, `ABSTAIN_UNCERTAIN`, or `FAIL`). `ABSTAIN_UNCERTAIN` and `PARTIAL` are **never** upgraded to `PASS`. Scope is `"bundle-match-coupled-full"` (with `hash_stamp`) or `"bundle-match-receipt-and-sidecar"` (without `hash_stamp`).
  - If `sidecar` is absent: `verdict` is `"PASS"`; scope is `"bundle-match-receipt-and-stamp-only"` (with `hash_stamp`) or `"bundle-match-receipt-signatures-only"` (receipt only).

### 4.2 `kind: "agent_log"`

- **Allowed body keys:** required `"log_entries"` (non-empty array of `qorhub.log.v0.6` entry objects); optional `"commit_sha"` (40 lowercase hex), `"hash_stamp"` (`qortime.aux.hash_stamp.v1` object, not `null`). Forbids `"receipt"` and `"sidecar"`.
- **Cross-layer digest & commit coupling:**
  - Canonicalize each entry in order into `\n`-joined LF JSONL bytes and verify the chain against `qorhub.keys.v1` `roles` (else `NO_TRUST_ROOT` if `roles` is empty).
  - `log_head_sha256 = sha256_hex(JCS(log_entries[-1]))`.
  - If `commit_sha` is present: scan `log_entries` inspecting `body.commit`, `body.commit_head`, and `body.fields.commit_head` (reject internal conflict on the same entry with `COMMIT_SHA_MISMATCH`); require the final entry carrying a commit field to equal `commit_sha` (else `COMMIT_SHA_MISMATCH`).
  - If `hash_stamp` is present: `hash_stamp.unsigned_payload.digests.receipt_sha256 == log_head_sha256` (else `STAMP_DIGEST_MISMATCH`).
- **Verdict & scope labels:** `verdict` is `"PASS"`; scope is `"bundle-agent-log-and-stamp"` (with `hash_stamp`) or `"bundle-agent-log-chain-only"` (without `hash_stamp`).

---

## 5. Scope Boundary

- **What this checks:** strict RFC 8785 JCS formatting, Ed25519 signatures, secret-field exclusion, and cross-layer SHA-256 coupling under caller-pinned keys.
- **What this does NOT establish:** it does **not** replay raw match footage, establish who physically held a controller or operated a machine, decide tournament rulings, or replace operational log-rollback checks.

---

## 6. Offline Packager CLI (`scripts/qorhub_bundle.py`)

Pure Python 3 stdlib packager (`O_CREAT | O_EXCL` lockfile + `os.replace` atomic LF writes):

```sh
# 1. Build a caller-pinned key manifest (qorhub.keys.v1)
python3 scripts/qorhub_bundle.py manifest \
  --label "stage02-pilot" \
  --referee "<64_HEX_REFEREE_PUBKEY>" \
  --player home="<64_HEX_HOME_PUBKEY>" \
  --player away="<64_HEX_AWAY_PUBKEY>" \
  --sidecar-pubkey "<64_HEX_SIDECAR_PUBKEY>" \
  --stamp-pubkey "<64_HEX_STAMP_PUBKEY>" \
  --out keys.json

# 2a. Pack a coupled match bundle (qor.bundle.v1, kind=match)
python3 scripts/qorhub_bundle.py pack \
  --kind match \
  --receipt match-receipt.json \
  --sidecar match-sidecar.signed.json \
  --hash-stamp match-stamp.json \
  --out match.bundle.json

# 2b. Pack a coupled agent log bundle (qor.bundle.v1, kind=agent_log)
python3 scripts/qorhub_bundle.py pack \
  --kind agent_log \
  --log .qorhub/pr-log.jsonl \
  --commit-sha "$(git rev-parse HEAD)" \
  --hash-stamp log-stamp.json \
  --out agent-log.bundle.json
```

---

## 7. End-to-End Offline CLI & Browser Workflow

Pair the stdlib packager (`scripts/qorhub_bundle.py`) with the offline verifier CLI (`scripts/qorhub_check.sh` / `actions/qorhub-verify`) or browser `/check/` page (`verify_bundle_v1_pinned` in `crates/qor-verify-wasm`):

```sh
# 1. Create the caller-pinned key manifest (qorhub.keys.v1)
python3 scripts/qorhub_bundle.py manifest \
  --label "stage03-bundle" \
  --referee "<64_HEX_REFEREE_PUBKEY>" \
  --player home="<64_HEX_HOME_PUBKEY>" \
  --player away="<64_HEX_AWAY_PUBKEY>" \
  --sidecar-pubkey "<64_HEX_SIDECAR_PUBKEY>" \
  --stamp-pubkey "<64_HEX_STAMP_PUBKEY>" \
  --role RUNNER="ed25519:<64_HEX_RUNNER_PUBKEY>" \
  --out keys.json

# 2. Pack a coupled bundle (match or agent_log)
python3 scripts/qorhub_bundle.py pack \
  --kind match \
  --receipt match-receipt.json \
  --sidecar match-sidecar.signed.json \
  --hash-stamp match-stamp.json \
  --out match.bundle.json

# 3. Verify offline via local CLI (or GitHub Action mode: bundle)
scripts/qorhub_check.sh \
  --mode bundle \
  --artifact match.bundle.json \
  --manifest keys.json
```

In a browser (zero uploads, `connect-src 'none'`), open the built local `web/check/index.html` or `https://conwan30.github.io/qorhub/check/`, select **Coupled Proof Bundle (v1)**, load `match.bundle.json` (or `agent-log.bundle.json`) and `keys.json`, verify the computed `manifest_jcs_sha256` against your out-of-band fingerprint, and run the check.

