# QorHub Offline Verify Action (`actions/qorhub-verify`)

Portable, offline, fail-closed GitHub Action and local CLI for checking a signed `qorhub.log.v0.6` hash chain or `qortrio.sidecar.v1` artifact against a **caller-supplied Ed25519 public key**.

## Security & Scope Posture
- **Offline verification:** runs the repository's compiled `qor-verify-wasm` kernel in Node with zero network calls during verification, zero telemetry, zero secrets, and no `pull_request_target`.
- **Fail-closed:** missing, empty, uppercase, or malformed pins, tampered signatures, broken hash links, wrong parent receipt digests, non-canonical JSON, or unexpected output shapes all exit non-zero (`1`) with an exact error code.
- **Explicit scope boundary:**
  - `log` mode checks canonical JSON formatting, sequence continuity, hash links, and Ed25519 signatures against the caller-pinned key only. It does **not** establish that tests ran, that all events were recorded, that no rollback occurred, or who operated any machine.
  - `sidecar` mode checks sidecar canonical JSON formatting, privacy invariants, Ed25519 signature against the caller-pinned key, and match against the caller-supplied parent receipt digest only. It does **not** check the parent receipt itself, does **not** decide a match winner, does **not** establish who operated a controller, and cleanly surfaces `ABSTAIN_UNCERTAIN` / `PARTIAL` without mislabeling them as an operational `PASS`.

## Inputs

| Input | Required | Description |
| --- | --- | --- |
| `mode` | Yes | `log` (`qorhub.log.v0.6`) or `sidecar` (`qortrio.sidecar.v1`). |
| `artifact_path` | Yes | Path to the `.jsonl` log or `.json` sidecar file. |
| `pinned_pubkey_hex` | Yes | Caller-supplied 64-char lowercase hex Ed25519 public key. |
| `expected_receipt_sha256` | When `mode == sidecar` | Expected 64-char lowercase hex `qor-receipt/v0` JCS SHA-256 digest. |
| `pinned_role` | No | Expected signer role in `log` mode (default: `RUNNER`). |

## Outputs

| Output | Description |
| --- | --- |
| `result` | `PASS`, `ABSTAIN_UNCERTAIN`, `PARTIAL`, or `FAIL CLOSED`. |
| `verdict` | `PASS`, `ABSTAIN_UNCERTAIN`, `PARTIAL`, or `FAIL`. |
| `error_code` | Exact fail-closed error code on failure, empty otherwise. |
| `key_fingerprint_sha256` | SHA-256 hex digest of the raw 32-byte caller-pinned Ed25519 public key. |

## Usage in GitHub Actions

### 1. Checking a `qorhub.log.v0.6` log on a pull request
```yaml
name: QorHub Log Check
on:
  pull_request:
permissions:
  contents: read
jobs:
  check-log:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Add wasm32 target (if not preinstalled)
        run: rustup target add wasm32-unknown-unknown
      - uses: ./actions/qorhub-verify
        with:
          mode: log
          artifact_path: path/to/pr-log.jsonl
          pinned_pubkey_hex: "eb2cf13bf7ae3a5f614168a1fb09272d39771ec4b8523727815e466caf8ee163"
```

### 2. Checking a `qortrio.sidecar.v1` artifact
```yaml
      - uses: ./actions/qorhub-verify
        with:
          mode: sidecar
          artifact_path: path/to/match-sidecar.json
          pinned_pubkey_hex: "a6d2455ea3a5771aba9fcb037924114c92f9f325049f6b4269e739d9048bb869"
          expected_receipt_sha256: "75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad"
```

## Reproducing Locally Without CI
Any independent reviewer can reproduce the exact same check offline from a local checkout:

```bash
# Log mode (example using Stage 01 fixture)
scripts/qorhub_check.sh \
  --mode log \
  --artifact web/check/samples/stage01/pr-valid.jsonl \
  --pubkey eb2cf13bf7ae3a5f614168a1fb09272d39771ec4b8523727815e466caf8ee163

# Sidecar mode (example using Stage 01 fixture)
scripts/qorhub_check.sh \
  --mode sidecar \
  --artifact web/check/samples/stage01/match-valid-sidecar.json \
  --pubkey a6d2455ea3a5771aba9fcb037924114c92f9f325049f6b4269e739d9048bb869 \
  --expected-receipt-sha256 75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad
```

Add `--json` for machine-readable output. Set `GITHUB_STEP_SUMMARY=/path/to/summary.md` to preview the exact Markdown summary rendered in GitHub Actions.
