# QorHub Offline Verify Action (`actions/qorhub-verify`)

Portable, offline, fail-closed GitHub Action and local CLI for checking a signed `qorhub.log.v0.6` hash chain, `qortrio.sidecar.v1` artifact, `qor-receipt/v0` envelope, or coupled `qor.bundle.v1` bundle against **caller-supplied Ed25519 public key(s)**.

## Security & Scope Posture
- **Offline verification:** runs the repository's compiled `qor-verify-wasm` kernel in Node with zero network calls during verification, zero telemetry, zero secrets, and no `pull_request_target`.
- **Fail-closed:** missing, empty, uppercase, or malformed pins, tampered signatures, broken hash links, wrong parent receipt digests, non-canonical JSON, or unexpected output shapes all exit non-zero (`1`) with an exact error code.
- **Explicit scope boundary:**
  - `log` mode checks canonical JSON formatting, sequence continuity, hash links, and Ed25519 signatures against the caller-pinned key only. It does **not** establish that tests ran, that all events were recorded, that no rollback occurred, or who operated any machine.
  - `sidecar` mode checks sidecar canonical JSON formatting, privacy invariants, Ed25519 signature against the caller-pinned key, and match against the caller-supplied parent receipt digest only. It does **not** check the parent receipt itself, does **not** decide a match winner, does **not** establish who operated a controller, and cleanly surfaces `ABSTAIN_UNCERTAIN` / `PARTIAL` without mislabeling them as an operational `PASS`.
  - `receipt` mode (`qor-receipt/v0`) checks: Receipt envelope signatures only; does not replay match evidence or decide a winner.
  - `bundle` mode (`qor.bundle.v1`) checks coupled match or agent-log bundles against a caller-pinned `qorhub.keys.v1` manifest only. It does **not** establish who held a controller or machine, and surfaces `ABSTAIN_UNCERTAIN` / `PARTIAL` without upgrading them to `PASS`.

## Inputs

| Input | Required | Description |
| --- | --- | --- |
| `mode` | Yes | `log` (`qorhub.log.v0.6`), `sidecar` (`qortrio.sidecar.v1`), `receipt` (`qor-receipt/v0`), or `bundle` (`qor.bundle.v1`). |
| `artifact_path` | Yes | Path to the `.jsonl` log, `.json` sidecar, `.json` receipt, or `.json` bundle file. |
| `pinned_pubkey_hex` | When `mode` is `log` or `sidecar` | Caller-supplied 64-char lowercase hex Ed25519 public key (also usable as a referee pin shortcut in `receipt` mode when `pins` is omitted; forbidden in `bundle` mode). |
| `pins` | In `receipt` mode (unless `pinned_pubkey_hex` is set) | Strict JSON string or file path with `{"referee":"<64-hex>","players":[{"handle":"home","pubkey":"<64-hex>"}]}` (at least one trust root required). |
| `manifest` | When `mode == bundle` | Strict `qorhub.keys.v1` JSON string or regular file path with caller-pinned trust roots. |
| `expected_receipt_sha256` | When `mode == sidecar` | Expected 64-char lowercase hex `qor-receipt/v0` JCS SHA-256 digest. |
| `pinned_role` | No | Expected signer role in `log` mode (default: `RUNNER`). |

## Outputs

| Output | Description |
| --- | --- |
| `result` | `PASS`, `ABSTAIN_UNCERTAIN`, `PARTIAL`, or `FAIL CLOSED`. |
| `verdict` | `PASS`, `ABSTAIN_UNCERTAIN`, `PARTIAL`, or `FAIL`. |
| `error_code` | Exact fail-closed error code on failure, empty otherwise. |
| `key_fingerprint_sha256` | SHA-256 hex digest of the raw 32-byte caller-pinned Ed25519 public key (or manifest JCS SHA-256 in `bundle` mode). |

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

### 3. Checking a `qor-receipt/v0` envelope
```yaml
      - uses: ./actions/qorhub-verify
        with:
          mode: receipt
          artifact_path: path/to/receipt.json
          pins: '{"referee":"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"}'
```

### 4. Checking a `qor.bundle.v1` proof bundle
```yaml
      - uses: ./actions/qorhub-verify
        with:
          mode: bundle
          artifact_path: path/to/bundle.json
          manifest: path/to/keys.v1.json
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

# Receipt mode (example using JSON pins or a pins file)
scripts/qorhub_check.sh \
  --mode receipt \
  --artifact path/to/receipt.json \
  --pins path/to/pins.json

# Bundle mode (example using qorhub_bundle.py manifest + pack outputs)
scripts/qorhub_check.sh \
  --mode bundle \
  --artifact path/to/bundle.json \
  --manifest path/to/keys.v1.json
```

Add `--json` for machine-readable output. Set `GITHUB_STEP_SUMMARY=/path/to/summary.md` to preview the exact Markdown summary rendered in GitHub Actions.
