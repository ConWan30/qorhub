# QorHub Stage 02 League Quickstart (3-Minute Track B Setup)

Give your league reviewers an offline, independently checkable `qortrio.sidecar.v1` record bound to a frozen `qor-receipt/v0` match receipt—zero hosted backend, zero accounts, zero silent telemetry.

> **Eligibility guardrail:** Stage 02 league pilots are for **non-gambling, non-wager competitive leagues** only.

**Prerequisites:** Python 3.10+ with `cryptography`, Node 20+, and Rust (`wasm32-unknown-unknown` target if running the local CLI check).

---

## Step 0 · Get the QorHub CLI tools

Clone `ConWan30/qorhub` locally once outside your league's match-archive folder:

```bash
git clone https://github.com/ConWan30/qorhub.git ~/qorhub
export QORHUB_DIR=~/qorhub
# Record the reviewed commit SHA for your league notes:
git -C "$QORHUB_DIR" rev-parse HEAD
```

If you will also run `scripts/qorhub_check.sh` locally, install the `wasm32-unknown-unknown` Rust target once:

```bash
rustup target add wasm32-unknown-unknown
```

---

## Step 1 · Generate the league signer key and share its fingerprint

Generate an Ed25519 keypair outside your repository (strict `0600` key file permissions) and share the **64-hex public key** and **SHA-256 fingerprint** with match reviewers through a separate trusted channel:

```bash
mkdir -p ~/.qorhub
python3 "$QORHUB_DIR/scripts/qorhub_issue_sidecar.py" keygen --out-key ~/.qorhub/league-signer.key
```

The command refuses to overwrite an existing key without `--force`, warns if the key file sits unignored inside a git repository, and prints:
- `Ed25519 public key (64-hex)`
- `SHA-256 fingerprint (raw key bytes)`

> Never share or commit `~/.qorhub/league-signer.key`. Reviewers only ever need the public key and SHA-256 fingerprint.

---

## Step 2 · Sign a match sidecar locally (`qortrio.sidecar.v1`)

Bind a match sidecar template to its parent `qor-receipt/v0` JSON file (read-only—`qor-receipt/v0` is never modified):

```bash
python3 "$QORHUB_DIR/scripts/qorhub_issue_sidecar.py" sign \
  --key ~/.qorhub/league-signer.key \
  --receipt match-receipt.json \
  --sidecar match-sidecar-unsigned.json \
  --out match-sidecar.signed.json
```

`qorhub_issue_sidecar.py` validates privacy/correlation invariants fail-closed (no raw IMU samples, `zeroized: true`, all six Track B channels present), computes the parent `qor-receipt/v0` JCS SHA-256 digest, writes `match-sidecar.signed.json` safely under a file lock, and prints:
- `Caller-pinned Ed25519 pubkey (64-hex)`
- `SHA-256 key fingerprint (raw key bytes)`
- `qor-receipt/v0 JCS SHA-256`

Send `match-sidecar.signed.json` to your reviewer, and pass the **64-hex pubkey** + **`qor-receipt/v0 JCS SHA-256`** through your league's trusted announcement channel.

---

## Step 3 · Independently check in the browser or via local CLI

Reviewers can check `match-sidecar.signed.json` with zero uploads:

### Option A · Browser check (`/check/`)
1. Open [`https://conwan30.github.io/qorhub/check/`](https://conwan30.github.io/qorhub/check/).
2. Switch **Check mode** to **QorTrio Sidecar (v1)**.
3. Load or paste `match-sidecar.signed.json` in **1. Sidecar JSON (qortrio.sidecar.v1)**.
4. Under **2. Receipt and signer**, enter:
   - **Expected parent_receipt_jcs_sha256:** the 64-char lowercase hex `qor-receipt/v0 JCS SHA-256` supplied out-of-band.
   - **Pinned Ed25519 public key:** the league's 64-char lowercase hex `Ed25519 public key`.
5. Click **Check sidecar**. Confirm the checked `key_id` (`ed25519:<64-hex>`) in the kernel output matches the out-of-band league key (use Option B `scripts/qorhub_check.sh` below if you also want the CLI to print the raw-key SHA-256 fingerprint directly).

### Option B · Local offline CLI (`scripts/qorhub_check.sh`)
```bash
"$QORHUB_DIR/scripts/qorhub_check.sh" \
  --mode sidecar \
  --artifact match-sidecar.signed.json \
  --pubkey "<LEAGUE_64_HEX_ED25519_PUBKEY>" \
  --expected-receipt-sha256 "<QOR_RECEIPT_V0_JCS_SHA256>"
```

If using `.github/workflows/` CI checks, always trigger on `pull_request` (never `pull_request_target`) and pin `ConWan30/qorhub/actions/qorhub-verify@<PINNED_40_CHAR_QORHUB_COMMIT_SHA>`.

---

## Scope boundary

- **What this checks:** canonical JSON formatting, sidecar privacy invariants (`zeroized: true`, zero raw biometric samples), Ed25519 signature under the caller-pinned pubkey, and binding to the caller-supplied `qor-receipt/v0` JCS SHA-256 digest.
- **What this does NOT establish:** it does **not** check the parent `qor-receipt/v0` file itself, does **not** establish scope-limited the controller, does **not** decide a match winner, and does **not** substitute for league commissioner review. An `ABSTAIN_UNCERTAIN` or `PARTIAL` outcome is not an operational `PASS`.
