# QorHub Stage 02 External-Repo Quickstart (3-Minute Setup)

Attach an offline, independently checkable work-log gate (`qorhub.log.v0.6`) to any pull request repository using caller-pinned Ed25519 keys—zero hosted backend, zero secrets, zero silent telemetry.

**Prerequisites (local & CI):** Python 3.10+ with `cryptography`, Node 20+, and Rust (`wasm32-unknown-unknown` target for `qor-verify-wasm`).

---

## Step 0 · Get the QorHub CLI tools (outside or beside your repo)

Clone `ConWan30/qorhub` locally once so your repository stays clean while running `scripts/qorhub_issue.py` and `scripts/qorhub_check.sh`:

```bash
git clone https://github.com/ConWan30/qorhub.git ~/qorhub
export QORHUB_DIR=~/qorhub
# Record the exact commit SHA you reviewed (used in Step 3 below):
git -C "$QORHUB_DIR" rev-parse HEAD
```

Add the `wasm32-unknown-unknown` target once if you also run `scripts/qorhub_check.sh` locally:

```bash
rustup target add wasm32-unknown-unknown
```

---

## Step 1 · Generate a local Ed25519 keypair (once)

From your own repository directory, run `keygen` into a path outside your repository (or into a gitignored path) and share the **SHA-256 fingerprint** with reviewers through a separate trusted channel:

```bash
mkdir -p ~/.qorhub
python3 "$QORHUB_DIR/scripts/qorhub_issue.py" keygen --out-key ~/.qorhub/pr-signing.key
```

The CLI writes the private key with strict `0600` permissions, refuses to overwrite an existing key without `--force`, warns if the file sits unignored inside a git repository, and prints:
- `Ed25519 public key (64-hex)` (paste into `pinned_pubkey_hex` below)
- `Key ID` (`ed25519:<64-hex>`, used in `/check/` pinned keys JSON)
- `SHA-256 fingerprint (raw key bytes)` (share out-of-band with reviewers)

> Never commit `~/.qorhub/pr-signing.key` or store it inside repository secrets when independent reviewers verify with your public key.

---

## Step 2 · Issue a signed `qorhub.log.v0.6` work log

Inside your repository, create a new log on entry `0` (`trust_root`), then append signed `hop` entries as work progresses:

```bash
# Entry 0 (creates the hash chain with trust_root)
python3 "$QORHUB_DIR/scripts/qorhub_issue.py" issue \
  --key ~/.qorhub/pr-signing.key \
  --log .qorhub/pr-log.jsonl \
  --role RUNNER \
  --summary "Stage 02 setup: add offline PR check" \
  --commit "$(git rev-parse HEAD)" \
  --pr 12

# Entry 1 (appends a signed hop chained to entry 0)
python3 "$QORHUB_DIR/scripts/qorhub_issue.py" issue \
  --key ~/.qorhub/pr-signing.key \
  --log .qorhub/pr-log.jsonl \
  --role RUNNER \
  --summary "Local unit checks passed after review feedback" \
  --commit "$(git rev-parse HEAD)" \
  --pr 12
```

Before appending, `qorhub_issue.py` acquires a file lock and verifies the existing log chain fail-closed so concurrent writers or edited files cannot corrupt the chain.

---

## Step 3 · Add `.github/workflows/qorhub-verify.yml`

Drop this workflow into your repository using your **caller-pinned** 64-hex public key and a reviewed 40-character `ConWan30/qorhub` commit SHA (do not track a floating branch). Always trigger on `pull_request` (NEVER use `pull_request_target`)—no repository secrets are needed:

```yaml
name: QorHub Offline Log Check
on:
  pull_request:
permissions:
  contents: read

jobs:
  qorhub-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Add wasm32 target
        run: rustup target add wasm32-unknown-unknown
      - uses: ConWan30/qorhub/actions/qorhub-verify@<PINNED_40_CHAR_QORHUB_COMMIT_SHA> # Pin to a reviewed ConWan30/qorhub commit SHA (do not track floating @main)
        with:
          mode: log
          artifact_path: .qorhub/pr-log.jsonl
          pinned_pubkey_hex: "<YOUR_64_HEX_ED25519_PUBKEY>"
          pinned_role: "RUNNER"
```

---

## Step 4 · Independently check locally or in the browser

Any non-author reviewer can reproduce the exact same offline check without an account:

- **Local CLI (run from your local clone of `ConWan30/qorhub` or via `$QORHUB_DIR`):**
  ```bash
  "$QORHUB_DIR/scripts/qorhub_check.sh" \
    --mode log \
    --artifact .qorhub/pr-log.jsonl \
    --pubkey "<YOUR_64_HEX_ED25519_PUBKEY>"
  ```
- **Static browser `/check/` tool (no upload):**
  1. Open [`https://conwan30.github.io/qorhub/check/`](https://conwan30.github.io/qorhub/check/) with **Log Chain (v0.6)** selected.
  2. Load or paste `.qorhub/pr-log.jsonl` into **1. Log**.
  3. Paste the exact JSON array of `{role, key_id}` expected by **2. Pinned trusted keys** (obtained from the issuer out-of-band, and verify its SHA-256 fingerprint matches the out-of-band fingerprint):
     ```json
     [{"role":"RUNNER","key_id":"ed25519:<YOUR_64_HEX_ED25519_PUBKEY>"}]
     ```
  4. Click **Check chain against pinned keys**.

---

## Scope boundary

- **What this checks:** strict canonical JSON formatting, contiguous `seq` numbers, `prev_hash` links, and Ed25519 signatures against the caller-pinned `pinned_pubkey_hex`.
- **What this does NOT establish:** it does **not** establish that tests ran, that all changes or events were recorded, that no log rollback occurred, or who physically operated a machine or controller.
