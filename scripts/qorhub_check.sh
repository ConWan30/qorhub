#!/usr/bin/env bash
# Portable local CLI wrapper for QorHub Stage 02 offline verification.
# Shares the exact inputs, contract, and verification kernel as actions/qorhub-verify.
# Usage:
#   scripts/qorhub_check.sh --mode log --artifact path/to/log.jsonl --pubkey <64-hex> [--role RUNNER] [--json]
#   scripts/qorhub_check.sh --mode sidecar --artifact path/to/sidecar.json --pubkey <64-hex> --expected-receipt-sha256 <64-hex> [--json]
#   scripts/qorhub_check.sh --mode receipt --artifact path/to/receipt.json (--pins <json-or-file> | --pubkey <64-hex>) [--json]
#   scripts/qorhub_check.sh --mode bundle --artifact path/to/bundle.json --manifest <json-or-file> [--json]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

fail_closed_summary() {
  local code="$1"
  local detail="$2"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "### QorHub Offline Check"
      echo ""
      echo "#### 1. Cryptographic check result"
      echo "- **Result:** \`FAIL CLOSED\`"
      echo "- **Error code:** \`${code}\`"
      echo "- **Detail:** ${detail}"
      echo ""
      echo "#### 2. Caller-pinned key fingerprint"
      echo "- **Ed25519 raw pubkey SHA-256:** \`NONE (check did not run)\`"
      echo ""
      echo "#### 3. Explicit scope boundary"
      echo "Scope boundary: offline verifier kernel could not be built or located; no cryptographic check was performed."
      echo ""
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
      echo "result=FAIL CLOSED"
      echo "verdict=FAIL"
      echo "error_code=${code}"
      echo "key_fingerprint_sha256="
    } >> "$GITHUB_OUTPUT"
  fi
  echo "QorHub check: FAIL CLOSED (${code}) - ${detail}" >&2
  exit 1
}

if [ -z "${QORHUB_WASM_PATH:-}" ]; then
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    TARGET_DIR="$CARGO_TARGET_DIR"
  else
    TARGET_DIR="$REPO_ROOT/target"
  fi
  WASM_PATH="$TARGET_DIR/wasm32-unknown-unknown/release/qor_verify_wasm.wasm"
  if [ ! -f "$WASM_PATH" ]; then
    if ! (
      cd "$REPO_ROOT"
      cargo build --quiet --locked --release --target wasm32-unknown-unknown -p qor-verify-wasm
    ); then
      fail_closed_summary "WASM_BUILD_FAILED" "Failed to build offline qor-verify-wasm kernel."
    fi
  fi
  if [ ! -f "$WASM_PATH" ]; then
    fail_closed_summary "WASM_KERNEL_MISSING" "Offline qor-verify-wasm kernel not found after build."
  fi
  export QORHUB_WASM_PATH="$WASM_PATH"
fi

exec node "$REPO_ROOT/actions/qorhub-verify/verify.mjs" "$@"
