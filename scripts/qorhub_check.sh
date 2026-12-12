#!/usr/bin/env bash
# Portable local CLI wrapper for QorHub Stage 02 offline verification.
# Shares the exact inputs, contract, and verification kernel as actions/qorhub-verify.
# Usage:
#   scripts/qorhub_check.sh --mode log --artifact path/to/log.jsonl --pubkey <64-hex> [--role RUNNER] [--json]
#   scripts/qorhub_check.sh --mode sidecar --artifact path/to/sidecar.json --pubkey <64-hex> --expected-receipt-sha256 <64-hex> [--json]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [ -z "${QORHUB_WASM_PATH:-}" ]; then
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    TARGET_DIR="$CARGO_TARGET_DIR"
  else
    TARGET_DIR="$REPO_ROOT/target"
  fi
  WASM_PATH="$TARGET_DIR/wasm32-unknown-unknown/release/qor_verify_wasm.wasm"
  if [ ! -f "$WASM_PATH" ]; then
    (
      cd "$REPO_ROOT"
      cargo build --quiet --locked --release --target wasm32-unknown-unknown -p qor-verify-wasm
    )
  fi
  export QORHUB_WASM_PATH="$WASM_PATH"
fi

exec node "$REPO_ROOT/actions/qorhub-verify/verify.mjs" "$@"
