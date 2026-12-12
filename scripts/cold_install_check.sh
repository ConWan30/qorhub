#!/usr/bin/env bash
# Cold-install check: export the committed HEAD into a fresh temporary directory (no .git
# scratch state, no target/ or Python caches), then run every check from that copy.
# Exits 0 only if every check passes. The temporary directory is always removed.
# Usage: scripts/cold_install_check.sh
set -u
cd "$(dirname "$0")/.."
SRC="$PWD"
HEAD_SHA=$(git rev-parse HEAD) || { echo "error: not a git checkout with a commit" >&2; exit 1; }
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "note: uncommitted tracked changes are NOT included; checking HEAD $HEAD_SHA only" >&2
fi
TMP=$(mktemp -d "${TMPDIR:-/tmp}/qorhub-cold.XXXXXX") || { echo "error: mktemp failed" >&2; exit 1; }
if [ -z "$TMP" ] || [ ! -d "$TMP" ]; then echo "error: no temporary directory" >&2; exit 1; fi
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
WORK="$TMP/qorhub"
mkdir -p "$WORK"
git archive --format=tar HEAD | tar -x -C "$WORK"
# run_all_tests.sh reads contract pins from git HEAD, so give the export a one-commit history
# of exactly the exported tree (fresh .git; nothing copied from the source checkout).
git -C "$WORK" init -q
git -C "$WORK" add -A
git -C "$WORK" -c user.name=cold-install -c user.email=cold-install@localhost -c commit.gpgsign=false \
  commit -q -m "cold install of $HEAD_SHA"
export CARGO_TARGET_DIR="$TMP/target"
export PYTHONDONTWRITEBYTECODE=1
FAILED=0
SUMMARY=()
detail() { # one-line count summary of a step's output
  local cargo_total
  cargo_total=$(printf '%s\n' "$1" | sed -nE 's/^test result: ok\. ([0-9]+) passed.*/\1/p' | awk '{s+=$1} END {if (NR) print s}')
  if [ -n "$cargo_total" ]; then echo "$cargo_total tests passed across $(printf '%s\n' "$1" | grep -c '^test result: ok') test binaries"; return; fi
  printf '%s\n' "$1" | grep -E '^Ran [0-9]+ test|RESULT:|tests: [0-9]+/[0-9]+ passed|Finished' | tail -1
}
step() { # name command...
  local name="$1"; shift
  local out rc
  out=$(cd "$WORK" && "$@" 2>&1); rc=$?
  if [ "$rc" -ne 0 ]; then FAILED=1; SUMMARY+=("FAIL  $name (rc $rc)"); printf '%s\n' "$out" | tail -30
  else SUMMARY+=("ok    $name :: $(detail "$out")"); fi
}
step "cargo test --locked" cargo test --locked
step "cargo clippy --all-targets --locked -- -D warnings" cargo clippy --all-targets --locked -- -D warnings
step "pyo3 differential (-W error)" bash -c 'cargo build --quiet --locked -p qor-verify-py && python3 -W error -m unittest crates/qor-verify-py/tests/test_differential.py'
step "web/check wasm build + node tests" bash -c 'scripts/build_check_page.sh && node web/check/tests/test_check.mjs'
step "scripts/run_all_tests.sh" ./scripts/run_all_tests.sh
echo
echo "== QorHub cold-install summary (HEAD $HEAD_SHA) =="
printf '%s\n' "${SUMMARY[@]}"
if [ "$FAILED" -ne 0 ]; then echo "COLD INSTALL: FAIL"; exit 1; fi
echo "COLD INSTALL: PASS"
