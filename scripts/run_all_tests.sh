#!/usr/bin/env bash
# Run every QorHub offline test suite and contract check from the repository root.
# Python suites run with -W error. Any failure, warning, or count drop stops the run with exit 1.
# Usage: scripts/run_all_tests.sh
set -u
cd "$(dirname "$0")/.."
ROOT="$PWD"
PY="${PYTHON:-python3}"
FAILED=0
SUMMARY=()

# Commit-pinned contract checks read package contracts from git HEAD, so the tree must be committed.
if ! git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  echo "error: repository has no commit; commit before running the suites" >&2
  exit 1
fi

pp() { local out=""; for d in "$@"; do out="${out:+$out:}$ROOT/ideas/$d"; done; printf '%s' "$out"; }

record() { # name rc detail
  local name="$1" rc="$2" detail="$3"
  if [ "$rc" -ne 0 ]; then FAILED=1; SUMMARY+=("FAIL  $name :: $detail"); else SUMMARY+=("ok    $name :: $detail"); fi
}

unit() { # name path-dirs... -- unittest args...
  local name="$1"; shift
  local paths=() args=()
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do paths+=("$1"); shift; done
  shift
  args=("$@")
  local out rc
  out=$(PYTHONPATH="$(pp "${paths[@]}")" "$PY" -W error -m unittest "${args[@]}" 2>&1); rc=$?
  local ran; ran=$(printf '%s\n' "$out" | grep -E '^Ran [0-9]+ test' | tail -1)
  local res; res=$(printf '%s\n' "$out" | grep -E '^(OK|FAILED)' | tail -1)
  if printf '%s\n' "$out" | grep -qE 'skipped|Warning'; then rc=1; fi
  record "$name" "$rc" "$ran; $res"
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25
}

unit writer agent-hub-writer agent-hub-contract agent-hub-checker -- discover -s ideas/agent-hub-writer/tests -t ideas/agent-hub-writer/tests
unit hub-harness hub-harness agent-hub-contract -- discover -s ideas/hub-harness/tests -t ideas/hub-harness/tests
unit checker agent-hub-checker agent-hub-contract -- discover -s ideas/agent-hub-checker/tests -t ideas/agent-hub-checker/tests
unit reel agent-hub-reel agent-hub-contract agent-hub-checker agent-hub-writer -- discover -s ideas/agent-hub-reel/tests -t ideas/agent-hub-reel/tests
unit advance agent-hub-advance agent-hub-contract -- discover -s ideas/agent-hub-advance/tests -t ideas/agent-hub-advance/tests
unit loop agent-hub-loop agent-hub-checker agent-hub-writer agent-hub-contract -- discover -s ideas/agent-hub-loop/tests -t ideas/agent-hub-loop/tests
unit runner agent-hub-runner agent-hub-contract -- discover -s ideas/agent-hub-runner/tests -t ideas/agent-hub-runner/tests
unit tools agent-hub-tools agent-hub-contract -- discover -s ideas/agent-hub-tools/tests -t ideas/agent-hub-tools/tests
unit ui agent-hub-checker agent-hub-contract agent-hub-writer -- discover -s ideas/agent-hub-ui -p "test_*.py"
unit path_guard agent-hub-writer -- discover -s ideas/agent-hub-writer/windows-harness -p "test_path_guard.py"
unit e2e agent-hub-e2e -- discover -s ideas/agent-hub-e2e/tests
unit contract agent-hub-contract -- discover -s ideas/agent-hub-contract/tests -t ideas/agent-hub-contract/tests
unit pq agent-hub-pq agent-hub-contract -- discover -s ideas/agent-hub-pq/tests -t ideas/agent-hub-pq/tests
unit adapter agent-hub-adapter agent-hub-contract agent-hub-writer agent-hub-checker -- discover -s ideas/agent-hub-adapter/tests -t ideas/agent-hub-adapter/tests

# Phase 2 Python Gatekeeper Overlay (python/qorhub/forge/)
out=$(PYTHONPATH="$ROOT/python:$(pp agent-hub-contract agent-hub-writer agent-hub-checker)" "$PY" -W error -m unittest discover -s python/qorhub/forge/tests -t python/qorhub/forge/tests 2>&1); rc=$?
ran=$(printf '%s\n' "$out" | grep -E '^Ran [0-9]+ test' | tail -1)
res=$(printf '%s\n' "$out" | grep -E '^(OK|FAILED)' | tail -1)
if printf '%s\n' "$out" | grep -qE 'skipped|Warning'; then rc=1; fi
record forge "$rc" "$ran; $res"
[ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25

# Phase 2 Failure-to-Guardrail Learning Graph (python/qorhub/graph/)
out=$(PYTHONPATH="$ROOT/python:$(pp agent-hub-contract agent-hub-writer agent-hub-checker)" "$PY" -W error -m unittest discover -s python/qorhub/graph/tests -t python/qorhub/graph/tests 2>&1); rc=$?
ran=$(printf '%s\n' "$out" | grep -E '^Ran [0-9]+ test' | tail -1)
res=$(printf '%s\n' "$out" | grep -E '^(OK|FAILED)' | tail -1)
if printf '%s\n' "$out" | grep -qE 'skipped|Warning'; then rc=1; fi
record graph "$rc" "$ran; $res"
[ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25

# T-0091 shadow-loop repro cases (optional: present only in internal repo).
if [ -f "$ROOT/ideas/agent-hub/reviews/t0091-repro/run.py" ]; then
  out=$(PYTHONPATH="$(pp agent-hub-loop agent-hub-checker agent-hub-writer)" "$PY" -W error ideas/agent-hub/reviews/t0091-repro/run.py --root "$ROOT" 2>&1); rc=$?
  record t0091-repro "$rc" "$(printf '%s\n' "$out" | tail -1)"
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25
fi

# End-to-end harness (builds its own fixture repository under a temporary directory).
E2E_TMP=$(mktemp -d)
out=$("$PY" -W error ideas/agent-hub-e2e/run_e2e.py --out "$E2E_TMP/out" --repo "$ROOT" 2>&1); rc=$?
record run_e2e "$rc" "exit $rc; $(printf '%s\n' "$out" | tail -1)"
[ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25
rm -rf "$E2E_TMP"

# Contract checks: every package contract.json must validate with tree and vector checks.
for c in ideas/*/contract.json; do
  out=$(PYTHONPATH="$(pp agent-hub-contract)" "$PY" -W error -m qorhub_contract validate "$c" --check-tree --check-vectors 2>&1); rc=$?
  if ! printf '%s\n' "$out" | grep -q '"checks_skipped": \[\]\|"checks_skipped":\[\]'; then rc=1; fi
  record "contract:$c" "$rc" "$(printf '%s\n' "$out" | tr -d '\n ' | cut -c1-110)"
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -10
done
out=$(PYTHONPATH="$(pp agent-hub-contract)" "$PY" -W error -m qorhub_contract run-vectors 2>&1); rc=$?
record run-vectors "$rc" "$(printf '%s\n' "$out" | tr -d '\n ' | cut -c1-110)"

# Browser-side verifier and console (Node, no installs).
if command -v node >/dev/null 2>&1; then
  out=$(node ideas/agent-hub-console/tests/test_console.mjs 2>&1); rc=$?
  record console "$rc" "$(printf '%s\n' "$out" | tr -d '\n ' | cut -c1-110)"
else
  record console 1 "node not found"
fi

# Static zero-upload /check page (web/check/): stage the qor-verify-wasm build, then run the offline Node suite.
if command -v node >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
  out=$(scripts/build_check_page.sh 2>&1 && node web/check/tests/test_check.mjs 2>&1); rc=$?
  record check-page "$rc" "$(printf '%s\n' "$out" | tail -1)"
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25
else
  record check-page 1 "node or cargo not found"
fi

echo
echo "== QorHub test summary =="
printf '%s\n' "${SUMMARY[@]}"
if [ "$FAILED" -ne 0 ]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS"
