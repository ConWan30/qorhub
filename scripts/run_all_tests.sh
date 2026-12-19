#!/usr/bin/env bash
# Run every QorHub offline test suite and contract check from the repository root.
# Python suites run with -W error. Any failure, warning, skip, or count drop below the reviewed
# baseline in min_count_for() stops the run with exit 1.
# Separate suites outside this runner (run independently in CI / release checks):
#   - cargo test --locked --workspace
#   - cargo clippy --all-targets --locked -- -D warnings
#   - python3 -W error -m unittest crates/qor-verify-py/tests/test_differential.py
#   - python3 -W error -m unittest discover -s actions/qorhub-verify/tests
#   - Stage 01 / Stage 02 pilot CLI checks
# Usage: scripts/run_all_tests.sh [--self-test]
set -u
cd "$(dirname "$0")/.."
ROOT="$PWD"
PY="${PYTHON:-python3}"
FAILED=0
SUMMARY=()
FLOOR_MSG=""

# Single source of truth for reviewed minimum test/check counts per suite.
min_count_for() {
  case "$1" in
    writer) echo 62 ;;
    hub-harness) echo 19 ;;
    checker) echo 48 ;;
    reel) echo 112 ;;
    advance) echo 63 ;;
    loop) echo 15 ;;
    runner) echo 10 ;;
    tools) echo 19 ;;
    ui) echo 18 ;;
    path_guard) echo 7 ;;
    e2e) echo 14 ;;
    contract) echo 25 ;;
    pq) echo 16 ;;
    adapter) echo 17 ;;
    forge) echo 15 ;;
    graph) echo 28 ;;
    format-freeze) echo 3 ;;
    t0091-repro) echo 9 ;;
    contracts) echo 11 ;;
    run-vectors) echo 34 ;;
    console) echo 4 ;;
    check-page) echo 61 ;;
    app) echo 59 ;;
    *) return 1 ;;
  esac
}

# Fail closed when an observed count is unparseable or falls below its reviewed floor.
check_count_floor() { # name actual min -> rc (sets FLOOR_MSG)
  local name="$1" actual="$2" min="$3"
  if ! printf '%s' "$min" | grep -qE '^[1-9][0-9]*$'; then
    FLOOR_MSG="invalid count floor '$min' for $name"
    return 1
  fi
  if ! printf '%s' "$actual" | grep -qE '^[0-9]+$'; then
    FLOOR_MSG="count unparseable for $name (got '$actual', min $min)"
    return 1
  fi
  if [ "$actual" -lt "$min" ]; then
    FLOOR_MSG="count drop ($actual < min $min)"
    return 1
  fi
  FLOOR_MSG="count $actual >= min $min"
  return 0
}

pp() { local out=""; for d in "$@"; do out="${out:+$out:}$ROOT/ideas/$d"; done; printf '%s' "$out"; }

record() { # name rc detail
  local name="$1" rc="$2" detail="$3"
  if [ "$rc" -ne 0 ]; then FAILED=1; SUMMARY+=("FAIL  $name :: $detail"); else SUMMARY+=("ok    $name :: $detail"); fi
}

evaluate_unittest_output() { # name rc out -> sets rc via return, detail in FLOOR_MSG
  local name="$1" rc="$2" out="$3"
  local ran res count min
  ran=$(printf '%s\n' "$out" | grep -E '^Ran [0-9]+ test' | tail -1)
  res=$(printf '%s\n' "$out" | grep -E '^(OK|FAILED)' | tail -1)
  if printf '%s\n' "$out" | grep -qE 'skipped|Warning'; then rc=1; fi
  count=$(printf '%s\n' "$ran" | sed -nE 's/^Ran ([0-9]+) test(s)? in .*/\1/p')
  if ! min=$(min_count_for "$name"); then
    FLOOR_MSG="${ran}; ${res}; missing floor for $name"
    return 1
  fi
  if ! check_count_floor "$name" "$count" "$min"; then
    FLOOR_MSG="${ran}; ${res}; ${FLOOR_MSG}"
    return 1
  fi
  FLOOR_MSG="${ran}; ${res} (min ${min})"
  return "$rc"
}

run_unittest_suite() { # name pythonpath -- unittest args...
  local name="$1" pythonpath="$2"; shift 2
  if [ "${1:-}" = "--" ]; then shift; fi
  local out rc=0
  out=$(PYTHONPATH="$pythonpath" "$PY" -W error -m unittest "$@" 2>&1); rc=$?
  evaluate_unittest_output "$name" "$rc" "$out" || rc=1
  record "$name" "$rc" "$FLOOR_MSG"
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25
}

unit() { # name path-dirs... -- unittest args...
  local name="$1"; shift
  local paths=()
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do paths+=("$1"); shift; done
  shift
  run_unittest_suite "$name" "$(pp "${paths[@]}")" -- "$@"
}

run_self_test() {
  local m
  m=$(min_count_for writer) || { echo "SELF-TEST FAIL: min_count_for writer failed" >&2; return 1; }
  [ "$m" -eq 62 ] || { echo "SELF-TEST FAIL: expected writer floor 62, got $m" >&2; return 1; }
  if min_count_for unknown_suite >/dev/null 2>&1; then
    echo "SELF-TEST FAIL: unknown_suite unexpectedly succeeded" >&2
    return 1
  fi
  check_count_floor writer 62 62 || { echo "SELF-TEST FAIL: exact floor failed ($FLOOR_MSG)" >&2; return 1; }
  check_count_floor writer 65 62 || { echo "SELF-TEST FAIL: above floor failed ($FLOOR_MSG)" >&2; return 1; }
  if check_count_floor writer 61 62; then
    echo "SELF-TEST FAIL: dropped count (61 < 62) unexpectedly passed" >&2
    return 1
  fi
  printf '%s' "$FLOOR_MSG" | grep -q 'count drop (61 < min 62)' || { echo "SELF-TEST FAIL: unexpected drop msg '$FLOOR_MSG'" >&2; return 1; }
  if check_count_floor writer "" 62; then
    echo "SELF-TEST FAIL: empty count unexpectedly passed" >&2
    return 1
  fi
  if check_count_floor writer "abc" 62; then
    echo "SELF-TEST FAIL: non-numeric count unexpectedly passed" >&2
    return 1
  fi
  if evaluate_unittest_output writer 0 $'...\nRan 61 tests in 0.1s\n\nOK'; then
    echo "SELF-TEST FAIL: evaluate_unittest_output allowed dropped count 61 < 62" >&2
    return 1
  fi
  evaluate_unittest_output writer 0 $'...\nRan 62 tests in 0.1s\n\nOK' || {
    echo "SELF-TEST FAIL: evaluate_unittest_output rejected exact floor 62 ($FLOOR_MSG)" >&2
    return 1
  }
  local ff cp
  ff=$(min_count_for format-freeze) || { echo "SELF-TEST FAIL: min_count_for format-freeze failed" >&2; return 1; }
  [ "$ff" -eq 3 ] || { echo "SELF-TEST FAIL: expected format-freeze floor 3, got $ff" >&2; return 1; }
  cp=$(min_count_for check-page) || { echo "SELF-TEST FAIL: min_count_for check-page failed" >&2; return 1; }
  [ "$cp" -eq 61 ] || { echo "SELF-TEST FAIL: expected check-page floor 61, got $cp" >&2; return 1; }
  local app_min
  app_min=$(min_count_for app) || return 1
  if check_count_floor app 58 "$app_min"; then
    echo "SELF-TEST FAIL: allowed a missing app test" >&2
    return 1
  fi
  check_count_floor app 59 "$app_min" || return 1
  if evaluate_unittest_output format-freeze 0 $'...\nRan 2 tests in 0.01s\n\nOK'; then
    echo "SELF-TEST FAIL: evaluate_unittest_output allowed dropped format-freeze count 2 < 3" >&2
    return 1
  fi
  echo "RUN_ALL_TESTS SELF-TEST PASS (min_count_for + check_count_floor + dropped-count rejection checked)"
  return 0
}

if [ "${1:-}" = "--self-test" ]; then
  run_self_test
  exit $?
fi

# Commit-pinned contract checks read package contracts from git HEAD, so the tree must be committed.
if ! git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  echo "error: repository has no commit; commit before running the suites" >&2
  exit 1
fi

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
run_unittest_suite forge "$ROOT/python:$(pp agent-hub-contract agent-hub-writer agent-hub-checker)" -- discover -s python/qorhub/forge/tests -t python/qorhub/forge/tests

# Phase 2 Failure-to-Guardrail Learning Graph (python/qorhub/graph/)
run_unittest_suite graph "$ROOT/python:$(pp agent-hub-contract agent-hub-writer agent-hub-checker)" -- discover -s python/qorhub/graph/tests -t python/qorhub/graph/tests

# Public format freeze guard (tests/format_freeze/)
run_unittest_suite format-freeze "" -- discover -s tests/format_freeze -t tests/format_freeze

# T-0091 shadow-loop repro cases (optional: present only in internal repo).
if [ -f "$ROOT/ideas/agent-hub/reviews/t0091-repro/run.py" ]; then
  out=$(PYTHONPATH="$(pp agent-hub-loop agent-hub-checker agent-hub-writer)" "$PY" -W error ideas/agent-hub/reviews/t0091-repro/run.py --root "$ROOT" 2>&1); rc=$?
  tail_line=$(printf '%s\n' "$out" | tail -1)
  repro_count=$(printf '%s\n' "$out" | sed -nE 's/(^|.*[^0-9])([0-9]+) PASS, 0 FAIL.*/\2/p' | tail -1)
  min_repro=$(min_count_for t0091-repro) || rc=1
  if ! check_count_floor t0091-repro "$repro_count" "$min_repro"; then
    rc=1
    record t0091-repro "$rc" "$tail_line; $FLOOR_MSG"
  else
    record t0091-repro "$rc" "$tail_line (min $min_repro)"
  fi
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25
fi

# End-to-end harness (builds its own fixture repository under a temporary directory).
E2E_TMP=$(mktemp -d)
out=$("$PY" -W error ideas/agent-hub-e2e/run_e2e.py --out "$E2E_TMP/out" --repo "$ROOT" 2>&1); rc=$?
record run_e2e "$rc" "exit $rc; $(printf '%s\n' "$out" | tail -1)"
[ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25
rm -rf "$E2E_TMP"

# Contract checks: every package contract.json must validate with tree and vector checks.
contracts_seen=0
for c in ideas/*/contract.json; do
  [ -e "$c" ] || continue
  contracts_seen=$((contracts_seen + 1))
  out=$(PYTHONPATH="$(pp agent-hub-contract)" "$PY" -W error -m qorhub_contract validate "$c" --check-tree --check-vectors 2>&1); rc=$?
  if ! printf '%s\n' "$out" | grep -q '"checks_skipped": \[\]\|"checks_skipped":\[\]'; then rc=1; fi
  record "contract:$c" "$rc" "$(printf '%s\n' "$out" | tr -d '\n ' | cut -c1-110)"
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -10
done
min_contracts=$(min_count_for contracts) || min_contracts=0
if ! check_count_floor contracts "$contracts_seen" "$min_contracts"; then
  record contracts 1 "$FLOOR_MSG"
else
  record contracts 0 "$contracts_seen validated (min $min_contracts)"
fi

out=$(PYTHONPATH="$(pp agent-hub-contract)" "$PY" -W error -m qorhub_contract run-vectors 2>&1); rc=$?
vec_count=$(printf '%s\n' "$out" | sed -nE 's/.*"passed":[[:space:]]*([0-9]+).*/\1/p' | tail -1)
min_vec=$(min_count_for run-vectors) || rc=1
if ! check_count_floor run-vectors "$vec_count" "${min_vec:-0}"; then
  rc=1
  record run-vectors "$rc" "$FLOOR_MSG; $(printf '%s\n' "$out" | tr -d '\n ' | cut -c1-90)"
else
  record run-vectors "$rc" "$(printf '%s\n' "$out" | tr -d '\n ' | cut -c1-110)"
fi

# Browser-side verifier and console (Node, no installs).
if command -v node >/dev/null 2>&1; then
  out=$(node ideas/agent-hub-console/tests/test_console.mjs 2>&1); rc=$?
  con_count=$(printf '%s\n' "$out" | sed -nE 's/.*"samples_checked":[[:space:]]*([0-9]+).*/\1/p' | tail -1)
  min_con=$(min_count_for console) || rc=1
  if ! check_count_floor console "$con_count" "${min_con:-0}"; then
    rc=1
    record console "$rc" "$FLOOR_MSG; $(printf '%s\n' "$out" | tr -d '\n ' | cut -c1-90)"
  else
    record console "$rc" "$(printf '%s\n' "$out" | tr -d '\n ' | cut -c1-110)"
  fi
else
  record console 1 "node not found"
fi

# Static zero-upload /check page (web/check/): stage the qor-verify-wasm build, then run the offline Node suite.
if command -v node >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
  out=$(scripts/build_check_page.sh 2>&1 && node web/check/tests/test_check.mjs 2>&1); rc=$?
  cp_tail=$(printf '%s\n' "$out" | tail -1)
  cp_count=$(printf '%s\n' "$out" | sed -nE 's/^check-page tests:[[:space:]]*([0-9]+)\/[0-9]+ passed.*/\1/p' | tail -1)
  min_cp=$(min_count_for check-page) || rc=1
  if ! check_count_floor check-page "$cp_count" "${min_cp:-0}"; then
    rc=1
    record check-page "$rc" "$cp_tail; $FLOOR_MSG"
  else
    record check-page "$rc" "$cp_tail (min $min_cp)"
  fi
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -25
else
  record check-page 1 "node or cargo not found"
fi

# The private app reuses the staged checker. Count passing tests only.
if [ ! -e web/app ] && [ ! -L web/app ]; then
  record app 0 "not included in this checkout"
else
  out=$(node --test --test-reporter=tap web/app/tests/*.test.mjs 2>&1); rc=$?
  app_count=$(printf '%s\n' "$out" | sed -nE 's/^# pass ([0-9]+)$/\1/p')
  min_app=$(min_count_for app) || rc=1
  if ! check_count_floor app "$app_count" "${min_app:-0}"; then rc=1; fi
  if printf '%s\n' "$out" | grep -Eq '^# (skipped|todo) [1-9]|Warning:'; then rc=1; fi
  record app "$rc" "${app_count:-0} passed (min $min_app) $FLOOR_MSG"
  [ "$rc" -ne 0 ] && printf '%s\n' "$out" | tail -40
fi

echo
echo "== QorHub test summary =="
printf '%s\n' "${SUMMARY[@]}"
if [ "$FAILED" -ne 0 ]; then echo "RESULT: FAIL"; exit 1; fi
echo "RESULT: PASS"
