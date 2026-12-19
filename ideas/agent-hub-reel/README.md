# agent-hub-reel: evidence reels and the per-head evidence ledger (T-0106, DRAFT)

Status: **draft PR only.** Nothing here is wired to a live log, the hub UI, or any
service. Keys are **EXAMPLE-ONLY** (derived from a public string; never sign anything
live with them). No network, no browser, no installs: Python standard library plus the
`cryptography` package the loop already imports.

Design: [`ideas/agent-hub/AUTO-ADVANCE-AND-EVIDENCE-REELS.md`](../agent-hub/AUTO-ADVANCE-AND-EVIDENCE-REELS.md)
sections 1 and 3. Build contract: [`tasks/T-0106-evidence-reels.md`](../../tasks/T-0106-evidence-reels.md).

## What it is

* **Reel script** (`qorhub.reel.script.v0`): an ordered list of steps (`step_id`, `action`,
  `expect` = `OK` / `REFUSE` / `EXIT:<n>`, `observe`, `normalize` from the closed list
  `strip_ansi`, `lf_only`, `sort_keys`, `no_timestamps`, `path_to_REL`). Unknown rule
  names are rejected. `script_sha256 = sha256(jcs_bytes(script))`; `pin` prints it.
* **Runner** (`record`): runs every step once at the current checkout and writes a signed
  manifest (`qorhub.reel.manifest.v0`). `clean_tree` comes from a real
  `git status --porcelain --untracked-files=all` before and after the steps; if git is
  unavailable it records `UNKNOWN` (and `compare` rejects with `REEL_DIRTY_TREE`).
* **Adapters** (closed set, `reel.adapter.v0`): `cli`, `state`, `ui_state` (interface +
  pure-Python stub against fixtures only).
* **Tier 1 decides** (exact `obs_sha256` equality). **Tier 2 (PNG) is informational**:
  `sha256` + `phash64` (64-bit difference hash over a caller-supplied 9x8 grayscale grid).
  Default tolerance `0`; with no two-host calibration file the report says
  `tier2_tolerance: UNMEASURED`.
* **Compare** `reproduces(author, reproducer, pins) -> (ok, reject_codes)`: pure function.
  A reel at any other head is rejected with `REEL_HEAD_MISMATCH` alone, first.
  `reproduces_detail` also names the diverged `seq` values.
* **Evidence ledger** (`qorhub.ledger.v0`): append-only, signed, hash-chained JSONL.
  Monotonic per `(head_sha, item)`; `FAIL` is absorbing for the head.
  `merge_eligible(ledger_bytes, head_sha) -> (bool, missing_items, failed_items)` is a pure
  function. Eligible means a merge **may be asked for**; it is not an approval.
* **Preview identity**: `preview_id = sha256` of the sorted `"<path>\0<sha256(file)>\n"`
  lines. No hosting.

## CLI

```
PYTHONPATH=ideas/agent-hub-reel python3 -m qorhub_reel <pin|record|compare|ledger-append|ledger-check|eligible|keygen|key-id|preview-id> ...
```

(`ideas/agent-hub-checker` is added to `sys.path` automatically if `qorhub_replay` is not
already importable.) Exit codes: `0` success, `2` bad input, `10` rejected reel, invalid
ledger, or ineligible head (reject codes are printed). `record` writes only
`<--out>/reel.manifest.json` and refuses a non-empty `--out` or any symlink / junction at
`--out` (dangling or not) with zero writes. `compare --out` writes only `compare.json`.
`ledger-append` writes only the `--ledger` file and refuses a symlinked ledger path.
`ledger-check` and `eligible` require `--expected-len` or `--expected-tip`.
`eligible` also takes `--author`, `--reproducer` and `--pins` so it can recompute
`reproduces()` before trusting a `REVIEW_VERDICT`.

**Real key (draft, needs review and Con's merge).** `record` and `ledger-append` take
`--key-path FILE` (or env `QORHUB_KEY_PATH`): a file holding 64 lowercase hex characters (the
Ed25519 seed), mode 0600, not a symlink. If a path is given but the file is missing, unreadable,
group/world-accessible, a symlink, or malformed, the command fails closed (exit 2, nothing
signed or written, no key bytes in the message). With no path, the EXAMPLE-ONLY test key is
used and the output says `example_only_key: true`. `keygen --out FILE` creates a new key
(dir 0700, file 0600, never overwrites) and prints only the public `key_id`; `key-id` prints the
public `key_id` of a key file. `ledger-check` and `eligible` take `--trusted-keys FILE` (one
`ed25519:<64 hex>` per line, `#` comments allowed); a line signed by another key is
`LEDGER_BAD_SIG`, and the output says `trusted_keys: NOT_CHECKED` when the flag is absent.
The private key is never committed. The engine (`qorhub_advance`) does not yet pass
`trusted_key_ids` to `merge_eligible`: UNKNOWN until a later task wires it.

Example (state adapter, from the repo root):

```
PYTHONPATH=ideas/agent-hub-reel python3 -m qorhub_reel pin --script ideas/agent-hub-reel/examples/reel.script.state.example.json
PYTHONPATH=ideas/agent-hub-reel python3 -m qorhub_reel record --script ideas/agent-hub-reel/examples/reel.script.state.example.json \
  --state-registry ideas/agent-hub-reel/examples/state_registry_example.py --task-id T-0106 --base-sha UNKNOWN \
  --role AUTHOR --agent AG-MAIN --out <empty dir outside the repo>
```

## Tests

```
python3 -m unittest discover -s ideas/agent-hub-reel/tests -v
```

Groups `G01`-`G16` map one-to-one to the 16 required groups in the task file. Extra
classes cover the reject-code list, network detection on the `state` adapter, roles,
tree pins, reel-root formula, preview identity, the `ui_state` stub, the `cli` adapter
end to end on a temp git snapshot, environment scrubbing and normalize rules.

## Choices where the spec left room (also listed in the task Result)

1. **Script is an object, not a bare list.** `{"schema", "script_id", "adapter",
   "declares_guard", "steps": [...]}`. `script_id`, `adapter` and `declares_guard` must be
   inside the pinned bytes so they cannot change after pinning.
2. **Reel root separators.** `r_i = sha256(r_{i-1} || step_id || 0x00 || expect || 0x00 ||
   obs)` with raw 32-byte digests. The NUL bytes keep the concatenation unambiguous.
3. **`runner.network_check`** (`AUDIT_HOOK` | `UNMEASURED`) is an added manifest field.
   The `state` adapter arms a `sys.addaudithook` hook for socket connect / DNS / bind /
   sendto while the function runs (in-process only). The `cli` adapter scrubs the
   environment (no proxy variables, no tokens) but does **not** detect a child process
   opening a socket: `network_check: UNMEASURED`.
4. **`clean_tree`** is true only if the porcelain output is empty both before and after the
   steps and HEAD did not move; `porcelain_sha256` is the hash of the "before" output.
5. **cli outcomes.** Exit `0` is `OK`; exit `n` equal to an `EXIT:n` expectation is `EXIT:n`;
   otherwise exit `2` or `10` (the loop's bad-input / rejected codes) is `REFUSED`; anything
   else is `EXIT:n`. A step whose outcome does not meet its `expect` counts as
   `REEL_STEP_DIVERGED` (even when both runs agree).
6. **Roles.** An author manifest must carry `role: AUTHOR` and the reproducer `REPRODUCER`,
   else `REEL_ORDER`. Same agent name **or** same signing key is `REEL_SELF_REPRODUCED`.
7. **`pins`** = `{head_sha, script_sha256, declares_guard?, tree_sha?, trusted_key_ids?}`.
   A missing or non-boolean `declares_guard` is treated as `true` (fail closed).
8. **Ledger `con_word` field.** `CON_WORD` lines carry one extra object
   `con_word = {action, quote, ts, message_id}` (only on `CON_WORD` lines). Monotonic key
   for `CON_WORD` is `(head, CON_WORD, action)`. A reused `message_id` anywhere is
   `APPROVAL_REUSE`. `CON_WORD` must be `PASS`; `TRIPWIRE` must be `FAIL` with a
   reason; any `FAIL` needs a `reason_code`.
9. **Invalid ledger.** `merge_eligible` returns `(False, <all required items>,
   ["LEDGER_INVALID:<code>"])`.
10. **Committed ledger anchor.** A prefix of a valid hash chain is itself a
    valid chain, so a cut at a line boundary is invisible without an external
    anchor. `merge_eligible` and `ledger-check` therefore require
    `expected_tip` or `expected_len` and fail closed with `LEDGER_ANCHOR_REQUIRED`
    if neither is given, or `LEDGER_TRUNCATED` if it does not match. The
    anchor must be a committed value, not a hash of the bytes under check.
    `parse_ledger` still accepts an unanchored prefix so `ledger-append` can
    build the next line.
11. **Reproduce before the verdict.** `parse_ledger` rejects a `REVIEW_VERDICT`
    line unless a `REEL_REPRODUCED` line for that head already appears
    (`LEDGER_REPRODUCE_ORDER`). `merge_eligible` recomputes
    `reproduces(author, reproducer, pins)` and requires a match before it
    trusts `REVIEW_VERDICT` when `REEL_REPRODUCED` is `PASS`. Missing
    manifests/pins or a failed compare is `REEL_REPRODUCE_UNCONFIRMED` and
    the verdict is ignored. Signed `NA` on the reel items skips the
    recompute. The procedural "reviewer did not open the author's manifest
    first" part is not cryptographic.

## Honest limits

* **Anchor independence.** The required `expected_tip` / `expected_len` only
  detects truncation when it is a committed value, not when it is computed from
  the file under check. `ledger-check` always reports `truncation_check: CHECKED`
  after a successful anchored parse.
* **Signatures** show only which key signed. Which keys are trusted is the caller's choice
  (`trusted_key_ids`); this task adds no trust-root pin.
* **Secret-shape scan** is best-effort (common token / key / password shapes).
* **"Before reading"** (the reviewer did not open the author's manifest first) stays
  procedural, not cryptographic. Ledger order and the `reproduces()` recompute
  in `merge_eligible` are enforced; that procedural part is not.
* **Cross-host reproduction** (Windows vs Linux) is UNMEASURED: tests ran on one Linux box.
* **Tier 2 tolerance** is UNMEASURED; it stays `0` until a two-host calibration exists.
* **`network_check`** for the `cli` adapter is UNMEASURED (no child-process socket detection).
* **Windows junction refusal** is present in code and UNMEASURED (not run on Windows).

Wording: scope-limited / scope-limited only. A reel is a record that a scripted run reproduced at
one exact head, nothing more.
