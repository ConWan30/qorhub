# agent-hub-advance: auto-advance state machine (T-0107, DRAFT)

Status: **draft PR only.** A pure, offline, deterministic library plus a CLI that prints and
exits. It does **not** start, schedule, install or wire any routine, watcher, cron job, webhook,
GitHub Action or other trigger, and nothing here runs on its own. Enabling anything that would
run this engine needs Con's separate OK.

Design: [`ideas/agent-hub/AUTO-ADVANCE-AND-EVIDENCE-REELS.md`](../agent-hub/AUTO-ADVANCE-AND-EVIDENCE-REELS.md)
sections 2 and 3. Build contract: [`tasks/T-0107-auto-advance-state-machine.md`](../../tasks/T-0107-auto-advance-state-machine.md).
Reuses the merged [`ideas/agent-hub-reel/`](../agent-hub-reel/) (T-0106, PR #21 at `b5b89d6`):
`parse_ledger`, `merge_eligible` (with its committed-anchor and reel-recompute gap fixes),
`reproduces` (through `merge_eligible`), and the `--out` guard. Nothing there is changed or copied.

## What it does

`next_hop(snapshot) -> HOP | WAIT(owner, prompt) | HARD_STOP(gate) | ESCALATE(reason)`

* **Snapshot** (`qorhub.advance.snapshot.v0`, immutable): pipeline position (`state`,
  `entered_at_ms`, task ids, `reviewed_head`, pinned `script_sha256`), task `Status:` / `For:`
  lines, the PR part (number, draft flag, head, base, merged), refs, ledger bytes plus a
  committed anchor (`expected_len` or `expected_tip`), reel manifests and pins, review-verdict
  facts, fix facts, consumed `CON_WORD` message ids, `now_ms`, `round_n`, `hops_taken`.
  `snapshot_from_files(repo_root, pr_state_json, ...)` reads `tasks/*.md` with a strict
  `Status:` parser; `pr_from_gh_json(text)` turns a `gh pr view --json
  number,isDraft,headRefOid,baseRefOid,state` string (passed in by the caller) into the PR part.
  The engine never calls `gh`, `git`, a process or the network.
* **Table** (`table.py`): rows `(row_id, from_state, owner, precondition_id, effect_id,
  to_state, gated)`, tried in order. If no row fires the answer is `WAIT` for the owner of the
  current state (Con-owned states give `HARD_STOP` / `ESCALATE`).
* **Owners:** AG-MAIN / AG-SCOUT turns come out as `WAIT` with the exact prompt
  `check the loop` + `Open the <AG-MAIN|AG-SCOUT> window.`. QorVolution's non-gated hops come
  out as a `HOP` naming the effect (`RUN_SANITY`, `RENDER_REVIEW_TASK`, `RENDER_FIX_TASK`,
  `WRITE_LEDGER_ITEM`, `REPORT_ELIGIBLE`, `BOOKKEEPING`, plus `RECORD_TRANSITION`, see below).
  Every result says `executes: false`: the engine names work, it does none.
* **Gates** (`gates.py`): `MERGE` (includes `gh pr ready`), `DEPLOY`, `SPEND`, `INSTALL`,
  `DELETE`, `GO_LIVE`, `POSTING`, `TUNNEL_CHANGE`, `KEY_ROTATION`, `FROZEN_OR_SCHEMA_CHANGE`,
  `CLOUD_AGENT`, `COLAB_PURCHASE`. `AWAITING_CON -> MERGED` fires only with a ledger
  `CON_WORD` whose action is `MERGE` and whose head is the current PR head, whose message id was
  not consumed before, while `merge_eligible` is still true. Text anywhere else ("Con agreed",
  "approved" in a Result, task file or commit message) is never read as a word.
* **Budget** (`policy.py`, `budget.py`): `FIX_ROUNDS_MAX = 2`, `HOP_CAP = 12`,
  `STALE_AFTER_MS = 24 h` are **PROPOSED** values for Con to tune, not measurements. They are
  read at call time. Before any path names `RENDER_FIX_TASK` (including a caller-set
  `SANITY_FAIL` with an empty or short ledger), the engine re-checks the fix budget and
  returns `ESCALATE(BUDGET)` when none is left. No-progress tripwire triggers: `SAME_TREE`,
  `NOTES_NOT_SHRINKING`, `FORCE_PUSH`; `fp = sha256(tree_sha | sorted blocking-note ids)`
  is reported.
* **Render** (`render.py`, `templates/`): REVIEW, RECHECK, FIX task text with the exact head,
  branch, PR link (plain text), pinned `script_sha256`, the reproduce-before-read rule, a
  `Con's words` line (quoted from a ledger `CON_WORD` at this head, or `none`) and
  `Status: OPEN`. Rendering only works when `next_hop` names that exact render hop.

## CLI

```
PYTHONPATH=ideas/agent-hub-advance python3 -m qorhub_advance next --snapshot <file>
PYTHONPATH=ideas/agent-hub-advance python3 -m qorhub_advance table
PYTHONPATH=ideas/agent-hub-advance python3 -m qorhub_advance check-table
PYTHONPATH=ideas/agent-hub-advance python3 -m qorhub_advance render --snapshot <file> --kind REVIEW|RECHECK|FIX \
    --task-id T-NNNN [--tasks-dir tasks] --out <empty dir>
```

Exit codes: `0` ok, `2` bad input, `10` for `HARD_STOP` / `ESCALATE` (and a failed `check-table`).
`render` writes one file into an empty `--out` (symlinks and junctions refused, dangling or not)
and prints `ALREADY_PRESENT` with no write when `--tasks-dir` already holds that file or any
task carrying the same idempotency key.

## Tests

```
python3 -m unittest discover -s ideas/agent-hub-advance/tests -v
```

Classes `G01`-`G16` map one-to-one to the 16 required groups in the task file.

## Choices where the spec left room (also in the task Result)

1. **Pipeline position is in the snapshot.** `pipeline.state` and `pipeline.entered_at_ms` are
   caller-kept values (like `round_n` / `hops_taken`); the engine has no memory between calls.
2. **`RECORD_TRANSITION` effect.** When an AG-owned row's precondition is already visible
   (for example the task `Status:` moved to the claimed state), the engine returns a QorVolution
   `HOP` with `observed_owner: AG-MAIN|AG-SCOUT` and the note that the engine did not run it.
3. **Self-loop rows** name work inside one state: `RUN_SANITY` in `DRAFT_UP`,
   `WRITE_LEDGER_ITEM` in `REVIEW_DONE`.
4. **`round_n` increments when a FIX task is rendered** (`round_n_after`), per the task file;
   the design doc said "until the fix lands".
5. **Status parser.** Exactly one line starting `Status:`, matching `Status: <OPEN|WAITING|
   CLAIMED|DONE|BLOCKED>` optionally followed by one parenthetical, e.g.
   `Status: DONE (QorEng, 2026-12-03 10:56 CST)`. Anything else is `UNPARSEABLE`; it escalates
   only when the task is one of the pipeline's tasks.
6. **Pin convention.** A task pins its reel script with a line `Reel script_sha256: <64 hex>`
   (backticks optional). No existing task uses one yet; the snapshot may also carry it directly.
7. **`ESCALATED` rows** (`13f`, `13c`) are gated, owned by CON, with a precondition that is never
   true inside the engine: Con's decision after an escalation is applied by QorVolution outside
   the engine (no gated action in the closed list names it).
8. **Ledger use.** Ledger-reading states need a committed anchor (the merged T-0106 rule);
   without one the result is `ESCALATE(LEDGER_ANCHOR_REQUIRED)` (or `HARD_STOP` at the gate).
   A `TRIPWIRE` line for the head is `ESCALATE(TRIPWIRE)`. A `FAIL` item at review time goes
   to a fix round. `merge_eligible` is called with the snapshot's manifests and pins, so a PASS
   `REEL_REPRODUCED` is recomputed with `reproduces()`.
9. **`APPROVAL_REUSE`**: a word whose message id is in `consumed_con_word_ids`, or a ledger the
   merged code refuses with `APPROVAL_REUSE`. Both give `HARD_STOP(MERGE)` with that reason.
10. **Opened line** in rendered tasks is written in UTC from `now_ms` so bytes do not depend on
    the machine's time zone.

## Honest limits

* Today a `CON_WORD` is signed by QorVolution's key as a relay of Con's typed message, not by
  a key Con holds. Wiring a Con-held credential is a separate step that needs his OK.
* The engine trusts the facts the caller puts in the snapshot (review verdict facts, fix file
  sets, fast-forward flag, merge commit). Gathering them (via `git`, `gh`) is outside this
  package and is not built here.
* Whether Antigravity can be started from a command line is UNKNOWN. The four AG-owned hops
  still need Con to type `check the loop`.
* Cross-host determinism (Windows vs Linux) is UNMEASURED; the TZ/LANG test ran on one Linux box.

Wording: scope-limited / scope-limited only.
