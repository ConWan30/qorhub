# QorHub One-Task Shadow Loop (`qorhub-loop`)

Standalone, print-only shadow loop built under `T-0091`. It drives the merged v0.5 writer (`ideas/agent-hub-writer/`, `qorhub_write`) and offline replay checker (`ideas/agent-hub-checker/`, `qorhub_replay`) through one synthetic fixture task using the existing 18-entry `v0.4` example chain helpers (`ideas/agent-hub-v0.4/check_examples.py`) and `EXAMPLE-ONLY` test keys.

This package has **zero** wiring into `qor-loop` operations (`ops/`, live `tasks/` Status, real leases, contracts, or frozen code), no network access, and writes strictly inside the empty `--out` directory. Both the CLI and direct `qorhub_loop.run_scenario(scenario, out_dir)` API enforce the empty-directory invariant (creating missing directories and refusing with no writes — `exit 2` on CLI, `ValueError` in Python — when `out_dir` is a non-empty directory, non-directory, or dangling link).

## Dependencies

- Python 3 standard library
- `cryptography` (Apache-2.0 OR BSD-3-Clause, already installed; zero new installs)
- Sibling packages `qorhub_write` (`ideas/agent-hub-writer/`), `qorhub_replay` (`ideas/agent-hub-checker/`), and `qorhub_contract` (`ideas/agent-hub-contract/`), imported directly (not copied)

## CLI

Run from the repository root:

```sh
PYTHONPATH=ideas/agent-hub-loop:ideas/agent-hub-checker:ideas/agent-hub-writer:ideas/agent-hub-contract \
  python3 -m qorhub_loop --scenario <id> --out <empty-dir>

PYTHONPATH=ideas/agent-hub-loop:ideas/agent-hub-checker:ideas/agent-hub-writer:ideas/agent-hub-contract \
  python3 -m qorhub_loop --log <path-to-log.jsonl> [--trust-root-pin <64-hex>] [--commit-head <40-hex>] [--out <empty-dir>]
```

On Windows PowerShell use `;` in `PYTHONPATH`:

```powershell
$env:PYTHONPATH = "ideas/agent-hub-loop;ideas/agent-hub-checker;ideas/agent-hub-writer;ideas/agent-hub-contract"
python -m qorhub_loop --scenario happy --out <empty-dir>
python -m qorhub_loop --log <path-to-log.jsonl> --out <empty-dir>
```

## Scenarios

| id | Description | Expected outcome |
| --- | --- | --- |
| `happy` | Full 18-entry v0.5 task through `advance` | CLI `0`; `steps.jsonl` has `12` (`INCOMPLETE`) after each pre-`advance` entry and `0` (`ACCEPT`) after `advance` |
| `prefix` | Claim + `build_commit`, stop cleanly | CLI `0`; checker `12` (`INCOMPLETE`), no `advance` |
| `no-approval` | Attempt `advance` without valid MERGE approval | CLI `0`; writer refuses (`writer_refused=true`); checker never `0` |
| `wrong-commit-approval` | Approval bound to base run instead of BUILD run | CLI `0`; writer refuses (`writer_refused=true`); checker never `0` |
| `self-review` | Reviewer violates `reviewer_rule` (`VENDOR_A == SPEC-A`) | CLI `0`; writer refuses (`writer_refused=true`); checker never `0` |
| `stale-lease` | `build_commit` with `ts_ms > expires_at_ms` | CLI `0`; writer refuses (`writer_refused=true`); checker never `0` |
| `tripwire-advance` | Log-wide `tripwire`, then attempted `advance` | CLI `0`; checker `10` (`HOLD`), writer refuses `advance` |
| `gate-hold-advance` | `gate_decision` with `decision=HOLD`, then attempted `approval` | CLI `0`; writer refuses (`writer_refused=true`); checker never `0` |

## Artifacts Written Inside `--out`

For `--scenario`:
- `log.jsonl` (canonical v0.5 JSONL log written up to completion or fail-closed refusal)
- `summary.json` (`scenario`, `checker_exit`, `checker_verdict`, `writer_refused`, `log_relpath`, etc.)
- `steps.jsonl` (`happy` scenario only: one line per appended entry with `seq`, `entry_type`, `checker_exit`, `checker_verdict`)

For `--log` (prints the canonical `qorhub.hop.v0` JSON record to stdout; writes inside `--out` when provided):
- `hop.json` (canonical RFC 8785 JCS `qorhub.hop.v0` hop body citing the input log's real `input_head` `<seq>:<sha256>`)
- `report.json` (canonical RFC 8785 JCS replay report whose SHA-256 equals `hop.output_digest`)
- `summary.json` (`mode`, `checker_exit`, `checker_verdict`, `input_head`, `commit_head`, `output_digest`, `hop`, etc.)

## Tests & Repro

```sh
python -m unittest discover -s ideas/agent-hub-loop/tests -v
```

Repro verification (`ideas/agent-hub/reviews/t0091-repro/run.py`):

```sh
PYTHONPATH=ideas/agent-hub-loop:ideas/agent-hub-checker:ideas/agent-hub-writer \
  python ideas/agent-hub/reviews/t0091-repro/run.py --root .
```
