# `ideas/agent-hub-runner` — Dry-Run Local Hub Runner (`executes: false`)

Standalone, read-only local CLI (`python -m qorhub_runner`) that inspects either a `qor-loop` checkout (`tasks/T-*.md`, `ops/evidence/*/{ledger.jsonl,ANCHOR}`, and optionally read-only `gh pr list`) or a QorHub JSONL log file (`--log`, supporting `qorhub.log.v0.4`, `qorhub.log.v0.5`, and `qorhub.log.v0.6`) and reports tasks, log heads, and recommended next hops with `executes: false`.

- **Zero mutations:** Never edits files, never commits, never pushes, never marks PRs ready, never merges, never enables a background routine or trigger.
- **Pure Python stdlib + `qorhub_contract`:** Zero external dependencies.
- **Canonical output & fail-closed logs (`jcs-strict-v1`):** `--json` output is serialized as canonical RFC 8785 JCS UTF-8 bytes; malformed or non-canonical logs fail closed with exit code `20` (`REJECT`).

## Usage

```bash
# Human-readable dry-run repo scan (includes read-only `gh pr list`)
PYTHONPATH=ideas/agent-hub-runner:ideas/agent-hub-contract python -m qorhub_runner scan --repo .

# Pure offline JSON repo scan (no `gh`, no network)
PYTHONPATH=ideas/agent-hub-runner:ideas/agent-hub-contract python -m qorhub_runner scan --repo . --no-gh --json

# Offline JSON hub-log scan (v0.4 / v0.5 / v0.6)
PYTHONPATH=ideas/agent-hub-runner:ideas/agent-hub-contract python -m qorhub_runner scan --log path/to/log.jsonl --json
```

## Exit Codes (`verdict_map`)

| Exit code | Verdict | Meaning |
| --- | --- | --- |
| `0` | `ACCEPT` | Scan succeeded (`executes: false`). |
| `20` | `REJECT` | Malformed, non-canonical, or spine-broken hub log (fail closed). |
| `2` | `ERROR` | CLI usage error, I/O error, or internal failure. |

## Tests & Contract Validation

```bash
PYTHONPATH=ideas/agent-hub-runner:ideas/agent-hub-contract python -m unittest discover -s ideas/agent-hub-runner/tests -t ideas/agent-hub-runner/tests -v
PYTHONPATH=ideas/agent-hub-contract python -m qorhub_contract validate ideas/agent-hub-runner/contract.json --check-tree --check-vectors
```
