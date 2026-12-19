# Cursor hook spec — witness receipt collector

Scope: spec only. No installs, no changes to any local agent configuration. Cursor's agent hooks surface is newer and version-gated; treat event names as pinned to the release that documented them.

## Where the hook runs

Cursor agent hooks (`hooks.json`, user- or project-level) expose lifecycle events including `beforeShellExecution` and `afterShellExecution`. The collector registers on **`afterShellExecution`**: at that point the command has run and the event payload carries the command text, the result, and the working directory.

`beforeShellExecution` runs before execution and can return a decision; it cannot produce a receipt (no exit code, no post-run diff). It is used only for the optional block-mode gate in section 4.

## What the hook receives and collects

From the `afterShellExecution` payload:

- `command` — recorded as `argv` via a shell wrapper `["<shell>","-c", <command>]` (the platform shell Cursor reports), the same honest-string approach as the Claude Code spec.
- `result`/`exit_code` — as provided by the event. If the running Cursor version renames or drops the field, the collector sends nothing rather than guessing → `UNCONFIRMED`.
- `cwd` — the event's working directory.
- repo state — `HEAD`, tree digest, and the test-path diff computed by the collector from the actual repository, exactly as in the Claude Code spec.
- `started_ms`/`finished_ms` — collector-side bounds of the collection window (the event payload's own timing fields are used when present and sane, documented as harness-reported).

## What it sends / records

One `qor-witness-request/v0` per shell execution. Receipts and `.report.json` files land in the receipts dir, statuses per the design spec (`RECORDED` / `UNCONFIRMED` / `FAILED`).

## Fail-closed behavior

| Witness condition | Collector action | Reported |
|---|---|---|
| absent / unreachable / timeout | write report, non-zero hook exit so the error surfaces in the agent's context | `UNCONFIRMED` |
| refusal or bad receipt | write report, non-zero hook exit | `FAILED` + reason |
| receipt valid | write receipt + report, exit 0 | `RECORDED` |
| block mode + witness absent at `beforeShellExecution` | return the deny decision; command never runs | `UNCONFIRMED` (command absent by construction) |

Notes and limits:

- Same structural limit as the other collectors: `afterShellExecution` cannot un-run a command. The gate is the consumer — a step with no `RECORDED` report is unwitnessed. Block mode narrows the gap by checking witness liveness before each command; it adds a liveness probe, not a receipt.
- Hook event names and payload fields are a moving surface while the feature matures; the collector must treat an unexpected payload shape as a witness-unavailable path (`UNCONFIRMED`), not improvise field names.
- The collector is fixed operator-installed code in `hooks.json`, not model content.
