# Claude Code hook spec — witness receipt collector

Scope: spec only. No installs, no changes to any local agent configuration. Claude Code version drift is called out where it matters.

## Where the hook runs

`PostToolUse` on the `Bash` tool, registered in settings `hooks.PostToolUse` with `matcher: "Bash"`. The collector is a fixed script installed by the operator (for example `~/.claude/hooks/qor-witness-collect.sh`); it is harness-level code, not model content.

`PreToolUse` is **not** used for witnessing — the command has not run yet, so there is no exit code or resulting diff to record. A `PreToolUse` hook may still enforce a hard gate (see section 4, "block" mode) but it cannot produce a receipt.

## What the hook receives and collects

Claude Code pipes one JSON object on stdin: `session_id`, `transcript_path`, `cwd`, `tool_name`, `tool_input`, `tool_response`. From it the collector takes:

- `argv` — `tool_input.command` is a shell string, not an argv. The collector records `["bash","-lc", <command string>]` (or `["bash","-c", …]` per the harness convention) so the recorded value is the exact text executed, not a re-split guess.
- `cwd` — `cwd` as reported by the harness.
- `exit_code` — the harness-reported tool result: `0` on a reported success, the reported code on a reported failure, `130` when `tool_response.interrupted` is true. If a harness version stops exposing a usable result, the collector sends nothing — it never invents a value.
- `started_ms` / `finished_ms` — the collector's own clock around the request; it cannot recover the true command start time, so the recorded window covers collection, documented as such.
- `repo.head` / `repo.tree` / `diff` — computed by the collector from the actual repository at collection time: `git -C <cwd> rev-parse HEAD`, the tree digest per the chosen algorithm, and `git -C <cwd> diff <paths>` (plus `diff --cached`/`--stat` inputs) limited to the configured test paths. A dirty or moved repository is recorded as found — the collector reports state, it does not decide what the state should have been.

## What it sends

One `qor-witness-request/v0` object (design spec section 7) to the witness endpoint configured for the repo (default `~/.qor-witness/witness.sock` or the platform pipe name), with a fixed small timeout (default 2000 ms) and the 64 KiB request cap.

## What it records

- `RECORDED` — witness returned a schema-clean `qor-witness/v0` receipt whose signature checks against the pinned public key. The collector writes the receipt to the receipts dir and a `.report.json` sibling.
- `UNCONFIRMED` — socket/pipe missing, connect refused, timeout, or unreadable response with no receipt. The collector writes only the report object (`status: UNCONFIRMED`, no `receipt_sha256`). The command already ran; the hook's stderr informs the agent that the step is unwitnessed.
- `FAILED` — witness refusal (`qor-witness-error/v0`), or a receipt that fails schema/signature/key-pin checks. Report written with `reason` set to the error code (`REFUSED`, `BAD_SIGNATURE`, `SCHEMA_ERROR`, `RATE_LIMITED`, `INTERNAL`).

## Fail-closed behavior

| Witness condition | Collector action | Reported |
|---|---|---|
| absent / unreachable / timeout | write report, exit 2 (stderr to the agent) | `UNCONFIRMED` |
| explicit refusal or error object | write report, exit 2 | `FAILED` + reason |
| receipt fails checks | write report, exit 2 | `FAILED` + reason |
| receipt valid | write receipt + report, exit 0 | `RECORDED` |

Notes and limits:

- `PostToolUse` cannot un-run a command. Exit code 2 surfaces the failure to the agent and — in "block" mode the operator configures — the consuming loop refuses to count the step. The receipt contract is the gate: a step without a `RECORDED` report is not witnessed, full stop.
- The collector never writes a receipt file itself — every byte carrying `sig` comes verbatim from the witness. If it did otherwise, the report could not honestly say `RECORDED`.
- `tool_input.command` is the only source for argv; a command assembled to look different in the transcript than in the shell would be recorded as the shell received it. That is a collector honesty limit, not a receipt defect (design spec section 4).
