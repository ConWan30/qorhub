# Codex CLI hook spec — witness receipt collector

Scope: spec only. No installs, no changes to any local agent configuration.

## Where the hook runs — honest position

Codex CLI (the `codex` binary, open-source Rust agent) exposes, as of this spec date:

- `notify` — a program invoked once per agent **turn completion**, receiving the turn's JSON payload as its last argument. It is a notification surface, not a per-command hook.
- `sandbox` / `approval_policy` / `exec` controls — they gate whether commands run, not whether they get recorded.
- `codex exec` — non-interactive batch entry point.

**There is no stable per-shell-command user hook today.** This spec therefore defines two layers:

1. **Preferred (when upstream lands a hook surface):** a per-command collector identical in spirit to the Claude Code spec — observe each exec tool call after it completes, gather `argv`/`exit_code`/repo state, send one `qor-witness-request/v0` per command. Any `PostToolUse`-equivalent upstream ships slots in here unchanged.
2. **Current workable coverage:** witness at the **invocation boundary** — a wrapper around `codex exec` (and optionally interactive `codex`) that records the *whole session as one command* per receipt.

## Invocation-boundary collector (works today)

An operator-installed wrapper (`codex-witness`, or a shell alias) does:

1. Before exec: snapshot `repo.head`, `repo.tree`, and the test-path diff state; record `started_ms`.
2. Run `codex`/`codex exec` with the original argv, inheriting the sandbox/approval settings unchanged. The wrapper alters nothing about what runs — it only observes.
3. After exit: record `finished_ms`, `exit_code` (the wrapper sees the real exit status directly — no harness parsing needed), re-read `repo.head`/`tree` (a command may commit), and compute the test-path diff against the pre-run snapshot.
4. Send one `qor-witness-request/v0` with `argv` = the literal `codex …` invocation. Granularity: **one receipt per `codex exec` call**, covering all internal commands as a group.

`notify` may additionally trigger the same collection at each turn boundary for finer granularity in interactive sessions — each turn completion produces one receipt over the diff-so-far. This is optional: turn events do not carry per-command exit codes, so turn receipts record the wrapper-level truth they can see (diff + head + a synthetic argv like `["codex","turn-complete"]`).

## What it sends / records

Identical to the Claude Code spec: one request object per witnessed unit, `RECORDED`/`UNCONFIRMED`/`FAILED` reports in the receipts dir.

## Fail-closed behavior

| Witness condition | Wrapper action | Reported |
|---|---|---|
| absent / unreachable / timeout | write report; if operator configured `--require-witness`, exit non-zero without running codex (pre-run check) | `UNCONFIRMED` |
| refusal or bad receipt | write report, surface stderr; codex exit code passed through unchanged | `FAILED` + reason |
| receipt valid | write receipt + report; codex exit code passed through | `RECORDED` |

Notes and limits:

- Invocation-boundary witnessing is coarse: a receipt covers everything the agent did between snapshots, not each command. That is recorded honestly — `command.argv` names the `codex` invocation, and `diff` binds the net test-path change.
- A pre-run liveness probe (request → response or a `ping` message) lets "require-witness" mode fail before the agent runs at all — true fail-closed rather than post-hoc.
- Interactive TUI sessions share the same wrapper path. Internal commands inside a TUI session are individually `UNCONFIRMED` until upstream ships a per-command hook; the session-level receipt still binds the net diff.
- The wrapper is operator-installed and fixed — the model can ask `codex` to run commands, but the wrapper around `codex` is not model content.
