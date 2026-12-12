# EXAMPLE-ONLY Fixtures (`ideas/agent-hub-ui/fixtures/`)

- **Status:** Synthetic `EXAMPLE-ONLY` fixtures regenerated from `ideas/agent-hub-loop/` on `main` using the repository's `EXAMPLE-ONLY` test keys (zero live keys, zero live logs).
- **Generator commit (`main`):** `0a1249e29c36e6402c8ec146b7b00f5cc50b1724` (`ideas/agent-hub-loop` tree `c13ae99f416ec5da2247fe337022716482f2e581`).
- **Command:** `python -m qorhub_loop --scenario <id> --out <empty-dir>` for all 8 `T-0091` scenarios.
- **Line endings:** `.gitattributes` pins `*.jsonl`, `*.json`, `*.md`, `*.html`, `*.css`, `*.js` to LF (`text eol=lf`). Committed blobs are LF-only; if a Windows working tree that switched branches over an older checkout still holds CRLF in unchanged `.jsonl` files, refresh the working tree with `git add --renormalize ideas/agent-hub-ui` and/or `git checkout -- ideas/agent-hub-ui/fixtures` (no repo-wide `core.autocrlf` change required).
- **Verification:** All 8 `log.jsonl` files + all 18 `happy/steps.jsonl` prefixes match `qorhub_replay.check_log_bytes(..., mode="v0.5-canonical", optional_checks="none")` with 0 mismatches, and match `ideas/agent-hub-ui/fixtures.js` 100%.

| Scenario | Entries | Verdict (Exit) | Writer Refused | Refusal Reason |
| --- | ---: | --- | --- | --- |
| `happy` | 18 | `ACCEPT` (`0`) | `False` | `none` |
| `prefix` | 6 | `INCOMPLETE` (`12`) | `False` | `none` |
| `no-approval` | 16 | `INCOMPLETE` (`12`) | `True` | `candidate introduces disallowed HOLD` |
| `wrong-commit-approval` | 16 | `INCOMPLETE` (`12`) | `True` | `candidate introduces disallowed HOLD` |
| `self-review` | 10 | `INCOMPLETE` (`12`) | `True` | `candidate introduces disallowed HOLD` |
| `stale-lease` | 5 | `INCOMPLETE` (`12`) | `True` | `candidate introduces disallowed HOLD` |
| `tripwire-advance` | 18 | `HOLD` (`10`) | `True` | `candidate introduces disallowed HOLD` |
| `gate-hold-advance` | 16 | `INCOMPLETE` (`12`) | `True` | `candidate introduces disallowed HOLD` |
