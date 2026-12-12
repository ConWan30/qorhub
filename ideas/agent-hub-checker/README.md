# QorHub Offline Replay Checker (`qorhub-replay`)

Standalone, networkless offline replay checker built under `T-0068` per:
- [ideas/2026-11-29-agent-hub-replay-checker-design.md](../2026-11-29-agent-hub-replay-checker-design.md) (`v1.1` + `v1.2 §19`)
- Bundled schema copy: `qorhub_replay/schemas/v0.4.json` (copied from `ideas/agent-hub-v0.4/schema.json`)

This package has **zero** wiring into `qor-loop` operations (`ops/`, hooks, contracts, or other code).

## Dependencies

- Python 3 standard library
- `cryptography` (Apache-2.0 OR BSD-3-Clause; already present on MyTurn, zero new installs)
- Pure-Python Ed25519 (`tests/stdlib_ed25519.py`) is **test-only** per §19 Q7; runtime verification uses the mandatory F-06 pre-check followed by `cryptography`.

## CLI Flags (Q6)

Run from repository root with `PYTHONPATH=ideas/agent-hub-checker` (or working directory `ideas/agent-hub-checker`):

```sh
python -m qorhub_replay \
  --log path/to/log.jsonl \
  --trust-root-pin <64-hex-sha256> \
  [--high-water-head <seq>:<64-hex-sha256>] \
  [--mode v0.4-compat|v0.5-canonical] \
  [--optional-checks default|none] \
  [--allow-legacy-schema] \
  [--report-out -|report.jcs.json]
```

- `--mode v0.4-compat` (default): parses strict JSON lines and re-serializes to RFC 8785 JCS for hashing/signatures.
- `--mode v0.5-canonical`: uses the v0.4 schema (`§19 Q1`) and rejects any line whose raw bytes do not match its RFC 8785 JCS form (`REJECT NON_CANONICAL_LINE`).
- `--optional-checks none`: declares optional checks (git ancestry, fingerprinter recompute) inapplicable for fixture testing so a complete, clean log exits `0` (`ACCEPT`) instead of `11` (`PARTIAL`). Default is `default` (lists unbuilt checks in `checks_not_run`).
- `--allow-legacy-schema`: kept for CLI compatibility (§19 Q6); `v0.1`-`v0.3` logs are still rejected with `REJECT SCHEMA_BELOW_FLOOR` (§19 Q2).

## Exit Codes & Precedence (§3.3)

Precedence: `20 > 10 > 12 > 11 > 0`

| Code | Verdict | Meaning |
| --- | --- | --- |
| `0` | `ACCEPT` | Every task complete (`advance` present) with zero holds, and `checks_not_run` is empty |
| `11` | `PARTIAL` | Every task complete with zero holds, but `checks_not_run` is non-empty |
| `12` | `INCOMPLETE` | Intact log with zero holds, at least one task without terminal `advance` (§19 Q11) |
| `10` | `HOLD` | Log intact, at least one rule failure (`HOLD` / `ES256_UNCHECKED`) |
| `20` | `REJECT` | Log integrity failure at `first_bad_seq` or fork against high-water head |
| `2` | Usage error | Missing or malformed CLI flag / unreadable log path |
| `3` | `ERROR` | Unexpected internal error (callers treat like `REJECT`) |

## Pinned Resource Caps (ESTIMATED — §19 Q4)

All limits are pinned in `qorhub_replay/registry.py` and stamped into the JSON report under `limits` (`"status": "ESTIMATED"` — design choices, not measured on production logs):

- `max_line_bytes`: `1048576` (1 MiB) -> `REJECT LINE_TOO_LONG`
- `max_entries`: `1000000` (1,000,000) -> `REJECT ENTRIES_EXCEEDED`
- `max_json_depth`: `32` -> `REJECT DEPTH_EXCEEDED`
- `max_string_bytes`: `65536` (64 KiB) -> `REJECT STRING_TOO_LONG`
- `max_int_digits`: `16` (checked before `int()`), range `-(2^53-1)..(2^53-1)` -> `REJECT INTEGER_TOO_LONG`

## JSON Report Format (Q5)

Serialized as single-line RFC 8785 JCS UTF-8 JSON bytes (no timestamps, no host info):

- `checker`: `{name, version}`
- `rule_set_version`, `rule_registry_sha256`
- `mode`, `optional_checks`, `allow_legacy_schema_flag`
- `inputs_sha256`: `{log, trust_root_pin, high_water_head, git_objects, fingerprinter_bundle}`
- `limits`: pinned `ESTIMATED` caps
- `versions_seen`: `{schema, roles, blast, gate, fingerprinter}`
- `verdict`, `exit_code`
- `log_head`: `{seq, sha256}` or `null`
- `first_bad_seq`: integer or `null`
- `reject`: `{seq, code, field_path}` or `null` (`field_path` is an RFC 6901 JSON Pointer)
- `checks_not_run`: `[{check, reason}, ...]`
- `tasks`: `[{task_id, verdict, codes, epochs, last_seq, prefix_only}, ...]` (`ACCEPT`, `HOLD`, `INCOMPLETE`, or `PREFIX_UNVERIFIED`)
- `hold_details`: `[{task_id, seq, entry_type, rule_code, field_path}, ...]` (`field_path` is an RFC 6901 JSON Pointer; never includes body strings or sealed content)
- `webauthn_assertions`: `[{task_id, seq, alg, flags_be, flags_bs, sign_count}, ...]`

## v0.4 Prototype Mapping Table (Q3)

`qorhub_replay/registry.py` (`V04_PROTOTYPE_CODE_MAP`) maps v0.4 prototype expectations to checker outcomes:

- `False` (valid log, no optional checks): `PARTIAL` (exit `11`; `ACCEPT` exit `0` under `--optional-checks=none`)
- `TRUST_ROOT_NOT_PINNED`: `REJECT TRUST_ROOT_NOT_PINNED`
- `KEY_NOT_IN_TRUST_ROOT`: `REJECT KEY_NOT_IN_TRUST_ROOT` (upgraded from prototype HOLD per v1.1 §4 L3)
- `TS_NOT_MONOTONE`: `REJECT TS_NOT_MONOTONE` (upgraded from prototype HOLD per v1.1 §4 L3)
- `float`: `REJECT FLOAT_IN_RAW_JSON`
- `signature`: `REJECT BAD_SIGNATURE`
- `TRIPWIRE_HOLD`: `HOLD TRIPWIRE_HOLD` (plus `TRIPWIRE_HOLD_LOG_WIDE` when subsequent entries follow a log-wide tripwire)
- All other v0.4 HOLD codes: `HOLD <code>`

## What Was Left Unbuilt (Per §19 Decisions)

- **Git mode (Q8):** not built; reported as `GIT_ANCESTRY` in `checks_not_run`.
- **Fingerprinter re-run:** stub only (`FINGERPRINT_RECOMPUTE` in `checks_not_run`); zero parser dependencies.
- **ES256 (`alg: -7`) verification (Q9):** not built; emits `HOLD ES256_UNCHECKED` + `ES256_SIGNATURE` in `checks_not_run`.
- **Legacy `v0.1`-`v0.3` log replay (Q2):** rejected as `SCHEMA_BELOW_FLOOR`. Existing doc-side prototype regressions remain authoritative:
  - `python ideas/agent-hub-v0.1/check_examples.py check` (9/9)
  - `python ideas/agent-hub-v0.2/check_examples.py check` (16/16)
  - `python ideas/agent-hub-v0.3/check_examples.py check` (32/32)
  - `python ideas/agent-hub-v0.4/check_examples.py` (52/52)

## New Question (Q13) Discovered During Build

- **WebAuthn `credential_id` canonical base64url vs `v0.4/examples.jsonl`:** Design v1.1 §4 L2 states that `credential_id` (alongside `client_data_json`, `authenticator_data`, `signature`) must pass decode+re-encode canonical unpadded base64url. However, `ideas/agent-hub-v0.4/examples.jsonl` uses placeholder `credential_id: "EXAMPLE-CRED-1"`, which decodes cleanly but re-encodes to `"EXAMPLE-CRED-w"` due to non-zero trailing pad bits (`0101`). To satisfy both without altering the v0.4 examples, this checker enforces canonical base64url on all decoded binary fields in both modes, enforces it on `credential_id` in `v0.5-canonical` mode, and treats `credential_id` as an opaque `b64u`-regex string match in `v0.4-compat` mode.

## Tests

```sh
python -m unittest discover -s ideas/agent-hub-checker/tests -v
```
