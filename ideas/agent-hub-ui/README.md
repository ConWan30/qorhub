# QorHub Offline Log Verifier & UI (`agent-hub-ui` / `qorhub-ui`)

Offline `file://` QorHub log observatory (`index.html`, `app.js`, `verifier.js`) and headless Node CLI (`verify_cli.mjs`) implementing RFC 8785 strict JCS, Ed25519 signature verification, WebAuthn owner assertion checking, v0.4/v0.5 replay rules, v0.6 `contract_pin`/`hop` `INTERFACE` gates, and D3 conformance vectors.

## Headless CLI (`verify_cli.mjs`)

Run conformance vectors (`34/34` against `../agent-hub-contract/vectors/conformance.v0.sha256`):

```sh
node ideas/agent-hub-ui/verify_cli.mjs --run-vectors
```

Verify a signed JSONL log:

```sh
node ideas/agent-hub-ui/verify_cli.mjs --log <log.jsonl> --trust-root-pin <64-hex> [--mode v0.5-canonical|v0.4-compat] [--contracts <contracts.json>] [--expected-vectors-digest <64-hex>] [--vectors-pin <path>] [--json] [--digest-only]
```

### `--mode` Rule

Allowed `--mode` values are `v0.5-canonical` (default) and `v0.4-compat`. Any unknown `--mode` is refused with CLI error exit `2`.

### `--contracts` Rule (v0.6 `INTERFACE` Gate)

When verifying a `qorhub.log.v0.6` log with `hop` entries:

- **With `--contracts <contracts.json>`:** The JSON file MUST be a non-empty plain object mapping package identifiers to valid `qorhub.contract.v0` contract objects, and MUST cover every pinned package in `contract_pin.fields.contracts[]`. Unusable `--contracts` files (non-object, empty `{}`, malformed contract entry, or missing coverage for a pinned package) fail closed with `REJECT` (exit `20`, never `ACCEPT`).
- **Without `--contracts`:** `INTERFACE_HOP_VERDICT_MAP` and `INTERFACE_TREE_SHA` cannot run and are recorded in `checks_not_run`, so the verifier returns `PARTIAL` (exit `11`), never `ACCEPT` (exit `0`).

## CLI Exit Codes

| Exit Code | Verdict / Meaning | Description |
| --- | --- | --- |
| `0` | `ACCEPT` | All applicable checks ran and passed. |
| `1` | `VECTORS_MISMATCH` | `--run-vectors` vector mismatch, digest mismatch, or skipped/invalid `--pin`. |
| `2` | `CLI_ARGS_ERROR` / `IO_ERROR` | Unknown CLI flag, unknown `--mode`, missing argument, unreadable file, or invalid JSON in `--contracts`. |
| `10` | `HOLD` | Policy hold or non-`ACCEPT` v0.6 `hop` verdict (`HOP_NON_ACCEPT_*`). |
| `11` | `PARTIAL` | One or more required checks did not run (`checks_not_run` non-empty, e.g. `ES256_SIGNATURE`, or `INTERFACE_HOP_VERDICT_MAP` / `INTERFACE_TREE_SHA` without `--contracts`). |
| `12` | `INCOMPLETE` | Valid log prefix with incomplete task(s) (e.g., workflow without `advance`, or v0.6 `trust_root` + `contract_pin` with `0` hops). |
| `20` | `REJECT` | Cryptographic, canonicality, schema, trust-root pin, `INTERFACE_*` gate violation, or invalid `--contracts` map. |

## v0.6 Hop-Only `ACCEPT` Rule

When a task in a `qorhub.log.v0.6` log has no v0.4/v0.5 workflow entries (`hasWorkflow === false`), completeness is evaluated over its `hop` entries:

- `0` hops (`trust_root` + `contract_pin` only) produces `INCOMPLETE` (exit `12`), never `ACCEPT`.
- At least `1` hop is required, and **every** hop must carry `verdict === "ACCEPT"` (only `ACCEPT` counts as a pass; any `HOLD`, `REFUSE`, `REJECT`, `INCOMPLETE`, `PARTIAL`, or `ERROR` hop produces `HOLD` exit `10`).
- All `INTERFACE` checks (including `--contracts` `verdict_map` and `tree_sha` checks) must run and pass; otherwise the run produces `PARTIAL` (exit `11`) or `REJECT` (exit `20`).
- An `ACCEPT` verdict on a hop-only task means the hops that ran are internally consistent against the pinned contracts; it does not assert a full workflow `advance` or fixed multi-package pipeline.

## v0.6 `V04_ROLE_CLASSES` Role-Class Rule

- `contract_pin` (`seq == 1`) requires envelope `role === "BROKER"`.
- `hop` (`seq >= 2`) requires envelope `role` to be one of the eight `V04_ROLE_CLASSES` (`BROKER`, `GATE`, `RUNNER`, `MANAGER`, `TEST_AUTHOR`, `BUILDER`, `REVIEWER`, `ARBITER`) — `OWNER` is never permitted — and `(role, class, key_id)` must match both `trust_root.roles[]` and `contract_pin.fields.contracts[].roles[]` (`INTERFACE_ROLE_KEY_MISMATCH`, exit `20`).
- Custom v0.4 envelope role names that differ from their class (such as `BUILDER-B`) are refused on v0.6 `hop` entries unless mapped to a `V04_ROLE_CLASSES` class.

## Tests

```sh
python -W error -m unittest discover -s ideas/agent-hub-ui -p "test_*.py" -v
```
