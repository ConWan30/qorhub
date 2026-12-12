# QorHub Log Format v0.6 Specification (`qorhub.log.v0.6`)

Status: Normative contract core specification for Wave A Unit U0 (Design D1 + D3 conformance vectors).
Builds on: [v0.5](../2026-11-29-agent-hub-v0.5-log-format.md) and [v0.4](../2026-11-29-agent-hub-v0.4-log-format.md).

## 1. Compatibility and Version Rules

1. **v0.5 and v0.4 preservation:** Existing `qorhub.log.v0.4` and `qorhub.log.v0.5` logs continue to replay with unchanged semantics. The `INTERFACE` gate defined in this specification applies only to `qorhub.log.v0.6` logs.
2. **Version marker:** Every line in a v0.6 log MUST set `"schema_version": "qorhub.log.v0.6"`. Mixed `schema_version` values within one log remain rejected (`SCHEMA_VERSION_MIXED`).
3. **Canonical-only lines (`jcs-strict-v1`):** Every JSON Lines byte string (without the trailing `0x0A` LF byte) MUST equal `jcs_bytes(parsed)`. CR (`0x0D`), UTF-8 BOM, floats, exponents, `-0`, `NaN`, `Infinity`, duplicate keys, and integers outside `+/-(2^53 - 1)` are rejected.
4. **Signature domain:** `"qorhub.log.v0.6" || 0x00 || jcs_bytes(entry_without_sig)`.
5. **Key identifier format (`ed25519:<64-hex>`):** Every `key_id` in envelopes, `trust_root.roles[]`, and `contract_pin` role tables MUST match `^ed25519:[0-9a-f]{64}$`.

---

## 2. Package Contract (`qorhub.contract.v0`)

Each participating QorHub package ships a canonical `contract.json` at its package root conforming to `schemas/contract.v0.json`:

| Field | Type | Rule |
| --- | --- | --- |
| `schema` | string | Constant `"qorhub.contract.v0"` |
| `package` | string | Lowercase package identifier (`^[a-z0-9][a-z0-9._-]{0,63}$`) |
| `tree_sha` | string | 40-hex Git tree SHA-1 of the package folder with `exclude=("contract.json",)` |
| `consumes` | string[] | Distinct schema identifiers consumed by this package |
| `emits` | string[] | Distinct schema identifiers emitted by this package |
| `byte_rule` | string | Constant `"jcs-strict-v1"` |
| `key_id_format` | string | Constant `"ed25519:<64-hex>"` |
| `verdict_map` | object | Non-empty map of canonical integer exit-code strings (e.g. `"0"`, `"10"`, `"20"`) to `ACCEPT`, `HOLD`, `REFUSE`, `REJECT`, `INCOMPLETE`, `PARTIAL`, or `ERROR` |
| `env_needs` | string[] | Distinct lowercase environment preconditions (e.g. `"clean_tree"`) |
| `vectors_digest` | string | 64-hex SHA-256 of canonical `qorhub.vectors.result.v0` output on `vectors/conformance.v0.json` |

### Pass Rule (`ACCEPT` Only)

**Only `ACCEPT` counts as a pass.** Every other enum value (`HOLD`, `REFUSE`, `REJECT`, `INCOMPLETE`, `PARTIAL`, `ERROR`) and any missing, `null`, or unmapped verdict or exit code is NOT a pass (`is_pass_verdict` and `is_pass_exit_code` return `False`).

### Why `contract.json` Excludes Itself from `tree_sha`

Because `contract.json` embeds `tree_sha`, hashing `contract.json` inside `tree_sha` would create a self-referential SHA-1 fixed-point cycle. Therefore `compute_tree_sha(folder, exclude=("contract.json",))` omits top-level `contract.json` by default. At log time, `contract_pin` pins **both** `contract_sha256` (the SHA-256 of canonical `contract.json`) and `tree_sha` (the Git tree SHA-1 of the package code, schemas, and tests). Any edit to code or `contract.json` breaks the pin until the owner re-pins.

---

## 3. New Log Entry Types in `qorhub.log.v0.6`

### 3.1 `contract_pin` (Required at `seq == 1`)

A v0.6 log MUST place exactly one `contract_pin` entry at `seq == 1` (immediately after `seq == 0` `trust_root`), signed by a `BROKER` Ed25519 role key (`CONTRACT_PIN_ALLOWED_ROLE_CLASSES = ("BROKER",)`) in `sig` AND bound by an owner WebAuthn assertion (`webauthn`) over `fields_digest = sha256(jcs_bytes(fields))` using an owner credential registered in `trust_root.owner_credentials[]` (same verification path as `approval`). `OWNER` is a WebAuthn credential in `trust_root.owner_credentials[]`, **not** a role class, and is never permitted in `roles[].class` or a `hop` envelope `role`.

Schema: `schemas/contract_pin.v0.json`.

`body.fields`:
- `schema`: `"qorhub.contract_pin.v0"`
- `trust_root_sha256`: 64-hex SHA-256 of the seq 0 `trust_root` entry
- `commit_head`: 40-hex Git commit SHA-1 against which the pinned packages run
- `nonce`: 32-hex single-use nonce
- `valid_until_ms`: non-negative safe integer expiration timestamp (ms). Offline replay never reads wall-clock time; the replay clock is the log's own integer `ts_ms` (`contract_pin.ts_ms <= valid_until_ms` at `seq == 1` and `hop.ts_ms <= valid_until_ms` for every hop). `clock > valid_until_ms` MUST be refused with `INTERFACE_CONTRACT_PIN_EXPIRED` (`REJECT`, exit `20`), while `clock == valid_until_ms` passes. Non-integer, `bool`, negative, or out-of-range `now_ms` (including `None`) fails closed with `INTERFACE_CONTRACT_PIN_INVALID`. U0 validates single entries against the caller's required integer `now_ms` (it does not iterate multi-entry logs), while **Wave B Unit U2 (`agent-hub-checker`)** passes `contract_pin.ts_ms` at `seq == 1` and each `hop.ts_ms` on replay, refusing `hop.ts_ms > valid_until_ms` with `INTERFACE_CONTRACT_PIN_EXPIRED`.
- `contracts[]`: non-empty list of pinned package records:
  - `package`: package identifier
  - `contract_sha256`: 64-hex SHA-256 of the package's canonical `contract.json`
  - `tree_sha`: 40-hex Git tree SHA-1 matching `contract.json`
  - `vectors_digest`: 64-hex SHA-256 conformance vector result digest
  - `roles[]`: non-empty list (`minItems: 1`) of role-to-key bindings (`{role, class, key_id}`) authorized for this package; empty `roles[]` MUST be refused with `INTERFACE_CONTRACT_PIN_EMPTY_ROLES`. Each binding's `class` MUST be in `V04_ROLE_CLASSES = ("BROKER", "GATE", "RUNNER", "MANAGER", "TEST_AUTHOR", "BUILDER", "REVIEWER", "ARBITER")` (never `OWNER`).

### 3.2 `hop` (`seq >= 2`)

Every package execution recorded into the v0.6 log appends a `hop` entry (`schemas/hop.v0.json`), signed by a role whose envelope `role` is in `HOP_ALLOWED_ROLE_CLASSES = V04_ROLE_CLASSES = ("BROKER", "GATE", "RUNNER", "MANAGER", "TEST_AUTHOR", "BUILDER", "REVIEWER", "ARBITER")` (never `OWNER`).

Role class assignments by entry/hop type:
- `contract_pin` (`seq == 1`): `BROKER` Ed25519 role key + owner WebAuthn assertion from `trust_root.owner_credentials[]`
- `hop` (`seq >= 2`): v0.4 role classes — e.g. `BUILDER`/`RUNNER` for build/pack/write/loop/tools hops, `REVIEWER`/`GATE`/`RUNNER` for verify/replay/UI/reel/review hops, `BROKER`/`MANAGER` for advance/orchestration hops, `TEST_AUTHOR`/`RUNNER` for fixture/conformance hops, and `ARBITER` for dispute rulings

U0 enforces envelope `role` membership in `CONTRACT_PIN_ALLOWED_ROLE_CLASSES` / `HOP_ALLOWED_ROLE_CLASSES` (`INTERFACE_ROLE_KEY_MISMATCH`), while **Wave B Unit U2 (`agent-hub-checker`)** enforces `(role, class, key_id)` bindings against `contract_pin.fields.contracts[i].roles[]` and `trust_root.roles[]`.

`body`:
- `schema`: `"qorhub.hop.v0"`
- `package`: pinned package identifier
- `contract_sha256`: 64-hex SHA-256 of the package's `contract.json`
- `input_head`: either `<seq>:<64-hex>` naming an earlier entry on this log's hash-chained spine (`seq < hop.seq`) or `<64-hex>` naming an earlier hop's `output_digest` on this log
- `commit_head`: 40-hex Git commit SHA-1 the package actually ran on
- `consumed_schema`: schema identifier consumed by this hop, or `null` when the package consumes no upstream schema
- `emitted_schema`: schema identifier emitted by this hop, or `null`
- `byte_rule`: `"jcs-strict-v1"`
- `key_id_format`: `"ed25519:<64-hex>"`
- `output_digest`: 64-hex SHA-256 of the hop's canonical output bytes
- `exit_code`: integer native exit code returned by the package
- `verdict`: shared verdict string mapped from `exit_code` via `contract.verdict_map`
- `vectors_digest`: 64-hex conformance vector digest reported by the package

---

## 4. Checker `INTERFACE` Gate Checks and Named Rejection Codes

When replaying a `qorhub.log.v0.6` log, the offline checker runs the `INTERFACE` gate alongside L1-L5 checks. Any failure fails closed with verdict `REJECT` (exit code `20`) and the named code below. **Only `ACCEPT` counts as a pass** (`PASS_VERDICT = "ACCEPT"`); `HOLD`, `REFUSE`, `REJECT`, `INCOMPLETE`, `PARTIAL`, `ERROR`, and any missing, `null`, or unmapped verdict MUST NOT be treated as a pass:

| Condition | Code | Effect |
| --- | --- | --- |
| v0.6 log has no `contract_pin` entry | `INTERFACE_CONTRACT_PIN_MISSING` | `REJECT` |
| `contract_pin` appears at `seq != 1` | `INTERFACE_CONTRACT_PIN_NOT_SEQ_1` | `REJECT` |
| More than one `contract_pin` appears | `INTERFACE_SECOND_CONTRACT_PIN` | `REJECT` |
| `contract_pin` fails schema, `fields_digest`, `trust_root_sha256`, role `class`, or `now_ms` type/range check | `INTERFACE_CONTRACT_PIN_INVALID` | `REJECT` |
| `contracts[i].roles[]` is empty | `INTERFACE_CONTRACT_PIN_EMPTY_ROLES` | `REJECT` |
| Caller clock `now_ms > valid_until_ms` (`seq == 1`: `contract_pin.ts_ms`; replay: each `hop.ts_ms` passed by Wave B U2; `==` passes; offline replay never reads wall-clock time) | `INTERFACE_CONTRACT_PIN_EXPIRED` | `REJECT` |
| `contract_pin` owner WebAuthn assertion fails verification | `INTERFACE_CONTRACT_PIN_BAD_SIG` | `REJECT` |
| `hop.body.package` is not listed in `contract_pin.fields.contracts[]` | `INTERFACE_HOP_UNKNOWN_PACKAGE` | `REJECT` |
| `hop.body.contract_sha256` differs from the pinned `contract_sha256` | `INTERFACE_HOP_CONTRACT_MISMATCH` | `REJECT` |
| `hop.body.input_head` is not an earlier log `seq:sha256` or earlier hop `output_digest` on this log's spine | `INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE` | `REJECT` |
| `hop.body.commit_head` differs from `contract_pin.fields.commit_head` (or approved commit on `approval`/`advance`) | `INTERFACE_HOP_COMMIT_HEAD_MISMATCH` | `REJECT` |
| `hop.body.consumed_schema` is non-null and was not emitted by an earlier hop (or is absent from contract `consumes`) | `INTERFACE_HOP_SCHEMA_UNEMITTED` | `REJECT` |
| `hop.body.byte_rule` differs from `jcs-strict-v1` (or contract `byte_rule`) | `INTERFACE_HOP_BYTE_RULE_MISMATCH` | `REJECT` |
| `hop.body.key_id_format` differs from `ed25519:<64-hex>` (or contract `key_id_format`) | `INTERFACE_HOP_KEY_ID_FORMAT_MISMATCH` | `REJECT` |
| `hop.body.verdict` does not equal `map_exit_code(contract, hop.body.exit_code)` or exit code is unmapped | `INTERFACE_HOP_VERDICT_MISMATCH` | `REJECT` |
| Package folder tree SHA-1 at `commit_head` differs from pinned `tree_sha` | `INTERFACE_CONTRACT_STALE_TREE_SHA` | `REJECT` |
| Pinned or hop `vectors_digest` differs from the pinned conformance vector digest | `INTERFACE_VECTORS_DIGEST_MISMATCH` | `REJECT` |
| `contract_pin` envelope `role` is not in `("BROKER",)`, `hop` envelope `role` is not in `V04_ROLE_CLASSES`, or `(role, key_id)` is not authorized in `contract_pin.fields.contracts[i].roles[]` and `trust_root.roles[]` (enforced by U2) | `INTERFACE_ROLE_KEY_MISMATCH` | `REJECT` |

### Offline `tree_sha` Verification

Offline replay verifies `tree_sha` against the package directory at `commit_head` (with top-level `contract.json` excluded) using either:
1. A local Git tree object lookup that excludes top-level `contract.json` (implemented by `compute_git_tree_sha(repo_root, commit_head, package_path, exclude=("contract.json",))`):
   - Reads direct entries via `git ls-tree -z <commit_head>:<package_path>`, filters out the `contract.json` entry, and hashes the resulting binary Git tree object in memory with zero writes to `.git/objects/`.
   - POSIX pipe equivalent for checking the digest independently: `git ls-tree <commit_head>:<package_path> | awk '$4 != "contract.json"' | git mktree` (note: `git mktree` writes a loose tree object unless run with a temporary `GIT_OBJECT_DIRECTORY`, whereas `compute_git_tree_sha` hashes in memory with zero writes).
2. A supplied package-tree manifest / plain folder checked via `compute_tree_sha(folder, exclude=("contract.json",))`.

If neither the Git object nor a supplied tree manifest is available when `tree_sha` checking is enabled, the `INTERFACE` gate fails closed with `INTERFACE_CONTRACT_STALE_TREE_SHA`.

---

## 5. Conformance Vectors (`qorhub.vectors.v0`)

`vectors/conformance.v0.json` defines deterministic inputs (hex-encoded raw bytes, key ids, exit-code maps, and pin-expiry checks) so Python (`qorhub_contract`) and Wave B packages (JavaScript execution is Wave B Unit U6, `ideas/agent-hub-ui/`) produce identical canonical outputs and refusal codes for:
- RFC 8785 UTF-16-BE key sorting, string escaping, and `+/-(2^53 - 1)` integer bounds
- Refusal of floats/exponents (`FLOAT_FORBIDDEN`), out-of-range integers (`INT_OUT_OF_RANGE`), CR (`CR_FORBIDDEN`), BOM (`BOM_FORBIDDEN`), duplicate keys (`DUPLICATE_KEY`), non-canonical byte order/spacing (`NON_CANONICAL_BYTES`), `-0` (`NEGATIVE_ZERO_FORBIDDEN`), `NaN` and `Infinity` (`NAN_OR_INFINITY_FORBIDDEN`), and strict JSON syntax/UTF-8/depth errors including leading zeros, lone surrogates, invalid UTF-8, nesting depth over `32`, and trailing data (`JSON_PARSE_ERROR`)
- `ed25519:<64-hex>` validation (`BAD_KEY_ID`)
- Fail-closed exit-code mapping (`VERDICT_UNMAPPED_EXIT`)
- `contract_pin` expiration checking (`INTERFACE_CONTRACT_PIN_EXPIRED`, `INTERFACE_CONTRACT_PIN_INVALID`)
- `hop` envelope role checking (`INTERFACE_ROLE_KEY_MISMATCH`)

### Vector Kinds (`kind`)

| `kind` | Input Fields | `output_sha256` on `ACCEPT` | `verdict` on `ACCEPT` |
| --- | --- | --- | --- |
| `jcs_canon` | `input_hex` | SHA-256 of canonical `jcs_bytes(parsed)` | `null` |
| `jcs_strict_bytes` | `input_hex` | SHA-256 of `bytes.fromhex(input_hex)` | `null` |
| `key_id_check` | `key_id` | SHA-256 of UTF-8 `key_id` bytes | `null` |
| `verdict_map_check` | `verdict_map`, `exit_code` | `null` | Mapped shared verdict string |
| `pin_expiry_check` | `valid_until_ms`, `now_ms` | `null` | `null` |
| `hop_role_check` | `role` | `null` | `null` |

On any `REFUSE` outcome, `output_sha256` is `null`, `verdict` is `null`, and `code` is the exact named refusal code (`FLOAT_FORBIDDEN`, `INT_OUT_OF_RANGE`, `CR_FORBIDDEN`, `BOM_FORBIDDEN`, `DUPLICATE_KEY`, `NON_CANONICAL_BYTES`, `NEGATIVE_ZERO_FORBIDDEN`, `NAN_OR_INFINITY_FORBIDDEN`, `JSON_PARSE_ERROR`, `BAD_KEY_ID`, `VERDICT_UNMAPPED_EXIT`, `INTERFACE_CONTRACT_PIN_EXPIRED`, `INTERFACE_CONTRACT_PIN_INVALID`, `INTERFACE_ROLE_KEY_MISMATCH`, or `CONTRACT_SCHEMA_INVALID`).

### Result Document Format (`qorhub.vectors.result.v0`)

Executing `vectors/conformance.v0.json` builds a JSON object with these exact top-level keys:
- `schema`: `"qorhub.vectors.result.v0"`
- `vectors_schema`: `"qorhub.vectors.v0"`
- `vectors_sha256`: 64-hex lowercase SHA-256 of the raw `vectors/conformance.v0.json` bytes
- `byte_rule`: `"jcs-strict-v1"`
- `key_id_format`: `"ed25519:<64-hex>"`
- `results`: array of per-vector result objects in input `vectors[]` order, each with exact keys:
  - `id`: string vector identifier (`vec["id"]`)
  - `status`: `"ACCEPT"` or `"REFUSE"`
  - `code`: `"OK"` when `status == "ACCEPT"`, or the named refusal code when `status == "REFUSE"`
  - `output_sha256`: 64-hex lowercase SHA-256 or `null`
  - `verdict`: shared verdict string or `null`

The result document is serialized as canonical RFC 8785 JCS UTF-8 bytes (`jcs_bytes(result_doc)`, no trailing newline), and its SHA-256 digest (`vectors_digest`) MUST equal `vectors/conformance.v0.sha256`. Note: U0 executes and verifies this format in Python; JavaScript vector execution is part of Wave B Unit U6 (`ideas/agent-hub-ui/`).
