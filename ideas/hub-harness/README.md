# qorhub_harness (Hub-Integrated Agent Harness Adapter)

Offline-only Python adapter implementing fail-closed `HARD_STOP` action gates, a hash-chained Ed25519-signed step ledger (`qorhub.harness.v0` over RFC 8785 JCS strict bytes `jcs-strict-v1` and `ed25519:<64-hex>` key ids), `qorhub.hop.v0` hop emission, and U0 conformance vector verification.

## Scope

- **Offline-only:** zero network calls, zero live harness execution, print-only CLI.
- **Dependencies:** Python stdlib + `cryptography` (Ed25519) + sibling `qorhub_contract` (`ideas/agent-hub-contract`).
- **Files:** self-contained under `ideas/hub-harness/`.
- **Contract:** `contract.json` (`qorhub.contract.v0`, `byte_rule: "jcs-strict-v1"`, `key_id_format: "ed25519:<64-hex>"`, `verdict_map` with `ACCEPT` as the sole pass verdict).

## HARD_STOP Gate Categories

`qorhub_harness.gates.evaluate_gate()` fails closed on unknown actions and blocks the five risky categories unless accompanied by a matching version-bound `con_word` approval:

- `READ_SECRET`
- `SPEND`
- `PUSH_OR_MERGE`
- `POST_EXTERNAL`
- `EXPORT_FOOTAGE`

## Ledger Schema (`qorhub.harness.v0`)

New NDJSON lines are strict RFC 8785 JCS UTF-8 bytes (`jcs-strict-v1`, LF-only, no CR/BOM/floats/duplicate keys) containing:

- `schema`: `"qorhub.harness.v0"`
- `byte_rule`: `"jcs-strict-v1"`
- `session_id`: session identifier string
- `seq`: contiguous 0-based integer sequence number
- `ts`: ISO-8601 UTC timestamp
- `step_type`: `"think" | "command" | "file_read" | "tool_call"`
- `key_id`: `"ed25519:<64-hex>"`
- `payload`: step payload object
- `gate`: optional serialized gate decision
- `prev_hash`: SHA-256 hex digest of the previous entry (`"0" * 64` for `seq == 0`)
- `entry_hash`: SHA-256 hex digest of the canonical JCS unsigned entry body
- `sig`: 128-hex lowercase Ed25519 signature over the canonical JCS unsigned entry body

`verify_log(path, public_key)` accepts `Ed25519PublicKey`, `"ed25519:<64-hex>"`, or legacy base64 public keys. It preserves a backwards-compatible read/verify path for older raw-base64 `qorhub.harness.v0` ledgers while rejecting mixed-mode ledgers, sequence gaps, broken `prev_hash` links, hash mismatches, non-canonical bytes, or invalid signatures.

## CLI Usage

```powershell
$env:PYTHONPATH = "ideas/hub-harness;ideas/agent-hub-contract"

# Evaluate a safe action (exits 0 -> ACCEPT)
python -m qorhub_harness check-action --kind file_read --target README.md

# Evaluate a risky action without approval (exits 2 -> REFUSE / HARD_STOP)
python -m qorhub_harness check-action --kind command --target "git push origin main" --action-version v1

# Evaluate a risky action with matching version-bound con_word (exits 0 -> ACCEPT)
python -m qorhub_harness check-action --kind command --target "git push origin main" --action-version v1 --con-word approved --approval-version v1 --approval-category PUSH_OR_MERGE

# Verify a signed step ledger (exits 0 on valid -> ACCEPT, 1 on failure -> REJECT)
python -m qorhub_harness verify --log path/to/steps.jsonl --pubkey "ed25519:<64-hex>"

# Run U0 D3 conformance vectors and check pinned digest
python -m qorhub_harness run-vectors

# Emit a canonical qorhub.hop.v0 record
python -m qorhub_harness emit-hop --input-head "1:<64-hex>" --commit-head "<40-hex>" --output-file path/to/steps.jsonl --exit-code 0
```

## Running Tests

```powershell
$env:PYTHONPATH = "ideas/hub-harness;ideas/agent-hub-contract"
python -m unittest discover -s ideas/hub-harness/tests -t ideas/hub-harness/tests -v
```
