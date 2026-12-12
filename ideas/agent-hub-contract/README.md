# `ideas/agent-hub-contract` (`qorhub_contract`)

Pure Python 3.13 standard-library contract core for QorHub (Design D1 + D3 conformance vectors, Wave A Unit U0).

- **Dependencies:** Python 3.13 standard library only (zero third-party installs, zero sibling imports, zero network calls).
- **Line endings:** LF (`0x0A`) enforced via `.gitattributes`.
- **Owned schemas & specs:**
  - [SPEC-v0.6.md](SPEC-v0.6.md) — normative `qorhub.log.v0.6` (`contract_pin`, `hop`, `tree_sha`, `INTERFACE` gate codes)
  - [schemas/contract.v0.json](schemas/contract.v0.json) — `qorhub.contract.v0`
  - [schemas/contract_pin.v0.json](schemas/contract_pin.v0.json) — `qorhub.contract_pin.v0`
  - [schemas/hop.v0.json](schemas/hop.v0.json) — `qorhub.hop.v0`
  - [vectors/conformance.v0.json](vectors/conformance.v0.json) and [vectors/conformance.v0.sha256](vectors/conformance.v0.sha256)

## CLI Usage

### Windows PowerShell 5.1

```powershell
$env:PYTHONPATH = "$PWD\ideas\agent-hub-contract"

# Validate a contract (always prints checks_ran / checks_skipped; canonical-only, fail-closed)
python -m qorhub_contract validate ideas/agent-hub-contract/contract.json --check-tree --check-vectors

# Compute folder tree_sha (excludes top-level contract.json by default)
python -m qorhub_contract tree-sha ideas/agent-hub-contract

# Compute exact Git tree SHA-1 including contract.json (matches git rev-parse HEAD^{tree})
python -m qorhub_contract tree-sha . --no-exclude-contract

# Map a native exit code via contract.json
python -m qorhub_contract map-verdict ideas/agent-hub-contract/contract.json 0

# Run D3 conformance vectors and verify pinned SHA-256 (pin required; cannot be skipped)
python -m qorhub_contract run-vectors

# Run offline unit tests
python -m unittest discover -s ideas/agent-hub-contract/tests -t ideas/agent-hub-contract/tests -v
```

### POSIX (`bash` / `sh`)

```sh
export PYTHONPATH="$PWD/ideas/agent-hub-contract"

python3 -m qorhub_contract validate ideas/agent-hub-contract/contract.json --check-tree --check-vectors
python3 -m qorhub_contract tree-sha ideas/agent-hub-contract
python3 -m qorhub_contract tree-sha . --no-exclude-contract
python3 -m qorhub_contract map-verdict ideas/agent-hub-contract/contract.json 0
python3 -m qorhub_contract run-vectors
python3 -m unittest discover -s ideas/agent-hub-contract/tests -t ideas/agent-hub-contract/tests -v
```

## Wave B Quick Reference

Every Wave B package (`U1` to `U8`) pins its own `contract.json` against these shared identifiers exported by `qorhub_contract.constants`:

- **Contract schema:** `CONTRACT_SCHEMA = "qorhub.contract.v0"`
- **Log schema:** `LOG_SCHEMA_V06 = "qorhub.log.v0.6"`
- **Byte rule:** `BYTE_RULE_ID = "jcs-strict-v1"`
- **Key-id format:** `KEY_ID_FORMAT = "ed25519:<64-hex>"`
- **Verdict enum:** `("ACCEPT", "HOLD", "REFUSE", "REJECT", "INCOMPLETE", "PARTIAL", "ERROR")` (only `PASS_VERDICT = "ACCEPT"` counts as a pass)
- **Conformance vectors pin:** `vectors/conformance.v0.sha256` (`3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110`)

### Key Python APIs

- `compute_tree_sha(folder, exclude=("contract.json",))` — deterministic Git tree SHA-1 on plain or git-backed folders.
- `compute_git_tree_sha(repo_root, commit_head, package_path, exclude=("contract.json",))` — offline Git tree SHA-1 via `git ls-tree -z` hashed in memory with zero writes to `.git/objects/` (excluding `contract.json`).
- `parse_strict_json_bytes(raw)` / `parse_canonical_jcs_bytes(raw)` / `jcs_bytes(value)` — strict RFC 8785 JCS handling.
- `validate_contract(obj)` / `load_and_validate_contract(path, verify_tree_sha=..., expected_vectors_digest=...)` — contract validation.
- `validate_contract_pin_entry(entry, now_ms=...)` / `check_pin_not_expired(valid_until_ms, now_ms)` / `validate_hop_entry(entry)` — v0.6 log entry validation (`now_ms` is required).
- `map_exit_code(contract, exit_code)` / `is_pass_verdict(verdict)` / `is_pass_exit_code(contract, exit_code)` — fail-closed exit code and `ACCEPT`-only pass checks.
- `run_vectors()` — runs `vectors/conformance.v0.json`, checks all expectations, and verifies `vectors/conformance.v0.sha256`.
