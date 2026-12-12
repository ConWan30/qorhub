# `ideas/agent-hub-pq` (`qorhub_pq`)

Draft specification (`qorhub.log.v0.7`), reference transition checker, and conformance vector pack for Task T-0188.

- **Scope:** Standalone new folder leaving all merged v0.4–v0.6 packages, `contract.json` files, and U0 conformance vectors untouched.
- **Tested on dependencies:** Python `3.13` + `pyca/cryptography` (tested on `46.0.3` Windows and `43.0.0` Linux, `Apache-2.0 OR BSD-3-Clause`) for Ed25519 + Node.js `>= 24` with ML-DSA/SLH-DSA OpenSSL support (tested on Node `v24.13.0` / OpenSSL `3.5.4` Windows and Node `24.22.1` / OpenSSL `3.5.9` Linux, `MIT` / `Apache-2.0`). Zero GPL/AGPL components, zero network calls in tests.
- **Line endings:** LF (`0x0A`) enforced via [.gitattributes](.gitattributes).
- **Keys & PQ test scope (EXAMPLE-ONLY):** All public keys committed in `vectors/transition.v0.jsonl` are **EXAMPLE-ONLY** (private keys discarded, never kept in the repo). The PQ vectors were generated once with random keys via `scripts/generate_vectors.mjs` (not reproducible by re-running the generator), and **no external KAT (such as NIST ACVP) is used for ML-DSA or SLH-DSA** — PQ checks test self-consistency of one Node/OpenSSL backend, while Ed25519 crosses libraries (signed by Node, verified by `pyca/cryptography`).
- **Key files:**
  - [SPEC-v0.7-draft.md](SPEC-v0.7-draft.md) — `qorhub.log.v0.7` draft spec, `alg_policy`, refusal codes, U0 verdict mapping, measured sizes
  - [vectors/transition.v0.jsonl](vectors/transition.v0.jsonl) and [vectors/transition.v0.sha256](vectors/transition.v0.sha256) — 32 canonical JCS transition vectors and pinned result digest
  - [scripts/generate_vectors.mjs](scripts/generate_vectors.mjs) and [scripts/measured_sizes.json](scripts/measured_sizes.json) — offline vector generator and measured byte sizes

## CLI Usage

### Windows PowerShell 5.1

```powershell
$env:PYTHONPATH = "$PWD\ideas\agent-hub-pq"

# Run 32 v0.7 transition vectors and verify pinned SHA-256 (pin required; --pin none refuses with exit 1)
python -m qorhub_pq run-vectors
python -m qorhub_pq run-vectors --digest-only

# Inspect local cryptographic backend versions and binary SHA-256 digests
python -m qorhub_pq backend-info

# Run offline unit tests (verify only; does not regenerate vectors)
python -m unittest discover -s ideas/agent-hub-pq/tests -t ideas/agent-hub-pq/tests -v
```

### POSIX (`bash` / `sh`)

```sh
export PYTHONPATH="$PWD/ideas/agent-hub-pq"

python3 -m qorhub_pq run-vectors
python3 -m qorhub_pq run-vectors --digest-only
python3 -m qorhub_pq backend-info
python3 -m unittest discover -s ideas/agent-hub-pq/tests -t ideas/agent-hub-pq/tests -v
```
