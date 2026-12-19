# qor-verify-wasm

Thin `wasm-bindgen` JSON bindings for `qor-verify-core`. The crate does not implement JCS, Ed25519, hash-chain verification, or conformance-vector semantics itself; every operation calls `qor-verify-core`.

## API

All functions return canonical JSON strings.

- `canonicalize_jcs(input)` returns `{"canonical":"...","ok":true}` or `{"code":"...","ok":false}`.
- `verify_log_chain(log_jsonl)` returns `{"entries":n,"hashes":[...],"ok":true,"scope":"cryptographic-chain-only","trust":"self-described"}` or `{"code":"...","ok":false}`.
- `verify_log_chain_pinned(log_jsonl, pinned_role_keys_json)` is the caller-pinned entry point. The second argument must be a non-empty JSON array of `{"role":"...","key_id":"ed25519:..."}` objects. It returns the same success shape with `"trust":"caller-pinned"` and rejects chains signed outside that pinned set.
- `blast_radius_counts(diff_text)` returns `{"counts":{...},"files":[...],"ok":true,"scanner_version":"blast-scan.v0.1","scope":"structural-diff-counts-only"}` or `{"code":"...","ok":false}`.
  Counts structural signals from Git and plain unified patches, offline. LF, CRLF and a final line without a terminator are supported. File rows are sorted by path. Renames use the destination, deletions the source.
  - `files_touched` counts distinct rows. Added, deleted and renamed files count independently of binary status. `files_unparsed` counts binary files and paths outside rs, py, js, mjs, cjs, ts, tsx, jsx, toml, json, jsonl, yml, yaml, txt and md. Text changes still contribute line and pattern counts.
  - `lines_added` and `lines_removed` count changed hunk lines only. Every such line in Cargo.toml, package.json, pyproject.toml or requirements*.txt counts toward deps_added or deps_removed, including comments. This does not resolve dependencies.
  - Network signals match added lines containing reqwest, ureq, fetch(, TcpStream, http:// or https://. Execution signals match Command::new, std::process, subprocess, os.system, child_process or exec(. Each category counts at most once per line.
  - Test paths contain a test or tests directory or match test_*, *_test.*, *.test.* or *.spec.*. Other files count as production. Removed test assertions include assert!, assert_eq!, assert_ne!, assert followed by a space, self.assert, assert. and leading assert(.
  - Both sides of a move count for protected paths. Frozen paths include qor-receipt/v0, contracts/, names ending in seal.rs and hand_timeline.v0.jsonl. CI includes .github/workflows/, .circleci/, .gitlab-ci.yml and azure-pipelines.yml. Protected counts the union once per file.
  - Function and type signals look for Rust, Python and JS/TS declarations. Route signals match .route( and common app or router HTTP method calls. These are line heuristics, not a syntax tree or an approval. Comments and strings can match. Generated code, dynamic imports and multiline declarations can be missed.
  - EMPTY_DIFF means blank input. NOT_A_DIFF covers missing file records, ambiguous paths and unsupported forms such as combined diffs. MALFORMED_HUNK covers invalid ranges and body lengths. INPUT_TOO_LARGE limits input to 4 MiB and 4096 files. Paths must be relative UTF-8 up to 4096 bytes. Binary records are counted without decoding payloads.
- `run_conformance_vectors(vectors_json)` returns `{"digest":"...","failed":0,"ok":true,"passed":34,"total":34}` or a fail-closed object. Empty vector documents return `CONTRACT_SCHEMA_INVALID`; any failed row returns `VECTORS_MISMATCH` with the digest and counts preserved.

`verify_log_chain` is partial replay only. It verifies strict canonical line bytes, sequence/prev-hash linkage, self-described role/key consistency, and strict Ed25519 signatures through `qor-verify-core`. It does **not** validate caller-pinned trust roots, complete entry schema, monotonic timestamps, entry limits, or the v0.6 interface gate. Because this one-string browser API has no caller-supplied trust binding, it uses the trust-root `body.roles` table when present and otherwise the role/key pairs embedded in the log. That is a self-describing consistency check, not an operational acceptance decision. If a trust-root roles table is present but no row is usable, the wrapper fails closed rather than falling back to entry-claimed keys. Applications needing an externally pinned trust root must use `verify_log_chain_pinned` or the full Python checker.

The crate is `#![forbid(unsafe_code)]`, performs no network or filesystem access in library code, and is intended for zero-upload client-side verification.

## Build

```sh
cargo check --locked --target wasm32-unknown-unknown -p qor-verify-wasm
cargo test --locked -p qor-verify-wasm
```

The workspace release profile uses `opt-level = "s"` and `panic = "abort"`; `strip` is intentionally not enabled so wasm-bindgen metadata remains intact.
