# qor-verify-wasm

Thin `wasm-bindgen` JSON bindings for `qor-verify-core`. The crate does not implement JCS, Ed25519, hash-chain verification, or conformance-vector semantics itself; every operation calls `qor-verify-core`.

## API

All functions return canonical JSON strings.

- `canonicalize_jcs(input)` returns `{"canonical":"...","ok":true}` or `{"code":"...","ok":false}`.
- `verify_log_chain(log_jsonl)` returns `{"entries":n,"hashes":[...],"ok":true,"scope":"cryptographic-chain-only","trust":"self-described"}` or `{"code":"...","ok":false}`.
- `verify_log_chain_pinned(log_jsonl, pinned_role_keys_json)` is the caller-pinned entry point. The second argument must be a non-empty JSON array of `{"role":"...","key_id":"ed25519:..."}` objects. It returns the same success shape with `"trust":"caller-pinned"` and rejects chains signed outside that pinned set.
- `run_conformance_vectors(vectors_json)` returns `{"digest":"...","failed":0,"ok":true,"passed":34,"total":34}` or a fail-closed object. Empty vector documents return `CONTRACT_SCHEMA_INVALID`; any failed row returns `VECTORS_MISMATCH` with the digest and counts preserved.

`verify_log_chain` is partial replay only. It verifies strict canonical line bytes, sequence/prev-hash linkage, self-described role/key consistency, and strict Ed25519 signatures through `qor-verify-core`. It does **not** validate caller-pinned trust roots, complete entry schema, monotonic timestamps, entry limits, or the v0.6 interface gate. Because this one-string browser API has no caller-supplied trust binding, it uses the trust-root `body.roles` table when present and otherwise the role/key pairs embedded in the log. That is a self-describing consistency check, not an operational acceptance decision. If a trust-root roles table is present but no row is usable, the wrapper fails closed rather than falling back to entry-claimed keys. Applications needing an externally pinned trust root must use `verify_log_chain_pinned` or the full Python checker.

The crate is `#![forbid(unsafe_code)]`, performs no network or filesystem access in library code, and is intended for zero-upload client-side verification.

## Build

```sh
cargo check --locked --target wasm32-unknown-unknown -p qor-verify-wasm
cargo test --locked -p qor-verify-wasm
```

The workspace release profile uses `opt-level = "s"` and `panic = "abort"`; `strip` is intentionally not enabled so wasm-bindgen metadata remains intact.
