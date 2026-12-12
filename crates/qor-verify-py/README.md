# qorhub-verify-rs

Thin PyO3 bindings for `qor-verify-core`, exposed as module `qorhub_verify_rs`.

Functions:

- `canonicalize_jcs(input) -> dict`
- `verify_log_chain(log_jsonl) -> dict`
- `verify_log_chain_pinned(log_jsonl, pinned_role_keys_json) -> dict`
- `run_conformance_vectors(vectors_json) -> dict`

The Rust implementation delegates to the same wrapper functions used by `qor-verify-wasm`, which in turn call `qor-verify-core`. Neither wrapper reimplements JCS, Ed25519, hash-chain verification, or vector semantics. Python receives structured dictionaries produced by parsing the wrapper's canonical JSON output.

`verify_log_chain` is partial replay only. It does not validate caller-pinned trust roots, complete entry schema, monotonic timestamps, entry limits, or the v0.6 interface gate. A true result is a cryptographic chain consistency result, not an operational ACCEPT. Use `verify_log_chain_pinned` with caller-pinned role/key bindings whenever a trust decision is required. See `crates/qor-verify-wasm/README.md` for the exact trust-binding limitation and fail-closed roles-table behavior.

The crate contains zero manual `unsafe` blocks. Unsafe code generated internally by PyO3 macros is required for CPython extension linkage and is not handwritten here.

## Test build

The development test suite loads the cdylib produced by Cargo. Build first, then run:

```sh
cargo build --locked -p qor-verify-py
python3 -W error -m unittest discover -s crates/qor-verify-py/tests -v
```

Tests are offline and read only repository fixtures.
