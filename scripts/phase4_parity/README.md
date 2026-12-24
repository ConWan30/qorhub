# Phase 4 parity (T-0290 / T-0294, Standard section 8.2 gate 1)

Common differential corpus on real targets. One corpus, seven
backends, per-case comparison, fail closed.

## Corpus

`tests/phase4_parity/corpus_manifest.json` — 166 identical positive
and rejection cases selected from frozen vectors (never modified):

- `conf:*` — all 112 `docs/specs/v2/vectors/conformance.v2.json`
  cases (acvp_rfc10073 31, jcs_dsse_pae 26, ed25519_torsion 21,
  merkle_verdict 17, kel_duplicity 17)
- `sdjwt:*` — all 54 `docs/specs/v2/vectors/sd_jwt_v1_vectors.json`
  cases

Each case pins `input_sha256` (SHA-256 of the canonical JSON of the
frozen vector row) and the exact `expected_verdict`. Regenerate with
`python3 scripts/phase4_parity/build_corpus.py`; any frozen-vector
change changes `corpus_sha256` and invalidates prior result files.

## Backends and adapters

| Backend | Adapter | Executes |
|---|---|---|
| rust-x86_64 | crates/qor-verify-core/tests/phase4_parity.rs | 166/166 (conf 112 + sdjwt 54) |
| rust-aarch64 | same, native AArch64 runner | 166/166 (conf 112 + sdjwt 54) |
| wasm32 | scripts/phase4_parity/wasm_adapter.mjs (Node WebAssembly.Instance) | 166/166 (conf 112 + sdjwt 54) |
| pyo3 | crates/qor-verify-py/tests/phase4_parity.py | 166/166 (conf 112 + sdjwt 54) |
| python | scripts/phase4_parity/python_adapter.py (stdlib refs + OpenSSL 3.5 libcrypto) | 166/166 (conf 112 + sdjwt 54) |
| c99 | crates/qor-verify-c/tests/phase4_parity.rs | 166/166 (conf 112 + sdjwt 54) |
| rv64im | crates/qor-verify-rv64im/examples/rv64im_parity_qemu.rs (QEMU riscv64 virt) | 166/166 (conf 112 + sdjwt 54) |

Default `qor-verify-rv64im` remains `#![no_std]`, `no_alloc`, and
`<= 40,960` bytes (enforced by `scripts/check_rv64im_size.py`).

## Run

```sh
cargo run --locked --release -p qor-verify-core --example sd_jwt_signed_replay -- \
  --out tmp/sdjwt_signed_replay.json
python3 scripts/phase4_parity/python_adapter.py --out results/python.jsonl
PHASE4_PARITY_OUT=results/rust-x86_64.jsonl PHASE4_PARITY_BACKEND=rust-x86_64 \
  PHASE4_PARITY_EXECUTION="native x86_64" PHASE4_PARITY_TOOLCHAIN="$(rustc --version)" \
  cargo test --locked --release -p qor-verify-core --test phase4_parity
cargo build --locked --release --target wasm32-unknown-unknown -p qor-verify-wasm
node scripts/phase4_parity/wasm_adapter.mjs \
  --wasm target/wasm32-unknown-unknown/release/qor_verify_wasm.wasm \
  --signed-sdjwt tmp/sdjwt_signed_replay.json --out results/wasm32.jsonl
cargo build --locked --release -p qor-verify-py
PHASE4_PARITY_OUT=results/pyo3.jsonl PHASE4_PARITY_SDJWT=tmp/sdjwt_signed_replay.json \
  python3 crates/qor-verify-py/tests/phase4_parity.py
PHASE4_PARITY_OUT=results/c99.jsonl PHASE4_PARITY_SDJWT=tmp/sdjwt_signed_replay.json \
  PHASE4_PARITY_TOOLCHAIN="$(rustc --version)" \
  cargo test --locked --release -p qor_core --test phase4_parity
python3 scripts/phase4_parity/compare.py \
  --manifest tests/phase4_parity/corpus_manifest.json \
  --require rust-x86_64,rust-aarch64,wasm32,pyo3,python,c99,rv64im \
  results/*.jsonl
```
