# Phase 0 Exit-Gate Report

**Ticket:** T-0261 (qor-loop `main` @ `41760578306cad467db3908af9ff2d422a0a60bc`)
**Base:** repo `main` @ `24a09f45b0aa835359d64b9c84d85c9e16d00d6f`
**Branch:** `feat/t0261-fuzz-zeroization-phase0-exit`
**Environment:** WSL2 (Ubuntu), stable rustc 1.88+ workspace, Node v24.13.0
(native Linux build at `~/node-v24.13.0-linux-x64`; `node.exe` interop for
check-page tests). cargo-fuzz CLI not installed on WSL — see §3.

All commands below were run inside this branch's tree; outputs are verbatim.

---

## 1. Cross-target byte-identical conformance (T-0259 metric, re-measured)

Command: `python3 crates/qor-verify-wasm/cross_target_check.py`

```
v2 vectors evaluated per leg: 112 (total=112 passed=112 failed=0 skipped=0)
v2 drift digest: fb91619ab9ee9b7edf14ea8fecb13e480b92b6901a474b17942ef3f05d0e3b77
v0 corpus: total=34 passed=34 digest=3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110
PASS: rust==wasm==py==c99 byte-identical over 122 calls (v2=112 v0=34 skipped=0)
```

**Result:** 0 digest/verdict drift across Rust / Wasm / PyO3 / C99 over
112 v2 + 34 v0 calls. Digests match the T-0259 pins.

## 2. RV64IM kernel size (T-0259 metric, re-measured)

Command: `python3 scripts/check_rv64im_size.py`

```
PASS: .text=25662 .rodata=4080 total=29742 budget=40960
target=riscv64imac-unknown-none-elf profile=rv64im exports=33
```

**Result:** 29,742 B ≤ 40,960 B across all 33 FFI exports.

Honest caveats (unchanged from T-0259):
- **Structural kernel only.** `pq::verify` + `KeyCache` verification pull all
  three unconditional fips204 instantiations (measured 85,304 B with crypto).
  Per-suite feature gating of `qor-verify-core`'s fips204 deps is the unblock
  path; `qor-verify-core` was out of T-0259/T-0261 scope.
- **rv64imac approximation.** Precompiled libcore is `rv64imac`; the
  `-C target-feature=-c,-a` flags strip A/C from our crates only. A true
  rv64im libcore requires `-Zbuild-std` (nightly); not installed.

## 3. Fuzz targets + deterministic corpus replay

Four cargo-fuzz targets under `crates/qor-verify-core/fuzz/` (separate
workspace so `Cargo.lock` at 138 packages is untouched):

- `fuzz_jcs_v2` — `validate_v2`, `canonicalize_v2_into` (+ idempotence),
  `find_field_v2`
- `fuzz_dsse_v2` — `parse_envelope`, `signature_iter`, `b64url_*`, PAE
  framing, `verify_pae_ed25519`
- `fuzz_session_v2` — `SessionVerifierV2::{add_hop_digest,
  verify_seal_record, merkle_root, seal_due}`, `KeyCache::get_or_expand`
- `fuzz_kel_v2` — `validate_kel_event`, `kel_event_digest`,
  `verify_kel_chain`, `detect_kel_duplicity`

Command: `cargo check --manifest-path crates/qor-verify-core/fuzz/Cargo.toml`

```
Checking qor-verify-core-fuzz v0.0.0 (.../crates/qor-verify-core/fuzz)
Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.08s
```

**cargo-fuzz CLI:** `UNMEASURED (cargo-fuzz CLI not installed)` — WSL has a
stable-only toolchain (`cargo fuzz` → "no such command: fuzz"); per ticket,
no install was attempted. The targets compile under `cargo check`; running
them under libFuzzer requires `cargo-fuzz` + `-Zsanitizer` on nightly.

Deterministic replay (same entry points, seeded corpus + mutations):

Command: `cargo test -p qor-verify-core --test fuzz_corpus_replay`

```
test corpus_replay_10k_zero_panics ... ok
test result: ok. 1 passed; 0 failed; finished in 8.59s
```

**Result:** 10,000 iterations × 4 domains (JCS / DSSE / session / KEL) over a
deterministic xorshift64*-mutated corpus (golden `session-128.json` fixture
folded in as seeds), zero panics via `catch_unwind`, zero OOM, inputs capped
at 8 KiB. Mutation self-check: an injected `panic!` in the exercised path is
counted and fails the gate; reverted and re-verified green.

## 4. Wasm linear-memory zeroization

Command: `node crates/qor-verify-wasm/tests/zeroize_linear_memory.mjs`
(`target/wasm32-unknown-unknown/release/qor_verify_wasm.wasm`, 548,381 B,
sha256 `a6cadd01b7ea1068328539a1f9c38b5f54943fc461d657f80108e62994f94a20` —
unchanged, no wasm source changes in this ticket)

```
zeroize_linear_memory:
  verify_signature_v2(composite): committed=159 post-wipe=0 out={"code":"BAD_KEY_ID","ok":false}
  verify_signature_v2(ed25519): post-wipe=0 out={"code":"BAD_KEY_ID","ok":false}
  verify_signature_v2(unknown-alg): post-wipe=0 out={"code":"BAD_KEY_ID","ok":false}
  verify_signature_v2 x64: rounds-with-residual=0
  post-canary churn (merkle+jcs): residual=0
PASS: zero residual canary bytes in linear memory after caller wipe+free
```

**Result:** PASS. A distinctive 64-char ASCII-hex canary committed through
the raw wasm-bindgen ABI leaves zero verbatim copies in linear memory once
the caller wipes and frees its ABI buffers — verified across composite,
ed25519, unknown-alg reject, and 64-round allocator-churn legs, plus a
post-canary clean-input churn leg.

Honest scope note: the canary assertion applies to `verify_signature_v2`,
whose inputs are consumed strictly as decoded binary (hex args → binary
scratch; outputs are result JSON / error codes — the ASCII input form is
never duplicated). JSON-document ops (`canonicalize_jcs_v2`,
`merkle_root_v2`, `derive_verdict_v2`, `evaluate_vector_v2`) copy caller
strings into the `Value` parse tree, which Rust's allocator frees un-wiped;
residue there is upstream kernel behavior outside this ticket's file scope.
Mutation self-check: skipping the caller wipe leaves 149 residual copies and
all five checks fail; reverted and re-verified green.

## 5. 10,000-hop streaming verify (T-0260 metric, re-measured)

Command: `node web/check/tests/bench_10k_hops.mjs` (Node v24.13.0, WSL, idle
machine)

```
bench_10k_hops: runs=9 min=197.5ms p50=218.6ms p95=229.7ms max=232.6ms seals=157 hops=10000
PASS: p50 218.6ms < 500ms
```

**Result:** p50 218.6 ms / p95 229.7 ms < 500 ms — 10,000 RFC 6962
Merkle-compacted hops + 157 hybrid mldsa65-ed25519 seals, zero WebCrypto
delegation. (A concurrent `cargo test` run during measurement inflated an
earlier sample to p50≈653 ms; the idle-machine re-run is the reported value.)

## 6. Workspace gates

- `cargo test --locked --workspace` — **0 failed** across all crates
  including `fuzz_corpus_replay` (1/1).
- `cargo clippy --locked --workspace --all-targets -- -D warnings` — clean,
  7 crates.
- `node web/check/tests/test_check.mjs` — **75/75**.
- `node --test web/app/tests/*.test.mjs` — **59/59**.
- `python3 scripts/preflight_audit.py --base main` — **5/5 PASS**.
- `python3 scripts/export_public_clean.py --source . --out <staging>` —
  **PASS** (files exported below in `## Result` / PR body).
- `Cargo.lock` — unchanged, 138 packages (the fuzz package declares its own
  `[workspace]`).

## 7. Wasm binary pins (unchanged this ticket)

- `qor_verify_wasm.wasm` 548,381 B, sha256
  `a6cadd01b7ea1068328539a1f9c38b5f54943fc461d657f80108e62994f94a20`
- `__stack_pointer` init = 524,288 (verified in binary global section)
- `check-core.js` sha256 `9c19cf4a0…` (pinned in `report.js` + trial README)

---

## Exit-Gate Scorecard

| Metric | Gate | Measured | Verdict |
|---|---|---|---|
| Rust/Wasm/PyO3/C99 drift | 0 | 0 (122 calls, 112 v2 + 34 v0, skipped=0) | PASS |
| qor-verify-rv64im size | ≤ 40,960 B | 29,742 B | PASS (structural kernel; crypto pull documented) |
| 10k-hop Wasm verify | p50 < 500 ms | p50 218.6 ms, p95 229.7 ms | PASS |
| Fuzz targets compile | 4 targets | 4/4 `cargo check` clean | PASS |
| libFuzzer run | run only if installed | cargo-fuzz absent on WSL | UNMEASURED (per ticket) |
| Deterministic replay | ≥10,000 iter, 0 panics | 10,000 × 4, panics=0 | PASS |
| Wasm linear-memory residual | 0 canary bytes | 0 (5 ops) | PASS (scope note §4) |
| preflight_audit.py | 5/5 | 5/5 PASS | PASS |
| export_public_clean.py | PASS | PASS | PASS |

**Phase 1 remains locked** pending META-MUSE independent sign-off on this
report and Con's approval.
