# Changelog

All notable changes to QorHub are documented in this file.

## [Unreleased]

### Added
- **Memory Ledger v0 (`qor.memory.ledger.v1`):** Append-only hash-chained agent memory ledger in `crates/qor-memory-ledger`, with payload-private `content_digest`s, provenance/taint at birth, fail-closed offline verification, rollback quarantine, taint-aware recall, and selective portable export. Default signatures use `mldsa65-ed25519-sha512`; `ml-dsa-65` is also accepted. Spec: `docs/specs/v2/QOR_MEMORY_LEDGER_V1.md`.

## [2.0.0-rc.2] - 2026-12-25

### Added
- **Phase 2A — Read-Only QorHub Inspector BYOK MCP Server (`qor-inspector-mcp`):** Added strictly read-only JSON-RPC stdio MCP server inside `crates/qor-mcp-proxy` exposing `inspect_bundle_v2`, `explain_check_ids`, and `list_failure_classes` (`readOnlyHint: true`), with authoritative `qor-verify-core` verdict locking, non-authoritative scrubbed BYOK commentary bound to emitted `check_id`s, hard bad-BYOK abstention (`MAX_BYOK_ATTEMPTS = 2`), bounded stdio framing, and a default-off closed-enum `FailureClassId` telemetry wall.
- **Wave W5 — 6-Backend Adversarial Harness & Open A2A Spec:** Added `docs/specs/v2/vectors/adversarial.v1.json`, CI mutation self-checks across verification backends, and the open `qor.lounge.inbox.v1` specification (`docs/specs/v2/QOR_LOUNGE_INBOX_V1.md` and `docs/specs/v2/schemas/qor.lounge.inbox.v1.schema.json`).
- **Wave W4 — Dual-Plane Taint-to-Sandbox Binding:** Added cross-account dual-plane taint-DAG propagation (`max(local, incoming)`) with fail-closed `QUARANTINE_TIER` downgrade bound directly to OS sandbox policy.
- **Wave W3 — Mandate Sandboxing, Chain Replay & MCP Tool Pinning:** Added OS-enforced mandate sandboxing, `parent_mandate_sha256` chain replay, non-widening attenuation checks, and SHA-256 MCP tool-schema pinning in `crates/qor-mcp-proxy`.
- **Wave W2 — Base-Pinned SoD Gate & Offline `qor.bundle.v2` `/check/`:** Added base-pinned separation-of-duties (`sod_gate`) enforcement and offline `qor.bundle.v2` support in `web/check/` (`connect-src 'none'`).
- **Wave W1 — Signed Git Outbox & Split-View Spine:** Added signed Git outbox transport (`crates/qor-lounge-a2a`, `crates/qorlounge-d`), C2SP witness checks, and split-view/rollback quarantine in `crates/qor-verify-core`.
- **Public Clean-Export Polish:** Exported `.cargo/config.toml` (`wasm32-unknown-unknown` stack size) and `CHANGELOG.md` in the clean public tree, guarded `solidity_contracts_static_audit` in `crates/qor-anchor/tests/rail_b_iotex_tests.rs` when `contracts/iotex/` is absent in public exports, and replaced internal seat labels in Wave W1 test fixtures with generic seat names.

## [2.0.0-rc.1] - 2026-12-24

### Added
- **Core v2 Kernel (`qor-verify-core`):** Shared `#![no_std]` Rust verification kernel supporting IETF RFC 10073 hybrid post-quantum signatures (`mldsa65-ed25519-sha512`), DSSE v2 envelopes, strict `Qor-JCS-v2` canonical JSON, `qorhub.kel.v2` key pre-rotation, Merkle session seals, RFC 9901 SD-JWT, hash-based STARK policy circuits, and graded machine verdicts.
- **Multi-Backend Parity (Gate 1):** Common differential corpus and comparator across Rust, Wasm (`qor-verify-wasm`), PyO3 (`qor-verify-py`), C99 ABI (`qor-verify-c`), RV64IM (`qor-verify-rv64im`), and cleanroom Go (`verifiers/go-cleanroom`).
- **OS Sandbox & Memory-Safety Gates (Gates 3–4):** Reproducible OS sandbox runner and scenario coverage, plus Miri, ASan/LSan, and `cargo-fuzz` memory-safety gates.
- **Offline Verifier & CLI/Action Tooling:** Static zero-upload `web/check/` browser verifier, `actions/qorhub-verify` offline GitHub Action, `qor.bundle.v1` packager, and Phase 1–3 reference packages.
