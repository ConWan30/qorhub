# qor-verify-core

`qor-verify-core` is the shared `#![no_std]` (`alloc`) Rust verification kernel for QorHub. It provides one implementation for:

- strict float-free RFC 8785 JSON Canonicalization Scheme parsing and serialization;
- UTF-16 code-unit object-key ordering;
- `ed25519:<64-hex>` key identifier validation;
- strict Ed25519 signature verification;
- canonical `qorhub.log.v0.6` line validation, sequence ordering, `prev_hash` linking, and signature verification;
- execution of the pinned `ideas/agent-hub-contract/vectors/conformance.v0.json` conformance vectors.

The library has no sockets, HTTP client, filesystem access, wall-clock dependency, or `std` requirement. Integration tests use `std` only to read pinned fixtures from the repository checkout.

## Kernel scope: what `verify_log_chain` does and does not verify

`verify_log_chain` verifies only the cryptographic chain kernel:

1. every line is strict canonical JCS bytes;
2. `seq` is contiguous from zero;
3. every `prev_hash` matches the prior canonical line hash;
4. each entry's exact `(role, key_id)` pair is present in the caller-supplied trusted set;
5. each strict Ed25519 signature verifies over `qorhub.log.v0.6\0 || JCS(entry without sig)`;
6. the log ends after a complete LF-terminated line.

It deliberately does **not** implement the full `qorhub_replay` verdict path. The caller or full checker remains responsible for:

- seq-0 `trust_root` shape and trust-root pinning;
- deriving authorized role keys from the pinned trust root rather than trusting caller input;
- full envelope/body schema and entry-type validation;
- monotonic `ts_ms`, maximum line bytes, and maximum entry counts;
- the v0.6 INTERFACE gate;
- PARTIAL/INCOMPLETE verdicts when whole tail lines are absent.

Therefore `Ok(hashes)` means only that this kernel's cryptographic chain checks passed. It is not, by itself, an operational `ACCEPT` verdict.

## Error model

Untrusted input returns structured `VerifyError` variants with deterministic string codes. JCS/contract-vector codes match `qorhub_contract` (`DUPLICATE_KEY`, `FLOAT_FORBIDDEN`, `INT_OUT_OF_RANGE`, `NON_CANONICAL_BYTES`, `BAD_KEY_ID`, `CONTRACT_BAD_EXIT_CODE`, and related codes). Chain replay uses checker-aligned names where straightforward: `SEQ_GAP`, `CR_IN_LOG`, `NON_CANONICAL_LINE`, and `PARSE_ERROR`.

Intentional remaining differences from full `qorhub_replay` are documented rather than hidden:

- signature-pre-check and ordinary signature failure both surface as `BAD_SIGNATURE` in this kernel;
- trusted role/key input is caller-supplied, so mismatch is `INTERFACE_ROLE_KEY_MISMATCH` rather than trust-root-specific `KEY_NOT_IN_TRUST_ROOT`;
- a missing final LF is `TRUNCATED_LOG`; the full checker may treat an otherwise complete unterminated final line differently while constructing higher-level verdicts.

The parser and verifier do not intentionally panic on untrusted input.

## License and dependency posture

The crate is Apache-2.0. Direct dependencies are `ed25519-dalek` (BSD-3-Clause) and `sha2` (MIT OR Apache-2.0). The committed `Cargo.lock` is audited before publishing so transitive dependencies remain within MIT, Apache-2.0, BSD, ISC, or Unicode-3.0 licenses.
