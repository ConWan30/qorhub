# QorHub Post-Quantum Transition Specification Draft (`qorhub.log.v0.7`)

- **Status:** Draft specification for future `qorhub.log.v0.7` (Task T-0188).
- **Compatibility:** Existing `qorhub.log.v0.4`, `qorhub.log.v0.5`, and `qorhub.log.v0.6` logs, merged packages, `contract.json` files, and `vectors/conformance.v0.json` remain untouched. Mixed `schema_version` values within one log remain rejected (`SCHEMA_VERSION_MIXED`).
- **Canonicalization:** `jcs-strict-v1` (RFC 8785 UTF-16-BE key sorting, LF `0x0A` only, zero CR `0x0D`, zero UTF-8 BOM, zero floats/exponents/`-0`/`NaN`/`Infinity`, zero duplicate keys, safe integer bounds `+/-(2^53 - 1)`).

---

## 1. Closed Suite Registry and Algorithm-Tagged Key Identifiers

In `qorhub.log.v0.7`, every `key_id` uses the format `<suite>:<64-hex>` where `<64-hex>` is strictly 64 lowercase hexadecimal characters (`[0-9a-f]{64}`), and `<suite>` MUST belong to the closed registry below. Any unknown suite, missing colon, uppercase hex, or wrong hex length is refused with `BAD_KEY_ID` (`REFUSE`).

| Suite | Component Algorithms | Class | Rank | Raw Pubkey Bytes | Raw Sig Bytes | `key_id` Suffix Meaning |
| --- | --- | --- | --- | --- | --- | --- |
| `ed25519` | `ed25519` | `C` (classical) | `0` | `32` | `64` | Raw 32-byte Ed25519 public key |
| `mldsa65` | `mldsa65` | `P` (pq-only) | `2` | `1952` | `3309` | `qorhub.keyid.v1` SHA-256 fingerprint |
| `mldsa87` | `mldsa87` | `P` (pq-only) | `2` | `2592` | `4627` | `qorhub.keyid.v1` SHA-256 fingerprint |
| `slhdsa-shake-192s` | `slhdsa-shake-192s` | `P` (pq-only) | `2` | `48` | `16224` | `qorhub.keyid.v1` SHA-256 fingerprint |
| `slhdsa-shake-256s` | `slhdsa-shake-256s` | `P` (pq-only) | `2` | `64` | `29792` | `qorhub.keyid.v1` SHA-256 fingerprint |
| `ed25519+mldsa65` | `ed25519`, `mldsa65` | `H` (hybrid) | `1` | `1984` (`32 + 1952`) | `3373` (`64 + 3309`) | `qorhub.keyid.v1` SHA-256 fingerprint |
| `mldsa87+slhdsa-shake-256s` | `mldsa87`, `slhdsa-shake-256s` | `P` (pq-only) | `2` | `2656` (`2592 + 64`) | `34419` (`4627 + 29792`) | `qorhub.keyid.v1` SHA-256 fingerprint |

### 1.1 Key Fingerprint Derivation (`qorhub.keyid.v1`)

For every suite except plain `ed25519`, the 64-hex suffix is the lowercase SHA-256 digest of:

```text
jcs_bytes({"domain":"qorhub.keyid.v1","pubkeys":{...},"suite":"<suite>"})
```

where `pubkeys` maps each component algorithm name in the suite to its lowercase hexadecimal public key of exact byte length (`2 * raw_pubkey_bytes`). Because `jcs-strict-v1` sorts object keys canonically in UTF-16-BE order, component map ordering is deterministic.

If a supplied `pubkeys` object has missing/extra keys, wrong hex length, or produces a fingerprint (or raw `ed25519` hex) that differs from `key_id`, verification fails closed with `PQ_KEY_FINGERPRINT_MISMATCH` (`REJECT`).

---

## 2. Exact `sigs` Component Set and Signing Domain

1. **Uniform `sigs` object:** Every `qorhub.log.v0.7` entry replaces the v0.6 string `sig` field with a `sigs` JSON object keyed by component algorithm name (for example `{"ed25519":"<128-hex>"}` or `{"ed25519":"<128-hex>","mldsa65":"<6618-hex>"}`).
2. **Exact component-set matching:**
   - The key set of `sigs` MUST equal the exact component set of the suite named by `entry.key_id` (bound by `trust_root` and `contract_pin`, never trusted from unverified header hints).
   - If `sigs` is a strict subset of the expected components and omits one or more PQ component algorithms (`mldsa65`, `mldsa87`, `slhdsa-shake-192s`, `slhdsa-shake-256s`), the verifier refuses with `PQ_SIG_STRIPPED` (`REJECT`).
   - Any other component-set discrepancy (extra component, unknown component, wrong algorithm pairing, or non-object `sigs`) refuses with `PQ_SIG_SET_MISMATCH` (`REJECT`).
3. **Domain separation and empty `ctx`:** Every component algorithm signs the identical byte string:

   ```text
   "qorhub.log.v0.7" || 0x00 || jcs_bytes(entry_without_sigs)
   ```

   with empty FIPS 204 / FIPS 205 context string (`ctx = b""`). Because `key_id` is inside `entry_without_sigs`, rewriting the suite identifier invalidates every component signature.
4. **Canonical byte enforcement:** Reordered JSON keys (such as `mldsa65` before `ed25519` in raw JSON bytes), duplicate keys, CRLF (`0x0D`), or UTF-8 BOM are refused at parse time via `jcs-strict-v1` (`NON_CANONICAL_BYTES`, `DUPLICATE_KEY`, `CR_FORBIDDEN`, `BOM_FORBIDDEN`; verdict `REFUSE`).
5. **Component verification:** Every component signature MUST have exact expected lowercase hex length and pass cryptographic verification against `pubkeys[alg]`. Any length/hex defect or failed signature check refuses with `PQ_SIG_INVALID` (`REJECT`).

---

## 3. Pinned Algorithm Policy (`qorhub.alg_policy.v0`)

### 3.1 Document Structure

An `alg_policy` document has exact top-level keys `{"schema": "qorhub.alg_policy.v0", "phases": [...]}`.

Each phase element in `phases` has exact keys:

| Field | Type | Rule |
| --- | --- | --- |
| `phase` | string | One of `"classical"` (rank `0`), `"hybrid"` (rank `1`), `"pq-only"` (rank `2`). Ranks MUST be non-decreasing across `phases`. |
| `effective_seq` | integer | Non-negative safe integer log height (`0 <= effective_seq <= 2^53 - 1`). MUST be strictly increasing across `phases`. Entry `seq == effective_seq` enters that phase. |
| `allowed_suites` | string[] | Non-empty distinct list of suites from the closed registry. Every listed suite MUST satisfy `rank(suite) >= rank(phase)`. |
| `require_seal` | boolean | Whether a valid dual-foundation sidecar seal is required in this phase. |
| `min_owner_class` | string | Minimum owner approval class: `"OWNER_CLASSICAL"` (rank `0`), `"OWNER_PQ_VIA_BROKER"` (rank `1`), or `"OWNER_PQ_NATIVE"` (rank `2`). |

Any structural, type, monotonicity, or suite-below-phase violation refuses with `PQ_POLICY_INVALID` (`REJECT`).

### 3.2 Pinning and Verifier Floor

- **Pin binding:** `contract_pin` carries `alg_policy_sha256`, which MUST equal `sha256(jcs_bytes(alg_policy))`. Mismatch or missing digest refuses with `PQ_POLICY_MISMATCH` (`REJECT`). Because v0.6/v0.7 permits only one `contract_pin` at `seq == 1` (`INTERFACE_SECOND_CONTRACT_PIN`), policy cannot be loosened mid-log.
- **Verifier floor:** A verifier MAY enforce a local `verifier_floor` (`qorhub.alg_policy.v0`). At every `seq >= floor_start`, the supplied `alg_policy` MUST have phase rank `>=` floor phase rank, `min_owner_class` rank `>=` floor `min_owner_class` rank, `require_seal == true` wherever the floor requires a seal, and `allowed_suites` a subset of the floor's `allowed_suites`. Any loosening refuses with `PQ_POLICY_LOOSENED` (`REJECT`).

### 3.3 Downgrade and Suite Rules

For an entry at log height `seq`, the active phase is the last phase with `effective_seq <= seq`:
- If `rank(entry_suite) < rank(active_phase.phase)`, refuse with `PQ_DOWNGRADE` (`REJECT`).
- Else if `entry_suite` is absent from `active_phase.allowed_suites`, refuse with `PQ_ALG_NOT_ALLOWED` (`REJECT`).

---

## 4. Owner Approval Classes and Fail-Closed Readiness Verdicts

Owner approval classes follow the graded model:
- `OWNER_CLASSICAL` (rank `0`): classical WebAuthn assertion only.
- `OWNER_PQ_VIA_BROKER` (rank `1`): classical owner WebAuthn assertion countersigned by a `BROKER` hybrid key over `(fields_digest, sha256(assertion_bytes))`.
- `OWNER_PQ_NATIVE` (rank `2`): ML-DSA WebAuthn assertion over `fields_digest`.

Readiness evaluation adds **zero new verdict strings** and reports strictly through the U0 7-value verdict enum (`ACCEPT`, `HOLD`, `REFUSE`, `REJECT`, `INCOMPLETE`, `PARTIAL`, `ERROR`). Only `ACCEPT` counts as a pass (`is_pass_verdict(v)` is `v == "ACCEPT"`).

The reference checker exposes two layered functions:
- `check_entry(...)`: verifies a complete entry end-to-end — `contract_pin` policy SHA-256 binding, optional `verifier_floor`, `key_id` syntax + lookup in caller-supplied `key_roster`, key fingerprint binding, exact `sigs` component set, all component signatures, policy downgrade/`allowed_suites` check using `suite` and `seq` derived from the checked entry, `owner_class`, and `require_seal`. Full `trust_root` log-chain roster extraction stays deferred to Stage 5 (`agent-hub-checker` integration).
- `evaluate_readiness(...)`: pure readiness decision over caller-supplied `(policy, seq, suite_name, owner_class, has_valid_seal, verifier_available)` inputs already validated by the other checks.

| Outcome / Refusal Code | U0 Verdict | Pass? | Trigger |
| --- | --- | --- | --- |
| `OK` | `ACCEPT` | Yes | In `check_entry`: pinned policy, optional floor, `key_id` lookup in `key_roster`, fingerprint, exact `sigs` set, component signatures, derived suite/`seq`, `owner_class`, and required seal all pass. In `evaluate_readiness`: readiness decision over already-validated `(policy, seq, suite_name, owner_class, has_valid_seal, verifier_available)` inputs passes. |
| `BAD_KEY_ID`, `NON_CANONICAL_BYTES`, `CR_FORBIDDEN`, `BOM_FORBIDDEN`, `DUPLICATE_KEY`, `FLOAT_FORBIDDEN`, `INT_OUT_OF_RANGE`, `NEGATIVE_ZERO_FORBIDDEN`, `NAN_OR_INFINITY_FORBIDDEN`, `JSON_PARSE_ERROR`, `CONTRACT_SCHEMA_INVALID` | `REFUSE` | No | Strict-JCS, parse, or key-id syntax refusal. |
| `PQ_DOWNGRADE`, `PQ_SIG_STRIPPED`, `PQ_SIG_SET_MISMATCH`, `PQ_SIG_INVALID`, `PQ_POLICY_MISMATCH`, `PQ_POLICY_INVALID`, `PQ_POLICY_LOOSENED`, `PQ_ALG_NOT_ALLOWED`, `PQ_KEY_FINGERPRINT_MISMATCH`, `PQ_OWNER_CLASS_BELOW_POLICY`, `VECTORS_MISMATCH` | `REJECT` | No | Cryptographic, signature-set, policy, pin, or owner-class rejection. |
| `PQ_SEAL_MISSING` | `INCOMPLETE` | No | Active phase sets `require_seal: true` and no valid seal is present. |
| `PQ_VERIFIER_UNAVAILABLE` | `ERROR` | No | Required PQ verification backend is missing or marked unavailable (never skipped). |
| `HOLD` / `PARTIAL` | `HOLD` / `PARTIAL` | No | Reserved U0 non-pass states; fail closed whenever returned by upstream gates. |

---

## 5. Conformance Vectors (`qorhub.pq_vectors.v0`)

`vectors/transition.v0.jsonl` contains 32 canonical JCS JSONL lines covering `key_id_check`, `fingerprint_check`, `strict_entry_bytes`, `sig_verify`, `policy_entry_check`, `policy_pin_check`, `policy_floor_check`, and `readiness_check` (including hybrid Ed25519-half modification `t29`, truncated ML-DSA-65 signature `t30`, wrong ML-DSA-65 key of matching length `t31`, and suite-prefix swap `t32`).

- **Public keys are EXAMPLE-ONLY:** Every public key committed in `vectors/transition.v0.jsonl` is a throwaway example-only key generated once by `scripts/generate_vectors.mjs`; zero private keys are retained or stored in the repository. Re-running `scripts/generate_vectors.mjs` generates fresh random keys and does not reproduce the committed vector bytes.
- **No external PQ KAT:** No external published known-answer test vector (such as NIST ACVP or RFC 8032) is included for ML-DSA or SLH-DSA in this pack; PQ signature vectors verify self-consistency of one Node/OpenSSL backend, while Ed25519 crosses libraries (generated by Node, checked by `pyca/cryptography`).

Executing the runner produces a canonical `qorhub.pq_vectors.result.v0` JCS document (`schema`, `vectors_schema`, `vectors_sha256`, `byte_rule`, `results[]`) whose SHA-256 digest (`vectors_digest`) is pinned in `vectors/transition.v0.sha256`. Passing `pin_path=None`, empty string, `"none"`, or a missing/mismatched pin refuses with `VECTORS_MISMATCH` (`REJECT`). (`run_vectors(verify_expected=False)` is internal/test-only and never exposed by the CLI.)

---

## 6. Resolution and Deferral of Section 10 Open Questions

From `ideas/2026-12-10-agent-hub-post-quantum.md` Section 10:

1. **Q1 (FIPS 204 `ctx` vs domain prefix) — Resolved:** Use empty `ctx` (`b""`) for FIPS 204 / FIPS 205 and carry domain separation in the signed prefix `"qorhub.log.v0.7\x00"`, matching RFC 9964 and cross-library support.
2. **Q2 (Lowercase hex vs base64url) — Resolved:** Keep lowercase hex (`[0-9a-f]+`) for all keys and signatures in `qorhub.log.v0.7` to stay consistent with v0.4–v0.6 canonical log fields. Measured size differences are documented in Section 7 (`ed25519+mldsa65` signatures use `6,746` hex chars vs `4,498` unpadded base64url chars).
3. **Q3 (`sigs` everywhere vs single `sig`) — Resolved:** Require the `sigs` object on all `qorhub.log.v0.7` entries, including classical `ed25519` entries (`{"ed25519":"<128-hex>"}`), for a single verification code path.
4. **Q4 / Q5 (Seal key custody, external witness anchor, and outside epoch clock) — Deferred:** Deferred to Stage 3 sidecar seal tooling (`qorhub.pqseal.v0`), which needs an explicit owner key-custody decision.
5. **Q6 (Role instance names vs role classes) — Deferred:** Deferred to Stage 5 package integration; `qorhub_pq` binds keys by `key_id` and `pubkeys` independently of role instance naming.
6. **Q7 (Future suites such as FIPS 206 FN-DSA) — Deferred:** The suite registry stays closed in v0.7; any future algorithm requires an explicit spec increment.

---

## 7. Measured Sizes and Cryptographic Dependencies

All sizes below were measured directly from generated keys, signatures, canonical hop entries, and 18-entry JSONL chains in `scripts/measured_sizes.json`:

| Metric | `ed25519` | `mldsa65` | `ed25519+mldsa65` |
| --- | --- | --- | --- |
| Raw public key bytes | `32` | `1952` | `1984` |
| Raw signature bytes | `64` | `3309` | `3373` |
| Public key hex chars | `64` | `3904` | `3968` |
| Public key base64url chars | `43` | `2603` | `2646` |
| Signature hex chars | `128` | `6618` | `6746` |
| Signature base64url chars | `86` | `4412` | `4498` |
| Single serialized hop (JCS bytes) | `1151` | `7641` | `7790` |
| 18-entry JSONL chain (bytes) | `20755` | `137575` | `140257` |

Additional registry primitives measured in `scripts/measured_sizes.json`:
- `mldsa87`: `2592` B pubkey (`5184` hex / `3456` b64u), `4627` B sig (`9254` hex / `6170` b64u).
- `slhdsa-shake-192s`: `48` B pubkey (`96` hex / `64` b64u), `16224` B sig (`32448` hex / `21632` b64u).
- `slhdsa-shake-256s`: `64` B pubkey (`128` hex / `86` b64u), `29792` B sig (`59584` hex / `39723` b64u).
- `mldsa87+slhdsa-shake-256s` (dual-foundation seal set): `2656` B pubkey (`5312` hex / `3542` b64u), `34419` B sig (`68838` hex / `45893` b64u).

### Cryptographic Runtime Components (Permissive Licenses Only, Snapshot Tested On)

The versions and binary hashes below are informational builder snapshot measurements ("tested on" values, also reproduced unchanged on Linux Node `v24.22.1` / OpenSSL `3.5.9` / `pyca/cryptography 43.0.0`). At verify time, `node` is resolved via `shutil.which("node")` on `PATH` and any Node `>= 24` whose OpenSSL executes ML-DSA-65 works; binary SHA-256 digests are audit metadata (`backend-info`), not enforced at verify time.

| Component | Tested On Version | License | Measured Builder Binary SHA-256 (informational) | Role |
| --- | --- | --- | --- | --- |
| `pyca/cryptography` (`_rust.pyd`) | `46.0.3` | `Apache-2.0 OR BSD-3-Clause` | `92f58bb4f01a75a0ef4dd9425dc2a96ddfe25fc93fd9dc11ea8f0d05b7a4f085` | Ed25519 signature verification |
| `Node.js` (`node.exe`) | `v24.13.0` | `MIT` | `d14ba95cdce1ef7dc9ad3ac74949ca5db38b27378ee30f30a23cf26f9e875a11` | `node:crypto` subprocess verifier (no `shell=True`) |
| `OpenSSL` (bundled in Node.js) | `3.5.4` | `Apache-2.0` | Bundled in `node.exe` above | ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-192s, SLH-DSA-SHAKE-256s |

---

## 8. What This Draft Does Not Claim

- **Not quantum-safe today:** Merged `qorhub.log.v0.6` logs still use classical Ed25519 signatures and classical WebAuthn assertions; this package is a future v0.7 transition draft and conformance test pack.
- **No cryptographic security assurance or certification:** Following NIST FIPS 204 / FIPS 205 and IETF draft conventions does not establish formal security, CMVP, FIPS 140-3, or CNSA 2.0 compliance.
- **No implementation validation or external KAT:** Matching the `qorhub.pq_vectors.result.v0` digest shows identical policy, key-id, signature-set, and readiness decisions on those 32 inputs; no external KAT (e.g. NIST ACVP or RFC 8032) is used for ML-DSA/SLH-DSA, and self-consistency does not validate cryptographic library internals. All committed public keys are EXAMPLE-ONLY with private keys discarded.
- **No wall-clock timestamp assurance:** Policy `effective_seq` is evaluated against log entry sequence height, and seal timestamps only bound existence by the time of signing under stated key-custody assumptions.
- **No novelty or patent claims:** Mechanisms in this draft build on published NIST standards and IETF individual drafts cited in `ideas/2026-12-10-agent-hub-post-quantum.md`.
