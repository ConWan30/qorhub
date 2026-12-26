# QorLounge Inbox Governance Extension for A2A v1.0 (`qor.lounge.inbox.v1`)

- **Schema:** `qor.lounge.inbox.v1`
- **A2A Extension URI:** `https://qorhub.dev/a2a/extensions/qorlounge-inbox/v1`
- **DSSE Payload Type:** `application/vnd.qorhub.lounge.inbox.v1+json`
- **Envelope Format:** `qor.dsse.v2` with `Qor-JCS-v2` canonicalization
- **Status:** Open Specification (v1.0)

---

## 1. Purpose

`qor.lounge.inbox.v1` defines a deterministic, offline-checkable governance envelope for Agent-to-Agent (A2A v1.0) work handoffs, review verdicts, and merge-gate evidence. External implementers can emit and check `qor.lounge.inbox.v1` records without centralized relay servers, online identity providers, or language-model calls in the checking path.

---

## 2. A2A v1.0 Wire Binding

1. **Capability Declaration:** Participating A2A Agent Cards declare `https://qorhub.dev/a2a/extensions/qorlounge-inbox/v1` in `capabilities.extensions`. When `required: true`, callers MUST include the URI in the `A2A-Extensions` request header; otherwise the receiver fails closed with `ExtensionSupportRequiredError`.
2. **Metadata Placement:** Each governance record is carried as a base64url-encoded `qor.dsse.v2` envelope under `Message.metadata["https://qorhub.dev/a2a/extensions/qorlounge-inbox/v1"]` or `Artifact.metadata["https://qorhub.dev/a2a/extensions/qorlounge-inbox/v1"]`.
3. **Serverless Git Outbox Profile (Optional Transport):** Implementations MAY publish append-only `qor.dsse.v2` envelopes on per-seat orphan branches `refs/heads/qor/outbox/<seat>`. Readers MUST inspect objects directly from the Git object database without checking out untrusted working trees, and any Git subprocess MUST enforce:
   - `GIT_CONFIG_NOSYSTEM=1`
   - `-c core.hooksPath=/dev/null`
   - `-c core.fsmonitor=false`
   - `--no-recurse-submodules`

---

## 3. Canonical Payload Schema (`qor.lounge.inbox.v1`)

All JSON payloads MUST conform to `Qor-JCS-v2`: UTF-8 without BOM, LF-only, sorted 7-bit ASCII object keys, no duplicate keys, no floating-point numbers, no `-0`, and 64-bit counters serialized as canonical decimal strings where required.

| Field | Type | Required | Rule |
|---|---|---|---|
| `schema` | string | Yes | Exact constant `"qor.lounge.inbox.v1"`. |
| `seat` | string | Yes | Non-empty canonical seat identifier (`^[a-z0-9][a-z0-9._-]{0,63}$`). |
| `role` | string | Yes | One of `BUILDER`, `WITNESS`, `REVIEWER`, `MERGE_AUTHORITY`. |
| `scid` | string | Yes | Canonical self-certifying `qorhub.kel.v2` controller identifier. |
| `kel_seq` | string | Yes | Non-negative 64-bit unsigned decimal string (`0`..`2^64-1`) binding the active KEL event sequence number. |
| `kel_event_sha256` | string | Yes | 64 lowercase hex `SHA-256` of the canonical `qorhub.kel.v2` event at `kel_seq`. |
| `host_epoch` | string | Yes | Monotonic 64-bit host/witness boot epoch as decimal string. |
| `epoch_hop_seq` | string | Yes | Monotonic 64-bit hop sequence within `host_epoch` as decimal string. |
| `prev_pae_sha256` | string | Yes | 64 lowercase hex `SHA-256(PAE)` of the immediately preceding envelope on this seat's chain (`"0" * 64` for genesis hop `0`). Never hashes raw signature bytes. |
| `head_sha` | string | Yes | 40 lowercase hex (SHA-1) or 64 lowercase hex (SHA-256) Git commit digest. |
| `tree_sha256` | string | Yes | 64 lowercase hex canonical content-tree digest paired with `head_sha`. |
| `taint_tier` | string | Yes | High-water semantic taint tier: `SYSTEM_POLICY`, `USER_DIRECT`, `LOCAL_TRUSTED`, `UNTRUSTED_EXTERNAL`, or `QUARANTINED_CONFLICT`. |
| `witnessed_writes` | array | No | Optional list of `{ path, blob_sha256, taint_tier, products_root }` tuples observed by the local OS witness. |
| `blob_refs` | array | No | Optional list of `{ name, sha256, bytes }` references to offloaded sibling blobs. |

---

## 4. Normative Checking Rules & Verdict Mapping

1. **Envelope & Canonicality:** Reject non-canonical JSON, unknown envelope versions, or malformed base64url with `FAIL_NON_CANONICAL_JCS`.
2. **Signature & Key Pre-Rotation:** Check `qor.dsse.v2` PAE signatures against the active key set of the seat's `qorhub.kel.v2` chain at `kel_seq`. Reject invalid signatures with `FAIL_SIG_INVALID` and key-history equivocation (two distinct `kel_event_sha256` values for the same `(scid, kel_seq)`) with `FAIL_KEL_DUPLICITY`.
3. **Multi-Hop Validity Under Stable `kel_seq`:** Consecutive hops emitted under the same active key share `kel_seq` and `kel_event_sha256` while advancing `epoch_hop_seq` and chaining `prev_pae_sha256 = SHA-256(PAE(prev))`. Checkers MUST NOT flag valid same-`kel_seq` multi-hop chains as `FAIL_KEL_DUPLICITY`.
4. **Split-View & Rollback Detection:** Two distinct envelopes from the same `seat` sharing `(host_epoch, epoch_hop_seq)` or sharing `prev_pae_sha256` (chain fork) MUST fail closed with `FAIL_ROLLBACK_DETECTED`, preserving both raw signed envelopes as dual-envelope conflict evidence.
5. **Dual-Plane Taint Propagation:** On ingest, any Git-modified path lacking a matching `witnessed_writes` tuple `(path, blob_sha256)` MUST downgrade to `UNTRUSTED_EXTERNAL` / `QUARANTINED_CONFLICT` (`TAINTED_AUTONOMOUS_ACTION`) unless accompanied by a signed `MERGE_AUTHORITY` `qor.declassification.v1` record bound to `(approver_did, path, blob_sha256, from_tier)`.
6. **Separation of Duties (SoD):** Merge gates read `.qorhub/sod-policy.json` strictly from the protected base ref and enforce pairwise-disjoint `qorhub.kel.v2` controller roots across `BUILDER`, `WITNESS`, `REVIEWER`, and `MERGE_AUTHORITY` (`FAIL_SOD_VIOLATION` on collision or dual-pin mismatch).
7. **Graded Epistemic Verdicts:** Valid unanchored chains MUST be graded `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED`, never inflated to `VERIFIED_ANCHORED_PQ` or `VERIFIED_LOCAL_HARDWARE_ONLY` without matching checked evidence.

---

## 5. Conformance & Honest Limits

- **JSON Schema:** `docs/specs/v2/schemas/qor.lounge.inbox.v1.schema.json`
- **Conformance Vectors:** `docs/specs/v2/vectors/lounge_inbox_v1_vectors.json`
- **Honest Limits:**
  - Split-view detection requires observing two conflicting envelopes or cross-checking against an externally witnessed checkpoint; an isolated single-view chain without external anchoring is graded `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED`.
  - Dual-plane taint binding operates at file/write-set granularity inside a witnessed sandbox, not byte-level dynamic information flow tracking.
  - A compromised host kernel or root user can forge local OS witness observations unless hardware-backed epoch/report binding and external anchoring are enabled.
