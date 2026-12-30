# Memory Ledger v1 (`qor.memory.ledger.v1`)

**Status:** Experimental  
**Implementation:** [`crates/qor-memory-ledger`](../../../crates/qor-memory-ledger/)  
**Schemas:** [`qor.memory.ledger.v1`](schema/qor.memory.ledger.v1.schema.json), [`qor.memory.ledger.head.v1`](schema/qor.memory.ledger.head.v1.schema.json), [`qor.memory.ledger.export.v1`](schema/qor.memory.ledger.export.v1.schema.json)

Memory Ledger v0 is a factory-neutral, offline-verifiable cryptographic memory ledger for AI agents. It complements Agent Passport: the passport (or an action receipt) carries a single `memory_ledger_head` digest, while raw memory stays in a local private store. Integrity, provenance, and taint history remain verifiable without disclosing private contents.

This format does not change `qorhub.log.v0.6`, `qor-receipt/v0`, `qortrio.sidecar.v1`, or any other frozen public format.

## 1. Algorithms and thumbprints

QorHub v2's default signing suite is IETF RFC 10073 `mldsa65-ed25519-sha512` (`alg_id` 513). Memory Ledger v0 uses that suite by default. FIPS 204 `ml-dsa-65` (`alg_id` 258) is also accepted so a ledger can be signed with the same class of key Agent Passport v0 already uses in `ConWan30/qorhub-openfactory`.

Verification uses `qor-verify-core` (`pq::verify`). Hybrid signatures fail closed unless both the ML-DSA-65 and Ed25519 halves verify. There is no silent downgrade.

Signer identity is the v2 thumbprint:

```text
qorkey:sha256: || hex(SHA-256(u16_be(alg_id) || pk))
```

That binding is algorithm-specific. Agent Passport v0 currently uses `SHA-256(pk)` without the `alg_id` prefix; a passport that carries `memory_ledger_head` therefore binds the digest, while ledger verification still pins the ledger signer independently.

## 2. Canonicalization, hashes, and signatures

Entries are written as QorHub strict JCS (sorted keys, no floats, no duplicate keys, no trailing whitespace). Each `ledger.jsonl` line MUST be canonical.

```text
content_digest = SHA-256(canonical payload)
  JSON payloads  -> QorHub strict JCS bytes
  other payloads -> exact stored bytes

unsigned_message = "qor.memory.ledger.v1\0" || JCS(entry without sig)
entry_hash       = SHA-256(JCS(full signed entry))
memory_ledger_head = entry_hash of the tip
```

Genesis (`seq = 0`) sets `prev_hash` to JSON `null`. Every later entry sets `prev_hash` to the previous `entry_hash`. Sequence numbers are contiguous from 0. Timestamps are `YYYY-MM-DDTHH:MM:SSZ` and MUST NOT go backwards.

## 3. Payload privacy

The ledger never stores raw memory. Each `add` / `update` records `content_digest` plus metadata. The payload lives under `private/<content_digest>` on the local machine. A third party can verify the chain, signatures, and head without reading those files. Optional `--check-payloads` recomputes each digest against the local store and fails closed on mismatch or absence.

## 4. Operations

| `op` | Effect on the active view |
| --- | --- |
| `genesis` | Creates the ledger. No memory is active. |
| `add` | Inserts a new `entry_id`. |
| `update` | Replaces the active digest for an existing `entry_id`. Taint never decreases. |
| `revoke` | Removes `entry_id` from the active view. History stays. |
| `quarantine` | Marks `target_entry_id` and/or `target_seq` unusable. History stays. |

Provenance is recorded at birth: `source`, `taint`, `taint_label`, `signer`, `timestamp`. Known sources:

- `human-owner`, `verified-repo` — may be untainted
- `untrusted-web`, `untrusted-mcp`, or any `untrusted-*` token — MUST be tainted

`privacy` is `private` or `exportable`. `human-owner` defaults to `private`.

## 5. Fail-closed verification

A verifier MUST reject the ledger unless all of the following hold:

1. Every line is canonical `qor.memory.ledger.v1`.
2. `seq` is contiguous from 0.
3. Genesis `prev_hash` is `null`; later `prev_hash` equals the previous entry hash.
4. `signer` equals the v2 thumbprint of `alg` and `pk`.
5. `pk` matches a caller-pinned key. An unpinned or substituted key is `FORGED_SIGNER`.
6. The signature verifies under the declared suite.
7. Timestamps are well-formed and monotonic.
8. If a head is supplied, it equals the recomputed tip.
9. If payload checking is requested, every add/update digest matches the local store.

Modified entries, reordered entries, broken links, and forged signers fail closed.

## 6. Rollback and quarantine

Given a poisoned `entry_id` or timestamp, rollback:

1. Verifies the current chain.
2. Selects the first matching non-genesis entry as the poison point.
3. Reports the previous verified `memory_ledger_head` as the clean rollback state.
4. Appends a signed `quarantine` entry for every downstream sequence from the poison point onward.

The original entries remain in the audit log. Active recall excludes quarantined memories.

## 7. Taint-aware recall

Recall resolves the active view (not revoked, not quarantined). The result includes:

- the matching active records
- aggregate `tainted` — true if any recalled record is tainted
- `taint_source_digests` — content digests of those tainted records

A downstream gate or receipt that consumes the recall MUST inherit taint when `tainted` is true.

## 8. Selective portable export

Default export includes only active, untainted, `exportable` memories whose `source` is `human-owner` or `verified-repo`. Private, tainted, revoked, and quarantined memories stay out of the exported set.

The bundle carries the full signed chain as the inclusion proof back to `memory_ledger_head`. The chain is payload-free by construction, so the proof does not leak private memory text. `verify-export` re-verifies the chain, recomputes the head, and checks that every exported row matches the active view and the default policy.

## 9. Agent Passport plug-in

Agent Passport v0 binds an agent key, principal, and root capability. It does not need the raw memory. A passport predicate, stamp, or action receipt MAY carry:

```json
{
  "memory_ledger_schema": "qor.memory.ledger.v1",
  "memory_ledger_head": "<64 lowercase hex>"
}
```

A relying party verifies the passport as usual, then verifies the ledger offline against caller-pinned keys and checks that the recomputed tip equals `memory_ledger_head`. The passport remains a credential; the ledger remains the private memory commitment.

## 10. Honest limits

- A valid chain proves the recorded bytes were signed and linked. It does not prove the memory is true, complete, or safe to execute.
- Taint labels are signed claims made at write time. They do not remotely attest that every untrusted byte was disclosed.
- Rollback quarantines recorded downstream entries. It does not erase copies an agent already emitted elsewhere.
- Local private payloads are only as confidential as the host filesystem.
