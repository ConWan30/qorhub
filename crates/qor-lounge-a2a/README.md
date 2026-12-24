# qor-lounge-a2a

Layer 4 (`QorLounge`) A2A v1.0 governance extension middleware for
QorHub v2 (spec §§5.1–5.2). Semantics are identical to the stdlib
reference at `scripts/v2_ref/lounge_a2a_v1_ref.py` and replay all 67
adversarial vectors from
`docs/specs/v2/vectors/lounge_a2a_v1_vectors.json`.

## Surfaces

- `extension` — `AgentCard.capabilities.extensions[]` and
  `A2A-Extensions` header negotiation for
  `https://qorhub.dev/a2a/extensions/qorlounge-governance/v1`.
  Required-extension failures fail closed with
  `ExtensionSupportRequiredError`; core `TASK_STATE_*` states are
  never altered.
- `agent_card` — PQ Agent Card profile: RFC 8785 JCS over the card
  excluding `signatures`, RFC 7515 JWS restricted to `ml-dsa-65` or
  `mldsa65-ed25519-sha512`, optional ioID/KERI KEL lineage via
  `qor_verify_core::kel_v2`.
- `sod_gate` — `qor.sod_policy.v1` validation, `qor.lounge.v1` seat
  records, the SoD commit gate (at least three distinct `qor.dsse.v2`
  attestation roles bound to one `artifact_sha256`, disjoint root
  controller identities, and every verified signer keyid authorized
  by that seat's registered `key_ids` — one signing key can never
  establish two seats, with disjointness enforced on verified key
  material so aliased key_ids resolving to one public key reject), and
  the high-risk gate that holds governed
  transitions in `TASK_STATE_AUTH_REQUIRED` under a domain-separated
  `action_digest` until an out-of-band PQ approval signs the exact
  bytes. `check_high_risk_gate_signed` is the production completion
  gate: `approver_did` resolves to a trusted human's pinned key and
  the declared suite must match that key before the signature counts.
- `swarm_taint` — `qor.swarm_taint.v1` vector verification against a
  pinned `qor-witnessd` keyring, monotonic lattice join
  (`max(local, incoming)` tier, `allowed_readers` intersection), and
  quarantine of missing, invalid, unpinned, or regressed vectors to
  `UNTRUSTED_EXTERNAL`. Signed ingest resolves the claimed
  `witness_key_id` label **and** `witness_did` to the authorized
  signing key — crossed identities quarantine — and derived
  (joined/quarantined) state is marked `UNSIGNED_DERIVED` until a
  witness re-signs it.

All `governance_sig_dsse` / `witness_sig_dsse` envelopes are
`qor.dsse.v2`: `pq::verify` over the PAE runs before the payload JSON
is parsed, a signature counts only when its `keyid` is pinned in the
caller-supplied `KeyRing`, and the verified signer keyids are bound to
the seat / witness identity that authorized them — never accepted as
an anonymous ring member.

## Dependencies

`qor-verify-core` (JCS, DSSE PAE, `pq::verify`, `kel_v2`) and
`qor-witnessd` (single CaMeL taint lattice via `mandate::TAINT_LEVELS`
— shared with `qor-mcp-proxy`, no second lattice). No network I/O.
