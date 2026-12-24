# Phase 3 Exit-Gate Report

**Ticket:** T-0282 (qor-loop `main` @ `4a4f406d`)
**Base:** repo `main` @ `0607542eb35ea97da44adb6753687dc48b1a463a`
**Branch:** `feat/t0282-phase3-exit-gate-report`
**Environment:** Windows 11 (MSVC) + WSL2 Ubuntu, cargo 1.97.1
(Windows host, `c980f4866`), cargo 1.100.1 / rustc 1.100.1 (WSL2
clippy), Python 3.13.14, `--locked` throughout.

All commands below were run inside this branch's tree. Fenced blocks
marked **verbatim** are unedited command output (local clone paths
redacted to `<worktree>`); blocks marked **annotated** are per-suite
subtotal summaries, not raw output. Reported timings are host-specific
observations. Phase 3 covers `QorLounge` and the `QorTrio` showcase
(T-0279–T-0281): §5.1 A2A v1.0 extension registration, `A2A-Extensions`
negotiation and the PQ Agent Card profile, §5.2 the cryptographic
separation-of-duties commit gate and signed swarm-taint propagation,
§6.3 the QorTrio showcase (QorCap RFC 6962 Merkle session seals past
legacy caps, QorTime dual-signed RFC 10073 hybrid stamps, QorStream
C2PA BMFF sidecars), plus the Layer-4 schemas and adversarial vector
corpus. Phase 4 (§6.2 SD-JWT / Hash-STARK privacy proofs + §8.2
QorHub Standard v2.0 freeze) remains **LOCKED** — see the scorecard.

**Working-tree note (reproduction on Windows):** a host-level
`core.autocrlf=true` converts vector JSON and raw `include_bytes!`
fixtures to CRLF on checkout, which makes strict parsers see `\r` in
the working copy only. Committed blobs are LF-clean; this tree was
normalized by rewriting each `i/lf w/crlf` path from its index blob
(content byte-identical, `git status` clean afterwards). Re-measure
after `git -c core.autocrlf=false checkout .` or equivalent.

---

## 1. T-0279 — Layer-4 QorLounge schemas + 67-vector Python reference

`docs/specs/v2/schemas/` Layer-4 governance schemas — `qor.lounge.v1`
(the object carried under URI
`https://qorhub.dev/a2a/extensions/qorlounge-governance/v1` in
`Message.metadata` / `Artifact.metadata`), `qor.sod_policy.v1`
(registered root controller identities per seat, required roles,
high-risk path globs, x402 autonomous spend limit), `qor.swarm_taint.v1`
(CaMeL 5-level lattice fields + witness pin reference) — plus
`scripts/v2_ref/lounge_a2a_v1_ref.py`, a Python-stdlib-only reference
checker covering extension negotiation, the SoD commit gate, the
high-risk gate, swarm-taint join/ingest, and glob semantics.

Corpus: `docs/specs/v2/vectors/lounge_a2a_v1_vectors.json` — **67
vectors** (`count: 67`) across negotiation, SoD commit, policy,
high-risk, taint join, taint ingest/laundering, hop-depth and
structural-schema kinds; the same corpus replays through the Rust
crate in §2 (`corpus_all_67`).

Command: `python3 -m unittest scripts/v2_ref/test_lounge_a2a_v1_ref.py`

**verbatim:**

```
...........
----------------------------------------------------------------------
Ran 11 tests in 0.020s

OK
```

**Result: 11/11 tests — exit 0.** The suite replays all 67 corpus
vectors through the stdlib reference plus 8 mutation self-checks
(each flips a corpus verdict when a clause is weakened). Schema files
and corpus parse as strict JSON, LF-only, no BOM.

## 2. T-0280 — `crates/qor-lounge-a2a`: negotiation, SoD commit gate, swarm taint

Command: `cargo test --locked -p qor-lounge-a2a`

**verbatim** (`extension_tests` suite block, unedited):

```
running 5 tests
test negotiation_empty_uri_is_accepted_like_reference ... ok
test agent_card_jws_rejects_classical_alg ... ok
test controller_kel_lineage_binds_head_keys ... ok
test agent_card_jws_mldsa65_passes ... ok
test agent_card_jws_rejects_unpinned_kid_and_bad_sig ... ok

test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.13s
```

**annotated** per-suite subtotals (all `test result: ok`, 0 failed):

| Suite | Passed | Notes |
|---|---|---|
| lib unittests | 0 | |
| extension_tests | 5 | `required: true` unsupported caller → `ExtensionSupportRequiredError`; RFC 8785 JCS card minus `signatures`; JWS restricted to `ml-dsa-65` / `mldsa65-ed25519-sha512`; KEL lineage via `kel_v2` |
| sod_gate_tests | 22 | incl. `corpus_all_67` (the full T-0279 corpus through the Rust gate), real composite-signer positive/negative paths |
| swarm_taint_tests | 6 | witness-pinned ingest, lattice join, quarantine paths |
| doc-tests | 0 | |
| **Total** | **33** | |

Gate coverage called out by the ticket, mapped to test names:

- **Sybil / root-controller overlap rejection:**
  `sod_commit_rejects_shared_root_across_seats` (structural) and
  `sod_commit_signed_rejects_aliased_key_ids_sharing_one_public_key`
  (signed path — distinct `key_id`s resolving to one `(alg,
  public_key)` thumbprint can never satisfy two seats → `REJECT_SOD`;
  `sod_commit_signed_passes_aliased_labels_with_distinct_keys` is the
  distinct-key positive control). Plus
  `sod_commit_signed_rejects_reused_signer_across_seats` and
  `sod_commit_signed_rejects_wrong_seat_signer` (signer↔seat binding).
- **`TASK_STATE_AUTH_REQUIRED` high-risk hold:**
  `high_risk_gate_signed_pauses_without_approval_and_passes_low_risk`,
  `high_risk_gate_signed_rejects_*` (untrusted-signer, suite-mismatch
  and invalid-signature paths),
  `high_risk_gate_signed_completes_on_trusted_approval`
  (domain-separated `action_digest` checked against a trusted human
  signer before completion); malformed-path rejection:
  `is_high_risk_rejects_scalar_paths`,
  `is_high_risk_rejects_nonstring_and_empty_path_entries`,
  `glob_lf_cr_segments_cannot_evade` (LF/CR-in-segment bypass closed).
- **Swarm taint quarantine (tier-3 floor, `3: UNTRUSTED_EXTERNAL`; a
  local tier 4 is preserved, not lowered):** 6/6 `swarm_taint_tests` —
  four `ingest_signed_*` signed-path checks (successful join on a
  witness signature that checks out; quarantine on bad witness
  signature, DID mismatch, and crossed witness identities on two
  pins), the derived-state check
  (`joined_and_quarantined_states_are_unsigned_until_resigned`, which
  also exercises signed ingest), and a direct
  `verify_witness_signature` altered-tier rejection. The 67-vector
  corpus replay is structural: its `taint_ingest` cases call
  `ingest_swarm_taint` (labels/pins only), distinct from these
  signed-path checks. `join_swarm_taint` monotonic `max`-tier join
  with `allowed_readers` intersection and `hop_depth` advancement;
  derived states emitted `UNSIGNED_DERIVED` until a witness re-signs.

**Result: 33/33 tests, 0 failed — exit 0.**

## 3. T-0281 — `crates/qor-trio-showcase`: QorCap seals, QorTime stamps, QorStream sidecars

Command: `cargo test --locked -p qor-trio-showcase`

**verbatim** (`qorcap_merkle_seal` suite block, unedited):

```
running 7 tests
test entry_schema_gate_fails_closed ... ok
test inclusion_requires_exact_tree_boundary ... ok
test inclusion_boundary_positive_for_uneven_sizes ... ok
test inclusion_checks_fail_on_altered_segment_or_chunk ... ok
test compiles_past_legacy_caps_into_session_seal ... ok
test inclusion_checks_pass_for_sampled_leaves ... ok
test seal_record_rejects_wrong_state ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.64s
```

**annotated** per-suite subtotals (all `test result: ok`, 0 failed):

| Suite | Passed | Notes |
|---|---|---|
| qorcap_merkle_seal | 7 | 878 fMP4 segments + 640 `dualsense_edge` HID chunks (1518 leaves) compile into a `qor.session.v2` RFC 6962 seal past the legacy 16-entry / 64 KiB caps; audit-path inclusion checks on sampled leaves, altered-leaf rejection, exact tree-boundary enforcement; root `7547d227…` |
| qorstream_c2pa_sidecar | 3 | `qorstream.c2pa_sidecar.v1` emit + structural check for `c2pa.hash.bmff.v2`/`v3`; manifest-box exclusion gate fails closed on unrelated/nested/malformed xpaths |
| qortime_hybrid_stamp | 5 | `qortime.aux.hash_stamp.v2` dual-signed RFC 10073 `mldsa65-ed25519-sha512` — both halves must pass; optional `anchor` reference is evidence-only; verdict pinned `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED` (`absent_anchor_same_verdict_no_inflation`, `hybrid_stamp_checks_out_and_stays_unanchored`); legacy `hash_stamp.v1` path unchanged |
| **Total** | **15** | |

Command: `python3 showcase/qortrio/tests/test_showcase_fixtures.py`

**verbatim** (tail):

```
PASS - 1518 Merkle leaves, root 7547d22755a68be8..., stamp_id f7f3de2c62d61693...
```

The stdlib checker independently recomputes the RFC 6962 root, the
`stamp_id`, and `qorkey:sha256` thumbprints over the committed
fixtures — all consistent with the committed bytes — and runs the
schema/shape gates (43 printed `ok` checks, including the manifest
uuid-box exclusion rule, plus two trailing-newline assertions).

**Result: 15/15 Rust tests + stdlib fixture audit PASS — exit 0.**

**Honest limits (showcase README, carried into this report):**
re-encoding strips embedded C2PA manifests; soft bindings are
probabilistic leads rather than conclusive evidence; downstream
capture hashing cannot observe upstream pre-capture hardware
injection adapters (Titan Two / Cronus Zen / XIM Matrix class). The
showcase is read-only with respect to the QorCap / QorTime / QorStream
repositories; fixtures are synthetic — no private match data.

## 4. `qor-verify-core` kernel suite + conformance corpus (unchanged, re-measured)

Command: `cargo test --locked -p qor-verify-core`

**verbatim** (`conformance_v2` suite block, unedited):

```
running 7 tests
test verdict_non_inflation ... ok
test kel_duplicity_same_scid_seq ... ok
test kel_chain_linkage ... ok
test key_cache_expands_once_hits_thereafter ... ok
test seal_64_hop_enforcement ... ok
test corpus_manifest_stable ... ok
test conformance_112_all_pass ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 6.35s
```

**annotated** per-suite subtotals (all `test result: ok`, 0 failed):

| Suite | Passed | Notes |
|---|---|---|
| lib unittests | 10 | |
| anchor_v2_tests | 6 | |
| bundle_v1 | 3 | |
| chain | 10 | |
| conformance | 1 | 34 frozen vectors |
| conformance_v2 | 7 | 112/112 corpus + manifest digest (block above) |
| fuzz_corpus_replay | 1 | 10k inputs, 0 panics (14.50s host timing) |
| hash_stamp_v1 | 2 | |
| jcs | 8 | |
| jcs_dsse_v2 | 15 | |
| pq_crypto_v2 | 13 | 106.10s host timing (SLH-DSA roundtrips) |
| sidecar_v1 | 4 | |
| vectors | 3 | |
| witness_v0 | 9 | |
| doc-tests | 0 | |
| **Total** | **92** | |

**Result: 92/92 tests, 0 failed — exit 0.** The kernel is byte-unchanged
since the Phase 2 gate; `conformance_112_all_pass` and
`corpus_manifest_stable` hold, and `verdict_non_inflation` keeps the
graded verdicts honest (unanchored chains cannot reach the anchored
top grade).

## 5. Honest scope boundary — carried forward from Phase 2 §4a (Standard §2.4)

No merged Phase-3 ticket touched the `actions/verify-action/` PR gate
or the CLI's emitted `honestLimits`; the Phase 2 §4a boundary is
carried forward unchanged:

- **Signed-root binding only.** The gate checks the DSSE
  `session.v2` envelope's `seal_root` bound to the anchor
  checkpoint's signed tree root. It does **not** replay the session's
  Merkle history as §2.4 describes for full session-chain assurance.
- **No hardware-witness check.** It does not cryptographically check
  hardware-witness (EAT/TPM) evidence.

The emitted `honestLimits` copy (unchanged): "Session envelope
signature, anchor checkpoint quorum, and subject binding checked
locally against pinned trust inputs. This does not contact any
external anchor service and does not establish when the evidence was
recorded." Closing the boundary remains follow-on scope, not a T-0282
change.

Related honest limits that are new in Phase 3:

- **QorStream C2PA leg** — see §3: re-encode stripping, probabilistic
  soft bindings, upstream pre-capture injection invisible to
  downstream hashing.
- **`qor-lounge-a2a` signed paths** bind signers to registered seat
  `key_ids` / root controllers and to pinned witnesses; they do not
  establish live a2aproject extension-registry membership (no registry
  submission is part of this phase).

## 6. Workspace & hygiene gates

- `cargo clippy --locked --workspace --all-targets -- -D warnings`
  (WSL2, cargo/rustc 1.100.1): **exit 0** (`Finished dev profile in
  47.27s` — host-specific timing; workspace crates only rebuilt on the
  shared dep cache).
- `python3 scripts/preflight_audit.py --base
  0607542eb35ea97da44adb6753687dc48b1a463a`: **5/5 PASS** — see §7.
- `python3 scripts/export_public_clean.py --source . --out <staging>`
  run on the committed tree; annotated summary of stdout (selected
  fields only; the full output also carries `areas` and
  `updated_export_pins`): `{"audit": "PASS", "files": 681}` —
  681 = 680 merged files + this report.
- `git diff --check 0607542eb35ea97da44adb6753687dc48b1a463a...HEAD`:
  **exit 0** (measured post-commit).
- `Cargo.lock`: **143 packages**, byte-identical to base — this ticket
  adds no dependency and changes exactly one file
  (`docs/architecture/gates/PHASE_3_EXIT_REPORT.md`, new).

## 7. Preflight audit (committed head)

**verbatim** (`python3 scripts/preflight_audit.py --base
0607542eb35ea97da44adb6753687dc48b1a463a`, run on the clean committed
revision):

```
preflight-audit: PASS (exit 0)
repo: <worktree> (local clone path redacted)
base: 0607542eb35ea97da44adb6753687dc48b1a463a (explicit); scan scope: diff:0607542eb35ea97da44adb6753687dc48b1a463a
lf_bom: PASS - 1 text files scanned; 0 LF/BOM violations
wording: PASS - 1 text files scanned; 0 wording violations
frozen_surfaces: PASS - 1 changed file inspected against 0607542eb35ea97da44adb6753687dc48b1a463a; 0 frozen-surface violations
licenses: PASS - 143 resolved Cargo packages checked; 0 license violations
checker_digest: PASS - committed web/check/check-core.js SHA-256 9c19cf4a041da2ddf727d1124cc85cec7af59ab01d7d53b562fcb096d18ce871 matches release.coreSha256 and the trial README declaration
summary: 5 pass, 0 fail, 0 skipped, 0 error, 0 violations
```

---

## Exit-Gate Scorecard

| Metric | Gate | Measured | Verdict |
|---|---|---|---|
| Layer-4 schemas + stdlib reference | 11/11 tests, 67/67 vectors | 11/11 OK, 67/67 | PASS |
| `qor-lounge-a2a` test suite | 0 failed | 33/33 (5 ext + 22 sod + 6 taint) | PASS |
| lounge corpus through Rust gate | 67/67 | `corpus_all_67` ok | PASS |
| SoD gate — Sybil root-controller rejection | shared root / aliased key material rejected | `sod_commit_rejects_shared_root_across_seats`, `sod_commit_signed_rejects_aliased_key_ids_sharing_one_public_key` | PASS |
| SoD high-risk hold | `TASK_STATE_AUTH_REQUIRED` until trusted PQ approval over `action_digest` | `high_risk_gate_signed_*` 5 paths | PASS |
| swarm taint quarantine | missing/invalid/unpinned → tier-3 floor (tier 4 preserved) | 6/6 `swarm_taint_tests` (4 `ingest_signed_*` + derived-state + direct signature check); corpus `taint_ingest` structural | PASS |
| `qor-trio-showcase` test suite | 0 failed | 15/15 (7 + 5 + 3) | PASS |
| QorCap seal past legacy caps | > 16 entries / > 64 KiB | 1518 leaves, inclusion boundary enforced | PASS |
| QorTime hybrid stamp | dual RFC 10073, anchor evidence-only | 5/5, verdict stays `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED` | PASS |
| QorStream C2PA sidecar | emit + structural check, manifest exclusion | 3/3 | PASS |
| showcase fixture audit (stdlib) | exit 0 | PASS, 1518 leaves, roots/thumbprints match | PASS |
| `qor-verify-core` test suite | 0 failed | 92/92 | PASS |
| conformance_v2 corpus | 112/112 preserved | `conformance_112_all_pass` + `corpus_manifest_stable` ok | PASS |
| §2.4 honest scope boundary | disclosed | signed-root only; no Merkle-history replay / hardware-witness check (§5) | DISCLOSED |
| clippy --workspace --all-targets (WSL2) | -D warnings | exit 0 | PASS |
| preflight_audit.py | 5/5 | 5/5 PASS | PASS |
| export_public_clean.py | PASS | PASS, 681 files (committed tree) | PASS |
| Cargo.lock | unchanged | 143 packages | PASS |
| diff --check base..HEAD | exit 0 | exit 0 | PASS |

**Phase 4 (§6.2 SD-JWT / Hash-STARK privacy proofs + the §8.2 QorHub
Standard v2.0 freeze) remains strictly LOCKED** until `CODEX-ASTRA`
independently reproduces every metric above on this exact commit and
Con explicitly signs off on unlocking Phase 4.
