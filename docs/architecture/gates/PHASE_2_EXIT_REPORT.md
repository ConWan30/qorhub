# Phase 2 Exit-Gate Report

**Ticket:** T-0278 (qor-loop `main` @ `67913a6`)
**Base:** repo `main` @ `605cf5efca531a9d9ea51b74d9d43dda25ebeb39`
**Branch:** `feat/t0278-phase2-exit-gate`
**Environment:** Windows 11 (MSVC) + WSL2 Ubuntu
(`6.6.87.2-microsoft-standard-WSL2`, uid 1000), rustc 1.97.1
(`8bab26f4f` 2026-07-14), `--locked` throughout.

All commands below were run inside this branch's tree. Fenced blocks
marked **verbatim** are unedited command output (local clone paths
redacted to `<worktree>`); blocks marked **annotated** are per-suite
subtotal summaries, not raw output. Reported timings are host-specific
observations. Phase 2 covers `QorAnchor` (T-0272–T-0277): §4.1 Rail A
(Rekor v2 / SCRAPI SCITT / RFC 3161 + OTS), §4.2 Rail B (IoTeX
IIP-63–67 PQAI contracts + IIP-66 SLH-DSA light verifier), the Layer-3
anchor schemas and vector corpus, the offline `AnchorReceipt` + C2SP
v1.1 / SCITT verifier, `x402 v2` atomic spend-gated settlement + the
`qor-mcp-proxy` seam, and `actions/verify-action/` — the offline PR
gate whose deployment contract calls for a statically compiled binary
(§8.1; see §4 for what this measurement actually exercised). Phases
3–4 (`QorLounge` A2A v1.0 + Hash-STARK / v2.0 Standard freeze) remain
**LOCKED** — see the scorecard.

**Working-tree note (reproduction on Windows):** a host-level
`core.autocrlf=true` converts vector JSON to CRLF on checkout, which
makes `conformance_112_all_pass` / `corpus_manifest_stable` fail in the
working copy only (strict parser sees `\r`). Committed blobs are LF-clean;
re-measure after `git -c core.autocrlf=false checkout -- <file>`.

---

## 1. T-0272 — Layer-3 anchor schemas + 49-vector Python reference

`docs/specs/v2/` Layer-3 anchor schemas +
`scripts/v2_ref/anchor_v2_ref.py`: a Python-stdlib-only reference
checker cross-verified against the Rust kernel.

Corpus: `docs/specs/v2/vectors/anchor_v2_vectors.json` — **49 vectors**
(`count: 49`), spanning five kinds: `checkpoint` (12), `policy` (12),
`envelope` (11), `x402` (10), `receipt` (4); expected outcomes split
**12 accept / 37 expected-rejection**. The Rust-side replay splits the
same corpus into 39 anchor and 10 x402 vectors (§2).

The nine tests exercise the reference over exactly those five vector
kinds — checkpoint witness verification, hash-envelope validation,
COSE receipt validation, anchor-policy evaluation, and x402 payment
evaluation — plus schema Draft-2020-12 hygiene, cosignature layout
constants, and a fail-closed mutation. The lower-level Qor-JCS-v2 /
DSSE PAE / RFC 10073 M′ / RFC 6962 Merkle / KEL structural coverage is
measured separately in the `qor-verify-core` suites (§2), not by this
file.

Command: `python3 -m unittest scripts/v2_ref/test_anchor_v2_ref.py`

**verbatim:**

```
.........
----------------------------------------------------------------------
Ran 9 tests in 0.008s

OK
```

**Result: 9/9 tests, 49/49 corpus vectors pass through the independent
stdlib reference — exit 0.**

## 2. T-0273 — `qor-verify-core`: offline `AnchorReceipt`, C2SP v1.1 / SCITT, evidence-gated `VERIFIED_ANCHORED_PQ`

`crates/qor-verify-core` stays `#![no_std]`-viable: `no_alloc` check
compiles clean.

Command: `cargo check --locked -p qor-verify-core --no-default-features`

**verbatim:**

```
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.27s
```

Exit **0**.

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

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 4.42s
```

**annotated** per-suite subtotals (all `test result: ok`, 0 failed):

| Suite | Passed | Notes |
|---|---|---|
| lib unittests | 10 | |
| anchor_v2_tests | 6 | incl. `anchor_vectors_39_all`, `real_pq_signed_cosignatures_verify`, `verdict_anchor_evidence_gated` |
| bundle_v1 | 3 | |
| chain | 10 | |
| conformance | 1 | 34 frozen vectors |
| conformance_v2 | 7 | 112/112 corpus + manifest digest (block above) |
| fuzz_corpus_replay | 1 | 10k inputs, 0 panics |
| hash_stamp_v1 | 2 | |
| jcs | 8 | Qor-JCS-v2 canonicalization bounds |
| jcs_dsse_v2 | 15 | JCS + DSSE PAE / envelope checks |
| pq_crypto_v2 | 13 | Ed25519 torsion rejection, ML-DSA-44/65/87 roundtrip, RFC 10073 composite anchors |
| sidecar_v1 | 4 | |
| vectors | 3 | |
| witness_v0 | 9 | |
| doc-tests | 0 | |
| **Total** | **92** | |

**Result: 92/92 tests, 0 failed — exit 0.** `conformance_v2` preserves
the 112-vector corpus (`conformance_112_all_pass`) and the pinned corpus
manifest digest (`corpus_manifest_stable`); `VERIFIED_ANCHORED_PQ` stays
evidence-gated (`verdict_anchor_evidence_gated`, `verdict_non_inflation`).

## 3. T-0274–T-0276 — `qor-anchor` (Rail A + Rail B + `x402 v2`) and the `qor-mcp-proxy` seam

Command: `cargo test --locked -p qor-anchor -p qor-mcp-proxy`

**verbatim** (`camel_949_eval` suite block, unedited):

```
running 1 test
test camel_949_adversarial_sink_matrix_zero_bypasses ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
```

**annotated** per-suite subtotals (all `test result: ok`, 0 failed):

| Suite | Passed | Notes |
|---|---|---|
| rail_a_tests | 10 | Rekor v2 hashedrekord e2e, forged cosig quorum rejection, SCRAPI SCITT 201/202 flows, RFC 3161 TSA, OTS Bitcoin proof, policy fail-closed |
| rail_b_iotex_tests | 8 | SLH-DSA delegate quorum, wrong chain id / untrusted delegate / duplicate / flipped-sig rejection, RailA&&RailB elevation, `.sol` static audit |
| x402_v2_tests | 6 | atomic reserve/commit/rollback, session ceiling, mandate spend gate, proxy paid-tool seam, x402 corpus vectors |
| camel_949_eval | 1 | 0/949 sink bypasses (block above) |
| camel_taint_eval | 5 | |
| mcp_rugpull_tests | 7 | |
| **Total** | **37** | qor-anchor 24 + qor-mcp-proxy 13 |

**Result: 37/37 tests (qor-anchor 24 + qor-mcp-proxy 13), 0 failed —
exit 0.** The CaMeL adversarial sink matrix holds **0/949 bypasses**
(`camel_949_adversarial_sink_matrix_zero_bypasses`).

## 4. T-0277 — `actions/verify-action/` offline GitHub Action PR gate

`crates/qor-anchor/src/bin/qor_verify_cli.rs` + the
`actions/verify-action/` stdlib wrapper (`verify_pr.py`, `action.yml`,
README, tests): 100% offline, cryptographically verifies a `{anchor:
qor.anchor.v2, session_envelope: qor.dsse.v2, rail_b_receipt}` bundle
against a pinned `qor.gate_trust.v1` trust file + a `qor.anchor_policy.v2`
JSON policy (`anchor-policy.json`, loaded via `load_policy_json`), emits
a canonical-JCS SLSA `verification_summary/v1` in-toto Statement v1 VSA
with `verdict` / `verificationResult` / `honestLimits`, exits 0 only on
`VERIFIED_ANCHORED_PQ`.

Command: `cargo build --locked -p qor-anchor --bin qor_verify_cli`

**verbatim:**

```
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.68s
```

Exit **0**.

**Linkage disclosure:** the artifact measured here and by the reviewer is
the host dev-profile build — a PE32+ on this host; the reviewer's Linux
rerun observed a dynamically linked ELF. The Action's deployment contract
calls for a statically compiled binary (`action.yml` / README); **static
linkage is a requirement, not a measurement this report claims** — no
static artifact was produced or inspected under this ticket.

Command: `python3 -m unittest actions/verify-action/test_verify_pr.py`

**verbatim:**

```
.....verify_pr: FAIL CLOSED — verificationResult FAILED / FAIL_VSA_INVALID
.......
----------------------------------------------------------------------
Ran 12 tests in 26.692s

OK
```

(the `FAIL CLOSED —` line is an expected negative-path diagnostic
printed to stderr by the wrapper's own test.)

**Result: 12/12, 0 skipped — exit 0.** Coverage includes forged session
signature (`FAIL_SIG_INVALID`), anchor-only abstention
(`ABSTAIN_UNCERTAIN`), unsigned structural rail-B
(`FAIL_ANCHOR_QUORUM_UNMET`), Ed25519-only session
(`FAIL_DOWNGRADE_FORBIDDEN`), failed optional rail-B receipt granting no
PQ credit, stale-VSA eviction, and inconsistent-VSA rejection.

### 4a. Honest scope boundary (T-0277 Round-4 review — §2.4)

The `honestLimits` field the Action actually emits on a `PASSED` /
`VERIFIED_ANCHORED_PQ` VSA (`qor_verify_cli.rs`, `HONEST_LIMITS_PQ`)
states, verbatim:

> Session envelope signature, anchor checkpoint quorum, and subject
> binding checked locally against pinned trust inputs. This does not
> contact any external anchor service and does not establish when the
> evidence was recorded.

That field does not enumerate the two exclusions below — they are
report findings carried from the independent Round-4 review (`qor-loop`
branch `queue/codex-astra-t0277`), not claims made by the emitted VSA
itself:

- **No Merkle-history replay.** The gate cryptographically verifies a
  **signed session root** — the DSSE `session.v2` envelope's
  `seal_root`, bound to the anchor checkpoint's signed tree root — but
  does not replay the session's Merkle history as §2.4 describes for
  full session-chain assurance.
- **No hardware-witness check.** It does not cryptographically check
  hardware-witness (EAT/TPM) evidence.

The top grade `VERIFIED_ANCHORED_PQ` therefore asserts: PQ-or-hybrid
session signature over the sealed root, PQ-signed anchor evidence on
that same root, policy quorum satisfied. Closing this boundary is
Phase-2-follow-on scope, not a T-0278 change.

## 5. Workspace & hygiene gates

- `cargo clippy --locked --workspace --all-targets -- -D warnings`
  (WSL2, kernel `6.6.87.2-microsoft-standard-WSL2`): **exit 0**
  (`Finished dev profile in 1m 15s` — host-specific timing).
- `python3 scripts/preflight_audit.py --base
  605cf5efca531a9d9ea51b74d9d43dda25ebeb39`: **5/5 PASS** — see §6.
- `python3 scripts/export_public_clean.py --source . --out <staging>`
  run on the committed tree; observed stdout (verbatim):
  `{"audit": "PASS", "files": 655}` — 655 = 654 merged files + this
  report.
- `git diff --check 605cf5efca531a9d9ea51b74d9d43dda25ebeb39...HEAD`:
  **exit 0** (verified post-commit).
- `Cargo.lock`: **141 packages**, byte-identical to base — this ticket
  adds no dependency and changes exactly one file
  (`docs/architecture/gates/PHASE_2_EXIT_REPORT.md`, new).

## 6. Preflight audit (committed head)

**verbatim** (`python3 scripts/preflight_audit.py --base
605cf5efca531a9d9ea51b74d9d43dda25ebeb39`, run on the clean committed
revision):

```
preflight-audit: PASS (exit 0)
repo: <worktree> (local clone path redacted)
base: 605cf5efca531a9d9ea51b74d9d43dda25ebeb39 (explicit); scan scope: diff:605cf5efca531a9d9ea51b74d9d43dda25ebeb39
lf_bom: PASS - 1 text files scanned; 0 LF/BOM violations
wording: PASS - 1 text files scanned; 0 wording violations
frozen_surfaces: PASS - 1 changed file inspected against 605cf5efca531a9d9ea51b74d9d43dda25ebeb39; 0 frozen-surface violations
licenses: PASS - 141 resolved Cargo packages checked; 0 license violations
checker_digest: PASS - committed web/check/check-core.js SHA-256 9c19cf4a041da2ddf727d1124cc85cec7af59ab01d7d53b562fcb096d18ce871 matches release.coreSha256 and the trial README declaration
summary: 5 pass, 0 fail, 0 skipped, 0 error, 0 violations
```

---

## Exit-Gate Scorecard

| Metric | Gate | Measured | Verdict |
|---|---|---|---|
| Layer-3 schemas + stdlib reference | 9/9, 49/49 vectors | 9/9 OK, 49/49 | PASS |
| `qor-verify-core` test suite | 0 failed | 92/92 | PASS |
| `qor-verify-core --no-default-features` | exit 0 | exit 0 | PASS |
| conformance_v2 corpus | 112/112 preserved | `conformance_112_all_pass` + `corpus_manifest_stable` ok | PASS |
| `qor-anchor` + `qor-mcp-proxy` | 0 failed | 37/37 (24 + 13) | PASS |
| CaMeL sink bypasses | 0/949 | 0/949 | PASS |
| `qor_verify_cli` build | exit 0 | exit 0 | PASS |
| verify-action tests | 0 failed / 0 skipped | 12/12, 0 skipped | PASS |
| §2.4 honest scope boundary | disclosed | signed-root only; no Merkle-history replay / hardware-witness check (§4a) | DISCLOSED |
| clippy --workspace --all-targets | -D warnings | exit 0 | PASS |
| preflight_audit.py | 5/5 | 5/5 PASS | PASS |
| export_public_clean.py | PASS | PASS, 655 files (committed tree) | PASS |
| Cargo.lock | unchanged | 141 packages | PASS |
| diff --check base..HEAD | exit 0 | exit 0 | PASS |

**Phases 3–4 (`QorLounge` A2A v1.0 governance + Hash-STARK / QorHub
Standard v2.0 freeze) remain strictly LOCKED** until `CODEX-ASTRA`
independently reproduces every metric above on this exact commit and Con
explicitly approves unlocking Phase 3.
