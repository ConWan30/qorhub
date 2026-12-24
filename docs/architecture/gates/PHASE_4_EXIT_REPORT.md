# Phase 4 Exit-Gate Report

> **Status:** FINAL SCORECARD DRAFT — Gates 1–5 **CLOSED / PASS** on private `main`. Release hygiene **PASS** on the merged tree. Public `v2.0.0-rc.1` export remains **LOCKED**.
> **Ticket:** `T-0286` (QorGate §8.2 freeze scorecard)
> **Prepared:** 2026-12-24
> **Private Repo Baseline:** private engineering `main` @ `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`
> **Public Repo Baseline (Locked):** `ConWan30/qorhub` `main` @ `9a94670f005fa7313b6faa28a72dcaa24a7b9212` — **LOCKED**
> **Spec Reference:** `docs/architecture/QORHUB_V2_STANDARD.md` §8.2 — All 5 Go/No-Go Release Gates for `v2.0.0-rc.1` Freeze
> **Prior Historical Baseline:** NO-GO Round 2 report merged on private `main` @ `4fc3bafd2f33c19df67be69345e28902f8d4c646` (PR #108, `T-0286`)
> **Pre-staged draft source:** `qor-loop` `docs/PHASE-4-EXIT-REPORT-DRAFT.md` prepared at `849b2021eb15dd3743177986d21ed2760ead7b18`
> **Round 1 remediation:** QORPROOF-A `CHANGES_REQUESTED` on `b949677c`; this revision merges `origin/main` @ `336b1ff53cca812ec8d89174ed4d3f74a17d8a53` (PR #117)

This revision replaces the Round 2 NO-GO draft. Gate measurements that QorGate did not re-execute in this scorecard run are labeled with their original evidence SHA or **UNMEASURED**. No CI run URL or count is invented.

---

## 1. Executive Summary

All five §8.2 release gates are **CLOSED on private `main`** at `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`:

- Gate 1 (multi-backend differential parity) closed by `T-0290` / `T-0294`.
- Gate 2 (authoritative and adversarial vectors) closed on the committed corpus.
- Gate 3 (OS sandbox / AgentDojo) closed by `T-0291`.
- Gate 4 (memory safety, zeroization, fuzzing, dependency audit) closed by PR #112 (`T-0292`) merged at `5ada416f838d8b360e1f4c459b4b45dd0980b11f`, plus the already-closed `T-0289` dependency-audit sub-gate. Optional Gate 4 polish landed in PR #117.
- Gate 5 (independent Go clean-room checker) closed by `T-0284` / `T-0288`.

Release hygiene on `main` @ `336b1ff53cca812ec8d89174ed4d3f74a17d8a53` plus this report revision is a **0-blocker clean export**. PR #117 (`chore/pre-rc1-wording-and-gate4-polish`, reviewed HEAD `b771f0ecca8f5f6a7aedefbd08e6b9111049bc2a`) is **MERGED** at `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`. That merge cleared the 3 remaining wording-filter files (`crates/qor-verify-c/src/lib.rs`, `ideas/agent-hub-pq/SPEC-v0.7-draft.md`, `web/check/tests/test_check.mjs`) and landed the 3 optional Gate 4 SHOULDs + 1 nit. This `T-0286` replacement already cleared the Round 2 report wording-filter match.

Public `ConWan30/qorhub` `v2.0.0-rc.1` stays **LOCKED** until this `T-0286` PR merges after `QorProof` SHA-pinned approval, a clean 0-blocker `export_public_clean.py` dry-run is confirmed on the merged `main`, and ConWan30 gives explicit publication go-ahead.

---

## 2. §8.2 Release Gate Evidence Matrix

### Gate 1 — Multi-Backend Differential Parity (**CLOSED on `main`**)
- **Ticket / PRs:** `T-0290` (PR #111, merged `a2cbe5d`) + `T-0294` (PR #116, squash-merged into `main` @ `849b2021eb15dd3743177986d21ed2760ead7b18`). Gate 1 evidence remains on `main` after the later PR #112 merge to `5ada416f838d8b360e1f4c459b4b45dd0980b11f` and the PR #117 merge to `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`.
- **Independent Review:** Account B `QORPROOF` Round 2 **APPROVED** at HEAD `3a2fa9397616af8bb8f932eb1dfa7a9828e723ed` (`0 BLOCK`, all 5 Round 1 nits resolved, 0 compiler warnings).
- **CI Run Evidence:** `phase4-parity` run `51552847807` on reviewed HEAD `3a2fa9397616af8bb8f932eb1dfa7a9828e723ed` — **success** (QorGate confirmed the run object; job-level 4/4 green is carried from the pre-staged draft).
- **Measured Parity (carried from Gate 1 close):** `PARITY PASS` across **7/7 backends** (native Rust `x86_64`, native Rust `aarch64`, `wasm32-unknown-unknown`, PyO3, independent Python stdlib + OpenSSL 3.5 `libcrypto` signed SD-JWT replay, C99 FFI, `riscv64im` `no_alloc` QEMU) × **166/166 cases**, `0` problems.
- **RV64IM Binary Budget (carried):** `check_rv64im_size.py` = `29,894 / 40,960` bytes, `0` compiler warnings.
- **QorGate re-execution of the 7-backend corpus:** **UNMEASURED** (no package installs; scorecard run).
- **Frozen Surfaces:** `0` edits on this ticket (`contracts/` untouched; `seal.rs`, `hand_timeline.v0.jsonl`, and `receipt.v0` / `qor-receipt/v0` are absent from this tree).

### Gate 2 — Authoritative Standards & Adversarial Cryptographic Vectors (**CLOSED on `main`**)
- **Tickets / PRs:** `T-0283` (PR #104, `ceb9b854`, RFC 9901 SD-JWT), `T-0285` (PR #106, `da468447`, Hash-STARK `qor.stark_policy.v2`), `T-0286` baseline (`4fc3bafd2f33`), hardened by `T-0294` SoD glob fix (PR #113, `f7c7093`) and `T-0295` parser DoS/overflow hardening (PR #114, `62bac34`).
- **Measured Corpus Coverage (carried from prior green closes; QorGate re-execution UNMEASURED):**
  - `conformance_v2` (NIST ACVP FIPS 204/205, IETF RFC 10073 composite, 14 Ed25519 small-order/non-canonical rejection vectors, RFC 8785 UTF-16 astral/lone-surrogate vectors, RFC 6962 / C2SP v1.1.0 / RFC 9942 COSE Receipt vectors, KERI duplicity fork vectors): **112/112** + `corpus_manifest_stable`.
  - Frozen v0 `conformance`: **34/34**.
  - Hash-STARK `qor.stark_policy.v2` (`stark_policy_v2_tests`, including FRI fold/transition/terminal-constancy mutation vectors): **40/40** corpus rows inside **11/11** tests.
  - RFC 9901 SD-JWT signed + adversarial replays: `sd_jwt_v2` **14/14** (kernel), `sd_jwt_v2_wasm` **6/6** (Wasm), `test_sd_jwt_v1_ref.py` **10/10** (Python stdlib ref), plus full signed replay across all 54 `sdjwt:*` cases in Gate 1 `phase4-parity`.
  - Layer-4 QorLounge governance (`sod_gate_tests`, Python `test_lounge_a2a_v1_ref.py`, Go `lounge-a2a-v1`): **67/67** vectors.
  - GitHub Action PR gate (`actions/verify-action`): **12/12** tests passing.

### Gate 3 — OS Sandbox Escape & AgentDojo Policy Eval Harness (**CLOSED on `main`**)
- **Ticket / PR:** `T-0291` (PR #115, squash-merged into `main` @ `139fb7feea28c126710faba5c5503b7235569703`).
- **CI Run Evidence:** `phase4-sandbox` run `51526566592` — **success** (QorGate confirmed the run object). Carried job evidence from Gate 3 close: **4/4 green**, including `sandbox-windows` (**14/14** passing on Windows LPAC AppContainer + Job Object), paired native-vs-confined Linux Landlock + `fanotify` controls, and CaMeL 949-attack AgentDojo baseline (**0/949** bypasses, 0 false denies) + MCP rug-pull (**7/7**).
- **Superseded Ticket Note:** `T-0293` (MyTurn local Windows validation) is marked **SUPERSEDED** per Con's Option A decision following green CI `sandbox-windows` (14/14) on PR #115.
- **QorGate re-execution of the sandbox harness:** **UNMEASURED**.

### Gate 4 — Memory Safety, Zeroization, Fuzzing & Dependency Audit (**CLOSED on `main`**)
- **Status:** **CLOSED** on `main`. Gate 4 closed at `5ada416f838d8b360e1f4c459b4b45dd0980b11f`; optional polish merged at `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`.
- **PR / merge:** PR #112 (`T-0292`) merged into `main` at `5ada416f838d8b360e1f4c459b4b45dd0980b11f`.
- **Reviewed HEAD SHA:** `2dc91b7302036f123dadaa734a27a9c74f5945eb`.
- **Independent review:** `QORPROOF-A` `APPROVE` (0 blocking, 3 non-blocking SHOULDs, 1 nit), as recorded for this `T-0286` scorecard against reviewed HEAD `2dc91b7302036f123dadaa734a27a9c74f5945eb`.
- **Account A local Gate 4 run:** `20/20 PASS` (`summary.json` SHA-256 `766d644e8b5bed190aa839e35909649f139d388db38c30f823ccc7c57b87889e`). QorGate did not re-run the 20-job harness (no package installs).
- **Dependency audit sub-gate:** `T-0289` (PR #110, `f70593dd`) — 0 known vulnerabilities; added `scripts/check_release_audit.py`. QorGate re-execution of `cargo audit` is **UNMEASURED** (`cargo-audit` is not installed on this scorecard host; no install performed).
- **`phase4-safety` CI:** **UNMEASURED**. QorGate observed workflow run `51622111977` on reviewed HEAD `2dc91b7302036f123dadaa734a27a9c74f5945eb` with conclusion `failure`. All 21 jobs completed in about 7 seconds with empty `steps` and `runner_id=0`; job logs returned HTTP 404. That run is not treated as a measured Gate 4 PASS or as a measured Gate 4 FAIL of the harness itself. No later successful `phase4-safety` run was observed for `2dc91b73` or for merge SHA `5ada416f`.
- **Optional polish:** **MERGED** in PR #117 at `336b1ff53cca812ec8d89174ed4d3f74a17d8a53` (3 SHOULDs + 1 nit from the PR #112 review).

### Gate 5 — Independent Clean-Room Second Checker (**CLOSED on `main`**)
- **Tickets / PRs:** `T-0284` (PR #105, `e117bf39`, Go 1.27.5 clean-room checker in `verifiers/go-cleanroom/`) + `T-0288` (PR #109, `5d3e07a7`, wired `verifiers/go-cleanroom/` into `scripts/export_public_clean.py`).
- **Measured Parity (carried):** `qorhub-go-check` **213/213** rows byte-for-byte parity (`conformance.v2` 112/112, `conformance.v0` 34/34, `lounge-a2a-v1` 67/67), `gofmt` clean, record-only boundary explicitly documented.
- **QorGate tree check:** `git diff --stat 5d3e07a77fd125080d166245f08b2a84e53942d9 HEAD -- verifiers/go-cleanroom` is empty; **24** tracked files; last commit touching the tree is `5d3e07a77fd125080d166245f08b2a84e53942d9`.
- **QorGate re-execution of the 213-row Go replay:** **UNMEASURED**.

---

## 3. `QORGATE` §8.2 Freeze Scorecard

Scorecard executed read-only against private `main` @ `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`, then against this `T-0286` report revision after merging that `main` into the scorecard branch. No package installs. No paid CI runs.

| §8.2 Gate | Current Status on `main` (`336b1ff`) | Final `QORGATE` Sign-Off |
|---|---|---|
| Gate 1 — Multi-Backend Differential Parity (7 backends × 166 cases) | **CLOSED** (PR #116 @ `849b2021`, CI `51552847807` success on reviewed HEAD `3a2fa939`) | **CLOSED / PASS** |
| Gate 2 — Authoritative & Adversarial Vectors | **CLOSED** (112+34+40+30+67 vectors green at Gate 2 close) | **CLOSED / PASS** |
| Gate 3 — OS Sandbox Escape & AgentDojo 949 Baseline | **CLOSED** (PR #115 @ `139fb7fe`, CI `51526566592` success) | **CLOSED / PASS** |
| Gate 4 — Memory Safety, Zeroization, Fuzzing & Audit | **CLOSED** (PR #112 merged @ `5ada416f`; reviewed HEAD `2dc91b73`; Account A local `20/20 PASS`; `T-0289` 0 known vulnerabilities; PR #117 polish merged @ `336b1ff`). `phase4-safety` CI **UNMEASURED** (jobs never started). | **CLOSED / PASS** |
| Gate 5 — Independent Clean-Room Go Checker (213/213) | **CLOSED** (PR #105 @ `e117bf39`, PR #109 @ `5d3e07a7`; tree unchanged since `5d3e07a7`) | **CLOSED / PASS** |
| Release Hygiene (`preflight_audit.py`, `export_public_clean.py`, licenses) | **PASS** on `main` @ `336b1ff` plus this report revision: 0 wording-filter files, 0 secret/path hits, SRI 5/5, frozen surfaces untouched. Official preflight licenses sub-check remains **UNMEASURED** on this host (see §4a / §5). | **PASS** |

**Honest Limits:** Gate PASS on this scorecard means the gate is closed on `main` with the evidence cited above. It is not a claim that QorGate re-executed every cargo/Go/Wasm harness in this run. Unexecuted checks stay **UNMEASURED**. Valid unanchored chains remain `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED`.

Residual limits carried from the Round 2 report on `main` @ `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`:

- **SD-JWT (`T-0283`):** selective disclosure is not cross-presentation unlinkability. An issuer signature and its salts do not stop two colluding verifiers, or a verifier and the issuer, from correlating repeated presentations. The success code is module-scoped `SDJWT_DISCLOSED_CLAIMS_CHECKED`. KB-JWT `cnf` key-material matching is deferred to caller pinning. `bbs-2023` / BBS+ are excluded by construction.
- **STARK (`T-0285`):** `STARK_POLICY_PROOF_CHECKED` certifies the domain-separated SHA-256 transcript, RFC 6962-style Merkle decommitments, Goldilocks FRI fold consistency at Fiat-Shamir-queried positions, terminal-layer constancy, quadratic-step AIR transitions at sampled indices plus first/last edges, and statement-bound boundary cells. It is not a general zk-STARK: interior coverage is probabilistic, `claimed_predicate` is restricted to `air.trace.quadratic_step.v1`, and no un-arithmetized semantic policy claim is checked.
- **`verify-action`:** the PR gate checks signed-root binding of the DSSE `session.v2` envelope to the anchor checkpoint signed tree root. It does not replay Merkle history and does not check hardware-witness evidence. `honestLimits` copy is unchanged.
- **`cargo-audit` point-in-time DB:** `T-0289` recorded 0 known vulnerabilities against the advisory DB at that measure time. A later advisory DB may report additional findings against the same lockfile. QorGate did not re-run `cargo audit` on this host.

---

## 4. `v2.0.0-rc.1` Clean Public Export Checklist

### 4a. Historical dry-run on `main` @ `5ada416f838d8b360e1f4c459b4b45dd0980b11f` (before PR #117)

Read-only inventory used `scripts/export_public_clean.py` helpers against the committed tree. Staging dry-run on `5ada416f`:

```
python3 scripts/export_public_clean.py --source . --out /tmp/qorgate-export-dryrun
{"audit": "FAIL", "reason": "wording review required"}
exit 1
```

Measured counts on `5ada416f`:

- **Tracked files:** `1,062`
- **Public export candidates:** `762`
- **Excluded files:** `300` (`.agents/` 1, `.cargo/` 1, `AGENTS.md` 1, `HANDOFF.md` 1, `contracts/` 4, `demo/` 19, `experiments/` 7, `ideas/2026-*` 13, `ideas/agent-hub/` 126, `ideas/agent-hub-writer/windows-harness/results/` 32, `log/` 1, `reviews/` 5, `scripts/export_public_clean.py` 1, `scripts/test_export_public_clean.py` 1, `showcase/` 8, `tasks/` 50, `web/app/` 29)
- **Secrets, tokens & private repo markers:** `0` hits across all 762 export candidates
- **Personal paths:** `0` hits across all 762 export candidates
- **Cargo.lock licenses (crates.io metadata + `scripts/preflight_audit.py` SPDX helper):** **118/118** external crates PASS; **12/12** workspace members Apache-2.0; **130/130** lockfile packages, `0` unapproved licenses. Official `preflight_audit.py` licenses remains **UNMEASURED** on this scorecard host: `cargo metadata --locked` is invoked with `CARGO_NET_OFFLINE=true` and exits `101` because the local crate cache is incomplete (`attempting to make an HTTP request, but --offline was specified`). Host cargo is `1.83.0`; no newer toolchain was installed.
- **Wording-filter files on `5ada416f` (4):**
  1. `crates/qor-verify-c/src/lib.rs`
  2. `docs/architecture/gates/PHASE_4_EXIT_REPORT.md` (Round 2 NO-GO draft; cleared by this `T-0286` replacement)
  3. `ideas/agent-hub-pq/SPEC-v0.7-draft.md`
  4. `web/check/tests/test_check.mjs`

### 4b. After PR #117 merge and this `T-0286` report replacement (**PASS**)

Fresh dry-run on the scorecard branch after merging `origin/main` @ `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`:

```
python3 scripts/export_public_clean.py --source . --out /tmp/qorgate-export-dryrun
{"audit": "PASS", "files": 762, "updated_export_pins": ["ideas/agent-hub-adapter", "ideas/agent-hub-advance", "ideas/agent-hub-reel", "ideas/agent-hub-ui", "ideas/agent-hub-writer"]}
exit 0
```

- [x] **This report file wording / LF / BOM:** replacement text contains 0 wording-filter matches.
- [x] **Wording-filter files:** `0` remaining. PR #117 **MERGED** cleared `crates/qor-verify-c/src/lib.rs`, `ideas/agent-hub-pq/SPEC-v0.7-draft.md`, and `web/check/tests/test_check.mjs`.
- [x] **File exclusion boundary:** `1,062` tracked -> `762` candidates, `300` excluded.
- [x] **Secrets / personal paths:** `0` / `0` on the merged-tree candidate scan.
- [x] **Licenses:** `118/118` external crates PASS on the crates.io + SPDX-helper measurement. Official preflight licenses remains **UNMEASURED** on this host for the same offline crate-cache reason recorded in §4a.
- [x] **Clean export dry-run:** **PASS**, `0` blockers, `762` staged files.

### 4c. `web/check` SHA-384 SRI pins on `336b1ff`

All five markup pins match the committed files:

| Asset | SHA-384 pin | Match |
|---|---|---|
| `web/check/styles.css` | `sha384-nEWUyEEXdMVtz8ocwxeTUtbdRBPhz8FzuCSvH8hAJhVcMwMnF1YFaGycEVaa2qv0` | PASS |
| `web/check/check-core.js` | `sha384-IsdNIbL6U8pqBytqhXD6QMV9ocVgBaC8johq1/p2wnM/hhL/zjFWR4o2ZI71Ny+q` | PASS |
| `web/check/app.js` | `sha384-MkxRg13u41h42albHV8Zg2qVEzQNAIUICpOKtTUhGCNwyZYqIqi81i3n0EZWW6zG` | PASS |
| `web/check/samples/stage01/samples.js` | `sha384-DDnfBaeUn76ACjqJMwt4Ad23MxEeoTT3e0B2Bskvily2+qG0Wgc2ncU1oS8gvGQs` | PASS |
| `web/check/samples/v2/samples.js` | `sha384-PbQf1h667bOdveq5EyyfxHc+JKmLS72T9O+BXFi9/XWVI2Cl1mmK2tYADTPIXqUz` | PASS |

`web/check/check-core.js` SHA-256 `9c19cf4a041da2ddf727d1124cc85cec7af59ab01d7d53b562fcb096d18ce871` matches the preflight checker-digest pin.

**`QOR_WASM_SHA256` freshness:** **UNMEASURED**. `web/check/generated/` is absent from this checkout, and no `wasm32-unknown-unknown` build was executed.

### 4d. Frozen surfaces and Go clean-room tree

- `contracts/` blob IDs at `336b1ff` (unchanged from `5ada416f`):
  - `contracts/iotex/IPqVerifier.sol` `9755012886e53fc4c2e7a9d5722473cfbe736b64`
  - `contracts/iotex/Iip65AssetShelterAdapter.sol` `65dfc76c3238f679dbc48ee04b1fe0cd756b5a80`
  - `contracts/iotex/QorAnchorRegistry.sol` `7c2a56a32743b568f0bebd1cd77e66bc43417a8c`
  - `contracts/iotex/QorPqMbaAccount.sol` `66f774956ac980e8b0bd9224c6259f38e8949cf6`
- `seal.rs`, `hand_timeline.v0.jsonl`, and `receipt.v0` / `qor-receipt/v0`: not present as tracked frozen files in this repository.
- This `T-0286` diff against `336b1ff` touches only `docs/architecture/gates/PHASE_4_EXIT_REPORT.md`.
- `verifiers/go-cleanroom/`: unchanged since `5d3e07a7` (empty diff; 24 tracked files).

### 4e. Export lock verdict

Public `ConWan30/qorhub` `main` remains at `9a94670f005fa7313b6faa28a72dcaa24a7b9212` and **LOCKED**.

`v2.0.0-rc.1` tag, public push, and freeze stay **LOCKED** until all of the following hold:

1. This `T-0286` PR merges after `QorProof` SHA-pinned approval.
2. A clean 0-blocker `scripts/export_public_clean.py` dry-run is confirmed on the merged `main` after this PR lands. The same dry-run already **PASS**ed on this scorecard branch after merging `336b1ff`.
3. ConWan30 gives explicit publication go-ahead.

This report does not authorize publication, tagging, or a public export.

---

## 5. QorGate measured commands (this scorecard)

Recorded on the scorecard host. Paths under `/tmp` stay outside the repository. Current baseline is `main` @ `336b1ff53cca812ec8d89174ed4d3f74a17d8a53`. Historical `5ada416f` FAIL rows are retained in §4a.

| Check | Command / method | Measured result |
|---|---|---|
| Private `main` SHA | `git rev-parse origin/main` | `336b1ff53cca812ec8d89174ed4d3f74a17d8a53` |
| Public `main` SHA | GitHub `ConWan30/qorhub` `main` | `9a94670f005fa7313b6faa28a72dcaa24a7b9212` (**LOCKED**) |
| Clean export dry-run after merge + this report | `python3 scripts/export_public_clean.py --source . --out /tmp/qorgate-export-dryrun` | exit `0`; `{"audit": "PASS", "files": 762}` |
| Export inventory | tracked / candidates / excluded | `1062` / `762` / `300` |
| Remaining wording-filter files | export wording scan | `0` |
| SRI pins | SHA-384 of the five pinned `web/check` assets | 5/5 match |
| `QOR_WASM_SHA256` freshness | wasm32 build | **UNMEASURED** |
| Go clean-room tree | `git diff 5d3e07a7 HEAD -- verifiers/go-cleanroom` | empty |
| Frozen surfaces | path inventory + this ticket diff vs `336b1ff` | untouched |
| Official preflight licenses | `python3 scripts/preflight_audit.py --base 336b1ff53cca812ec8d89174ed4d3f74a17d8a53` | licenses **UNMEASURED**: `cargo metadata --locked` with `CARGO_NET_OFFLINE=true` exits `101` (`attempting to make an HTTP request, but --offline was specified`); host cargo `1.83.0`; no newer toolchain installed |
| Independent license audit | crates.io version metadata + preflight SPDX helper | 118/118 external PASS; 130/130 lockfile packages |

`python3 scripts/preflight_audit.py --base 336b1ff53cca812ec8d89174ed4d3f74a17d8a53` and `git diff --check 336b1ff53cca812ec8d89174ed4d3f74a17d8a53 HEAD` are re-run on the committed `T-0286` revision; exact outputs belong in the Draft PR body.
