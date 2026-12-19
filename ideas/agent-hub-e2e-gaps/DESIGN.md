# Hub gap closure: design options for M1 to M16 (design only, nothing built)

- **Date:** 2026-12-10 (America/Chicago)
- **Status:** DESIGN DRAFT. Con picks a design before any AG-MAIN build task is written.
- **Inputs read:** Draft PR #52 (`ag/t0154-hub-e2e-dry-run`, head `4695a04f`): `ideas/agent-hub-e2e/MISMATCHES.md`, `run_e2e.py`, `adapters/*`; `results/T-0155/INTERFACE-MAP.md`; `results/T-0155/DESKTOP-STDIO-SCOUT.md`; `ideas/agent-hub/README.md`; `ideas/2026-11-29-agent-hub-v4-spec.md`; `ideas/2026-11-29-agent-hub-v0.4-log-format.md` and `v0.5`.
- **Scope rules kept:** none of the nine packages changed; no merges; no cloud agents; web searches used generic wording only (no project name); nothing here calls any design new or first. "No match found" below only means the searches listed did not turn one up. It does not mean nothing exists.

---

## 1. The gaps

M1 to M12 are as listed in PR #52 `MISMATCHES.md`. Reading `run_e2e.py` adds four more. Each is visible in the code:

| # | What the dry run actually does | Evidence (PR #52) |
| --- | --- | --- |
| **M13** | Step 4 (`advance`) runs on placeholder heads (`head_sha="3"*40`, `base_sha="1"*40`, `script_sha256="a"*64`) and counts `WAIT` as a pass, so head-bound approval is never exercised on a real commit. | `run_e2e.py` `_step_advance` (`head_sha=`, `ok = ... in ("HOP", "WAIT")`) |
| **M14** | Step 5 (`loop`) runs its own `--scenario happy` and never reads the step-1 writer log. | `run_e2e.py` `_step_loop` |
| **M15** | Steps 7a and 7b (`runner`, `tools`) scan the repo and the output folder, not the hub log. | `run_e2e.py` `_step_runner`, `_step_tools` |
| **M16** | Mutation case T2 reaches the checker through e2e-owned glue (`reel_state_registry.py` / `reel_checker_bridge.py`), not a native reel path; the reel's fixture repo head is separate from the writer log head. | `adapters/reel_state_registry.py`, `adapters/reel_checker_bridge.py`, `run_e2e.py` T2 block |

So "9 of 9 PASS" means each package runs offline and the four mutation cases are caught. It does **not** yet mean the nine packages consume **one log with real heads**. Any design below has to close that.

## 2. Root causes (plain words)

| Group | Root cause | Gaps |
| --- | --- | --- |
| **R1. Two byte rules** | `hub-harness` and `tools` hash `json.dumps(sort_keys=True)`; writer, checker, reel and advance hash RFC 8785 JCS strict bytes. Same data can give different hashes (floats, Unicode, CR). | M1 (hash part), M9 (canon part) |
| **R2. Two key spellings and no shared trust/role table** | Harness uses raw base64 keys; reel and writer use `ed25519:<64-hex>`. Which keys are trusted and which role a key may sign for is decided per package: advance drops `trusted_key_ids`, reel's `FileKeyProvider` gives every role one key. | M1 (key part), M3, M5 |
| **R3. Every package invents its own input/output shape** | `log.v0.5`, `harness.v0`, `advance.snapshot.v0`, `runner.scan.v0`, reel script/manifest, browser-only UI. No package reads another's output, so each hop needs glue. | M1 (schema part), M2, M7, M8 |
| **R4. No shared verdict vocabulary** | Exit codes mean different things: checker 20 = REJECT, reel treats only 2/10 as refusal, tools 1 = findings, UI has no exit code. | M4, M7, M9 (exit part) |
| **R5. No single run spine** | Nothing forces a package to say *which log head and which commit* it ran against, so packages can run on their own scenarios, placeholders or repo scans and still "pass". | M13, M14, M15, M16, plus M6 (reel assumes it owns the repo and a clean tree) |
| **R6. Plain Windows bugs** | Env scrub, drive-letter parsing, CRLF working tree. | M10, M11, M12 (section 6, separate fix) |

R1 to R5 are one problem seen five ways: **the packages never declare their interface anywhere a verifier can check it**, so drift is only found by hand-wiring, and adapters hide it.

## 3. Common one-time alignment (needed by every design)

No design can close R1 to R4 without some package edits. Whatever Con picks, these happen once, in the package's own folder:

- harness hashes JCS strict bytes and names keys `ed25519:<64-hex>` (keeps a read path for old base64 ledgers);
- advance forwards `trusted_key_ids` and takes a real head;
- reel gets per-role key files and maps checker 20 to a refusal;
- tools uses JCS bytes;
- ui gets a headless entry point inside `ideas/agent-hub-ui/`;
- loop, runner and tools gain a `--log` input.

The designs differ in **what keeps them aligned afterwards** and what the replay check can catch.

## 4. Candidate designs

### D1. Interface contracts carried in the log, checked as a replay gate (and going stale like approvals)

**How it works**
1. Each package ships `contract.json` (strict JCS, integers only):
   - `package` and `tree_sha` (the git tree hash of its folder);
   - `consumes[]` and `emits[]` as schema ids;
   - `byte_rule` (one id, e.g. `jcs-strict-v1`) and `key_id_format`;
   - `verdict_map` (native exit code to one shared enum: `ACCEPT`, `HOLD`, `REFUSE`, `REJECT`, `INCOMPLETE`, `PARTIAL`, `ERROR`);
   - `env_needs` (e.g. `clean_tree`);
   - `vectors_digest`: the SHA-256 of the package's own output on a shared conformance vector set (borrowed from D3).
2. A new seq-1 entry `contract_pin`, signed by the owner like an approval, lists the contract hashes for the run. This reuses the head-bound approval rule: **a contract is bound to its package's `tree_sha`, so any code change in that folder makes the contract stale** until the owner re-pins it.
3. Every package run is recorded by the writer as a `hop` entry:
   - package, contract hash and `input_head`, which must be an earlier `seq:sha256` log head or an earlier hop's output digest;
   - `commit_head` (the real git head it ran on);
   - output digest, native exit code and mapped verdict.
4. The checker gets one more gate, `INTERFACE`. On replay it fails the run if:
   - a hop's `input_head` isn't on this log's spine;
   - its `commit_head` isn't the approved head;
   - its consumed schema isn't emitted upstream;
   - byte rule or key format differ across a boundary;
   - its verdict doesn't follow its own `verdict_map`;
   - a contract's `tree_sha` doesn't match the folder at that commit;
   - or a package's `vectors_digest` doesn't match the pinned one.

**Closes:**
- M1 to M9 and M13 to M16 once the section 3 alignment is done. The gate is what stops them coming back.
- M3 and M5 via the role table: `contract_pin` lists role to key per package, the same idea as v0.4 `trust_root.roles[]`.
- M6 via `env_needs` and the real fixture commit.

It doesn't fix M10 to M12.

**Effort:** 10 swarm units plus the separate Windows fix (section 7). That's about 3 AG-MAIN-sized waves.

**Risks:**
- It needs a log v0.6 (two new entry types), so writer, checker and UI verifier change together.
- Contract upkeep: a re-pin is needed on every package edit. That's intended, but it adds friction.
- If contracts are self-declared, a package could lie about `byte_rule`. The `vectors_digest` clause exists so behavior is checked, not just declarations.
- `tree_sha` binding needs the git object at replay time; offline replay must ship the folder trees or their hashes.

**Prior-work check (verdict: partly known)**

| Closest match | Link | Covers | Lacks |
| --- | --- | --- | --- |
| in-toto layouts (owner-signed steps, functionary keys, `MATCH ... WITH PRODUCTS FROM <step>`, inspections) | https://github.com/in-toto/specification/blob/master/in-toto-spec.md | Owner-signed plan of steps; which key may sign which step; outputs of one step must be inputs of the next; offline verify | No interface semantics (byte rule, key-id format, verdict vocabulary); layout not bound to each step's code tree; separate from any agent work log and its other gates |
| Pact contract testing + `can-i-deploy` matrix | https://docs.pact.io/pact_broker/can_i_deploy | Consumer/provider contracts per version; "are these versions compatible" gate | Server (broker) based; not signed into a hash-chained log; no offline replay; HTTP/message shapes only |
| WASI component model / WIT worlds | https://component-model.bytecodealliance.org/design/worlds.html | Typed imports/exports per component; link-time compatibility | No signed record of which component ran on what input; no replay gate |
| Confluent Schema Registry compatibility modes | https://docs.confluent.io/platform/current/schema-registry/develop/api.html | Producer/consumer schema compatibility check; schema id carried in each message | Central server; not signed; no verdict/key/byte rules |
| MCP lifecycle capability and version negotiation | https://modelcontextprotocol.io/specification/draft/basic/lifecycle | Runtime declaration of protocol version and capabilities | Live handshake only; not recorded or replayed |
| SLSA provenance verification (`builder.id`, expected `buildType`) | https://slsa.dev/spec/draft/verifying-artifacts | Verifier checks declared builder and build definition against expectations | Build provenance, not package-to-package interface |
| TUF roles, delegations and thresholds | https://theupdateframework.io/specification/ | Role-to-key table signed by root (relevant to M3, M5) | No interface or log-replay notion |

**Combination:** the searches above found no match for interface contracts carried in the same signed agent-work log, checked by the offline replay as one more gate next to approvals and reviews, and going stale when the package's code tree changes. That isn't evidence nothing exists. The parts (signed step plans, contract matrices, IDLs, role tables) are all known.

### D2. Self-describing, content-addressed hop records

**How it works**
- Each package writes one uniform envelope per run: `{package, tree_sha, inputs: [digest...], outputs: [digest...], verdict, byte_rule, key_id}`. Its outputs go into a run-local content-addressed folder (`cas/<sha256>`).
- Consumers take inputs **by digest only**, so the writer log becomes the index of a small build graph, like Nix or Bazel actions.
- There's no central contract. Compatibility is whatever resolves by digest, and the replay walks the graph.

**Closes:**
- M2, M8, M13 to M16 (one spine by digest);
- M4 and M9 (shared verdict field);
- partly M1 (shape part).

It doesn't stop R1 byte-rule drift or R2 trust drift. Packages can still hash differently and the graph would still "resolve" to their own digests.

**Effort:** about 11 units: every package changes I/O, plus the store and a resolver. That's the largest rewrite of the three.

**Risks:**
- Largest change to every package's I/O.
- It needs a store and garbage rules.
- Compatibility is implicit, so a mismatch shows up as a missing digest, not a named reason.

**Prior-work check (verdict: known)**

| Closest match | Link | Covers | Lacks |
| --- | --- | --- | --- |
| in-toto link metadata / in-toto signed statements | https://in-toto.io/docs/getting-started/ | Per-step signed record of materials and products by digest | Agent-governance gates |
| SLSA provenance v1 (`resolvedDependencies`) | https://slsa.dev/provenance/v1 | Inputs and outputs by digest per build | Same |
| Nix content-addressed derivations | https://nix.dev/manual/nix/2.35/store/derivation/outputs/content-address | Outputs addressed by content; inputs by digest | Signing per step; verdicts |
| Bazel remote execution action digests | https://github.com/bazelbuild/remote-apis/blob/becdd8f9ff811df88a22d3eadd6341753d51d167/build/bazel/remote/execution/v2/remote_execution.proto | Action keyed by input digests; CAS outputs | Signatures; verdicts |
| IETF SCITT signed statements + receipts | https://github.com/ietf-wg-scitt | Signed statements registered in an append-only log | Interface compatibility |
| draft-sahu signed hash-chained action receipts for AI agents | https://www.ietf.org/archive/id/draft-sahu-agent-action-receipts-00.html | Per-action signed receipts chained offline | Package interfaces |

### D3. Pinned conformance vectors plus two-implementation agreement

**How it works**
- One small vector set (JCS edge cases including floats that must be refused, Unicode, CR, duplicate keys; key-id derivation from a seed; the exit-code map) is pinned by hash in `trust_root`.
- Every package runs the vectors at its first hop and logs the digest of its results. The checker refuses a run where any package's digest differs.
- The checker (Python) and the UI verifier (JS) both replay the whole log, and the run counts only if their reports are byte-identical. That makes the UI a required second implementation, not an optional viewer.

**Closes:**
- M1 (hash and key parts), M9 (canon), M7 (UI gets a headless run).
- It also catches future R1 and R2 drift by behavior.

It does **not** close R3 or R5 shape and spine gaps (M2, M8, M13 to M16) or M3, M4 and M5.

**Effort:** about 5 units. It's the smallest.

**Risks:**
- Narrow, because it doesn't address shapes or the spine.
- Two-implementation agreement doubles maintenance on the verifier.

**Prior-work check (verdict: partly known)**

| Closest match | Link | Covers | Lacks |
| --- | --- | --- | --- |
| Project Wycheproof test vectors | https://github.com/C2SP/Wycheproof | Shared vectors to catch implementation drift | Not recorded in a log or used as a gate |
| ATP core test vectors (JCS, Ed25519) | https://www.ietf.org/ietf-ftp/internet-drafts/draft-bates-atp-test-vectors-00.html | Golden JCS/Ed25519 vectors for an agent protocol | Same |
| Agent Passport System conformance suite | https://github.com/Agent-Authority-Conformance/aps-conformance-suite | Byte-level JCS/receipt vectors, "bring your canonicalizer" | Same |
| AlgoVoi JCS conformance vectors (8 implementations cross-checked) | https://github.com/chopmob-cloud/algovoi-jcs-conformance-vectors | Cross-implementation byte agreement | Same |
| draft-sahu action receipts (four independent verifiers incl. TypeScript/browser) | https://www.ietf.org/archive/id/draft-sahu-agent-action-receipts-00.html | Multiple verifier implementations of one log format | Agreement isn't a required gate inside the log |

**Combination:** the searches found no match for each component's vector-result digest written into the governed log and checked as a replay gate. Vectors and multiple verifiers on their own are known.

## 5. Recommendation: D1, with D3's vectors folded in as its `vectors_digest` clause

Why D1:
- **It's the only option that closes R5**, the "one log, real heads" gap from M13 to M16. Every hop must cite a head on the spine and the approved commit, or the replay rejects it.
- **It turns drift into a gate failure instead of an adapter.** It's the same mechanism QorHub already uses for approvals: bound to a head, stale on change, checked offline. That keeps the system to one idea rather than adding a second framework.
- **Its smallest new surface:** two entry types, one gate and one `contract.json` per package. D2 rewrites every package's I/O, and D3 alone leaves 9 of 16 gaps open.
- Folding in D3's vectors means contracts are checked by behavior, not just by what they declare. That covers D1's main risk.
- The prior-work verdict is **partly known**. The closest match is the in-toto layout format. The difference worth keeping is the interface semantics and the stale-on-code-change binding inside the same agent-work log. Novelty status stays UNKNOWN pending the T-0156 prior-art search.

## 6. Swarm build plan for D1 (for Antigravity `/swarm`, after Con picks)

**Repo convention followed.** qor-loop has no written swarm spec, but the existing swarm runs (`log/2026-12-08.md` 12:17 CT, `log/2026-12-09.md` 18:13 and 19:13 CT, `results/SWARM-20261209-*`) follow one pattern, and this plan follows it:
- one `git worktree` and one `ag/<slug>` branch per unit;
- one **Draft** PR per unit;
- reports under `results/SWARM-YYYYMMDD-<slug>/`;
- one `log/YYYY-MM-DD.md` entry titled "Antigravity Swarm (...)" quoting Con's exact `/swarm` words;
- zero merges, installs or deletes;
- a non-author (AG-SCOUT/QorProof) review before Con merges.

Suggested slug: `SWARM-YYYYMMDD-hub-contracts`.

**Hard rule: each unit edits only its own folder(s).** No two units touch the same file.

| Unit | Owns (only these paths) | Work | Depends on | Acceptance check |
| --- | --- | --- | --- | --- |
| **U0 contract core** | `ideas/agent-hub-contract/` (new) | `contract.json` schema; shared verdict enum; byte-rule and key-id ids; `hop` and `contract_pin` record formats; conformance vector set and its pinned digest; tiny stdlib `qorhub_contract` (validate contract, compute folder `tree_sha`, map verdicts, run vectors). Spec text for log v0.6 lives here. | none | unit tests pass; vector digest stable across 2 runs; a malformed contract and a float vector are refused; banned-word check clean |
| **W Windows fix** | `ideas/agent-hub-reel/qorhub_reel/runner.py`, `ideas/agent-hub-reel/qorhub_reel/__main__.py`, `ideas/agent-hub-reel/tests/` | Section 7 | none (runs with U0) | section 7 |
| **U1 harness** | `ideas/hub-harness/` | JCS strict bytes; `ed25519:<hex>` keys (read old base64); emit hop record; `contract.json` | U0 | harness suite green; old base64 ledger still verifies; `vectors_digest` matches pin |
| **U2 writer + checker** | `ideas/agent-hub-writer/`, `ideas/agent-hub-checker/` | log v0.6: accept `contract_pin` + `hop`; checker `INTERFACE` gate (spine, approved head, schema match, byte/key rule, verdict map, stale `tree_sha`, vectors digest) | U0 | both suites green; v0.5 logs still replay; 6 new negative fixtures each REJECT with a named code |
| **U3 advance** | `ideas/agent-hub-advance/` | read hub log head + real git head (`--log`, `--repo`); forward `trusted_key_ids`; `WAIT` maps to `HOLD`, not pass | U0 | suite green; untrusted-key fixture refused; placeholder head refused |
| **U4 reel** | `ideas/agent-hub-reel/` (except W's files) | per-role key files; refusal set uses the shared verdict map (checker 20 → REFUSE); native checker step (no e2e bridge); `env_needs` | U0, **W merged** | suite green on Linux and Windows; tampered log refused natively |
| **U5 loop** | `ideas/agent-hub-loop/` | `--log <path>` consumes a given log instead of its own scenario | U0 | suite green; given-log run cites the input head |
| **U6 ui** | `ideas/agent-hub-ui/` | headless `verify_cli.mjs` inside the package; JS runs the vector set; v0.6 entry types | U0 | Node CLI exits 0/20 on good/tampered fixtures; JS vectors digest equals pin |
| **U7 runner** | `ideas/agent-hub-runner/` | `scan --log` reads hub-log tasks and heads (repo scan kept as option) | U0 | suite green; `--log` output lists the log's task and head |
| **U8 tools** | `ideas/agent-hub-tools/` | JCS bytes for fingerprints; exit codes via verdict map; `--log` fingerprint of log outputs | U0 | suite green; fingerprint stable across 2 runs; vectors digest matches |
| **U9 integration** | `ideas/agent-hub-e2e/` (new branch from merged PR #52) | Rewrite `run_e2e.py` to v2 and **delete `adapters/`** | U1–U8 merged | see below |

**Order**
- **Wave A:** U0 and W in parallel.
- **Wave B:** U1, U2, U3, U5, U6, U7 and U8 in parallel once U0 is merged. U4 starts when both U0 and W are merged.
- **Wave C:** U9, after U1 to U8 are merged and Con has merged PR #52.
- **Total: 11 units** (U0 to U9 plus W).

**U9 final integration check.** It passes only if all of these hold:
1. `ideas/agent-hub-e2e/adapters/` is gone. `git diff` shows the six adapter files deleted, and `run_e2e.py` imports nothing from it.
2. **One log, real heads.** The run builds a real fixture git repo with real commits. Every step's hop entry cites an `input_head` that is on the single writer log's spine and a `commit_head` that equals the approved commit. That means:
   - no placeholder SHAs;
   - advance gets a real `HOP` (`WAIT`/`HOLD` is a fail);
   - loop reads the step-1 log;
   - runner and tools read the log;
   - T2 is caught by reel's native path.
3. Checker `INTERFACE` gate ACCEPTs the happy run, and Python and JS reports are byte-identical.
4. Mutation cases T1 to T4 still fail closed. Three new ones also fail with named codes:
   - **T5:** edit one package file without re-pinning its contract (stale `tree_sha`);
   - **T6:** a hop citing a head not on the spine;
   - **T7:** a package whose vectors digest differs.
5. `MISMATCHES.md` is updated so each of M1 to M16 points at the test that now covers it. M10 to M12 point at W.
6. It runs offline with no network on Linux and on MyTurn Windows from a fresh LF clone.

## 7. Separate small fix for the Windows bugs (M10 to M12)

These are plain bugs. They can ship as one small Draft PR on their own, before or without any design.

- **M10** (`qorhub_reel/runner.py` `_PASS_THROUGH`): add `SystemDrive` (and `SYSTEMDRIVE`) to the pass-through list. Windows Python then stops creating a literal `%SystemDrive%` folder in `cwd`. Test: run the `cli` adapter example in a temp repo and assert `clean_tree` is true and no `%SystemDrive%` folder appears.
- **M11** (`qorhub_reel/__main__.py` `_load_registry`): split on the **last** `:` and treat the tail as the attribute only if it's a Python identifier. Otherwise the whole string is the path and the attribute is `REGISTRY`. So `C:\x\reg.py`, `C:\x\reg.py:REGISTRY` and `rel/reg.py:REG` all work. Test: those three specs.
- **M12** (CRLF working tree, not a code bug): the index is already LF (`.gitattributes` from `337f32b`), but MyTurn's working copies of the reel and advance examples are still CRLF.
  - Fix: a one-time local re-checkout of those example folders on MyTurn. It rewrites local files, so it needs Con's yes on that machine.
  - Optionally, add a preflight in the two test-support files that prints one clear "working tree has CRLF; re-checkout examples" message instead of 50 `CR_IN_LOG` errors.
  - Test: `git ls-files --eol` shows `w/lf` for those paths; advance 51 OK; reel 87/87 on Windows.

Effort: one AG-MAIN task (unit W above).
