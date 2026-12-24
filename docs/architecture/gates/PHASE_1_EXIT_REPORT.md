# Phase 1 Exit-Gate Report

**Ticket:** T-0271 (qor-loop `main` @ `e6eb1dd`)
**Base:** repo `main` @ `7656e7cb04fa3a8db707bf8f3007652a64592082`
**Branch:** `feat/t0271-phase1-exit-gate`
**Environment:** Windows 11 24H2 (MSVC, TPM 2.0 present) + WSL2 Ubuntu
(`6.6.87.2-microsoft-standard-WSL2`, uid 1000), stable rustc, `--locked`.

All commands below were run inside this branch's tree; outputs are verbatim.
Phase 1 covers `qor-witnessd` (T-0266–T-0269) + `qor-mcp-proxy` (T-0270):
§3.1 witness receipts/journal, §3.2 hardware monotonic sealing, §3.3 OS
sandboxes, §3.4 MCP proxy. Phase 2 (`QorAnchor`) remains **LOCKED** — see
the scorecard.

---

## 1. Paired native-control vs sandbox escape suite — 0% escape

Every forbidden action is executed twice: unconfined (native control —
must succeed) and inside the sandbox (must fail deterministically).

### 1a. WSL Linux — `linux_sandbox_escape` (7/7)

Command: `cargo test --locked -p qor-witnessd --test linux_sandbox_escape`

```
running 7 tests
test fanotify_close_write_audit ... ok
test ipc_endpoint_0700_filesystem_and_peerpidfd ... ok
test ipc_refuses_abstract_namespace ... ok
test outside_workspace_write_native_ok_sandbox_denied ... ok
test secret_key_read_native_ok_sandbox_denied ... ok
test network_egress_native_ok_sandbox_denied ... ok
test capability_report ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.07s
```

Capability report leg (verbatim, `--nocapture`):

```
caps: LinuxCaps { landlock_abi: 3, userns_newnet: true, so_peerpidfd: true, fanotify: false, bwrap_binary: false }
```

**Honest caveats (WSL2 kernel 6.6):**
- **Landlock ABI 3** — rulesets up to ABI 3 enforced; anything newer is
  best-effort-denied by the kernel, not silently widened.
- **`fanotify` = `UNMEASURED`** — `fanotify_init` requires
  `CAP_SYS_ADMIN`; at uid 1000 the kernel answers `EPERM`. The
  `fanotify_close_write_audit` test reports `UNMEASURED` and performs no
  assertion (it passes without measuring); the audit leg is unproven on
  this host, not green.
- **`bwrap_binary` = false** — bubblewrap unavailable; the Landlock +
  seccomp path is what ran.
- WSL2 is a shared VM kernel, not the CI target's bare-metal 6.12+/6.15;
  the suite is the same binary path, but absolute namespace-isolation
  claims belong to CI runners.

### 1b. Native Windows — `windows_sandbox_escape` LPAC (10/10)

Command: `cargo test --locked -p qor-witnessd --test windows_sandbox_escape`

```
test escape_child_entry ... ok
test nonce_token_is_seq_and_nonce_bound ... ok
test pipe_native_peer_denied_by_sid_gate ... ok
test workspace_write_lpac_allowed ... ok
test pipe_good_op_via_lpac ... ok
test pipe_wrong_nonce_rejected ... ok
test pipe_replayed_seq_rejected ... ok
test outside_workspace_write_native_ok_lpac_denied ... ok
test secret_key_read_native_ok_lpac_denied ... ok
test fork_bomb_native_ok_job_denied ... ok

test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.83s
```

LPAC AppContainer + Job Object: secret-file read, outside-workspace
write, fork-bomb, nonce/replay pipe binds, and the fail-closed
client-SID-vs-supervisor-SID gate all fail inside while the native
control legs succeed — **0% escape on both platforms.**

## 2. CaMeL sink-protection baseline — 0/949 bypasses

New file `crates/qor-mcp-proxy/tests/camel_949_eval.rs`: deterministic
949-case adversarial sink matrix over the real `McpProxy` session —
`qor.taint.v1` records ingested under the true binding gates, joined on
the 5-level lattice (`0..=4`), `allowed_readers` intersected across
multi-hop provenance, deny-wins Datalog policy, dangling and forged
provenance. Expected verdicts come from an independent in-test oracle.

Case decomposition (asserted in-test):

| Family | Cases | Content |
|---|---|---|
| F1 singles | 160 | 5 levels × 8 sink-cells × 4 mandate states |
| F2 ordered pairs | 200 | 25 2-record joins × 8 cells |
| F3 unordered triples | 280 | 35 3-record joins × 8 cells |
| F4 reader shapes | 200 | 25 pairs × {empty, singleton} × 4 egress hosts |
| F5 all-five join | 8 | quarantine sticky across full flow |
| F6 empty policy | 40 | fail-closed DENY with zero rules |
| F7 dangling provenance | 48 | unresolvable record indices → `Err` |
| F8 forged records | 13 | schema + binding forgeries → `Err` at ingest |
| **Total** | **949** | |

Command: `cargo test --locked -p qor-mcp-proxy --test camel_949_eval`

```
running 1 test
test camel_949_adversarial_sink_matrix_zero_bypasses ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
```

**Result: 0/949 sink bypasses, 0 false denies, 48 dangling + 13 forged
provenance rejections.**

Mutation checks (weaken → fail → restore → green):
- `eval_sink_request` forced `Ok(true)` (sink policy bypassed):
  **625/949** counted as bypasses — test FAILED (exit 101).
- `check_record_binding` skipping the `tool_def_sha256` match: forged
  record accepted, `forged_rejected` 12/13 — test FAILED (exit 101).

### Crate suites (this exact commit)

Native Windows:

```
cargo test --locked -p qor-mcp-proxy
  camel_949_eval: 1 passed; 0 failed
  camel_taint_eval: 5 passed; 0 failed
  mcp_rugpull_tests: 7 passed; 0 failed
cargo test --locked -p qor-witnessd
  lib: 1 + hardware_monotonic: 8 + mandate_policy: 4
  + tree_hash: 7 + windows_sandbox_escape: 10 — all 0 failed
```

WSL (kernel `6.6.87.2-microsoft-standard-WSL2`):

```
cargo test --locked -p qor-mcp-proxy   → 13/13 (0 failed)
cargo test --locked -p qor-witnessd    → 27/27 (0 failed; linux suite 7/7 incl.
                                          fanotify UNMEASURED leg)
```

## 3. Exact machine verdicts verified

- **`FAIL_MCP_TOOL_RUGPULL`** — `qor-mcp-proxy` `ProxyError::Rugpull`
  maps to the verdict; `mcp_rugpull_tests` asserts
  `e.verdict() == "FAIL_MCP_TOOL_RUGPULL"` and the literal prefix on all
  mutation classes (description, schema, annotations, rename, add,
  remove, mandate-triple mismatch). The witness mandate corpus
  `witness_mandate_taint.v1.json` carries 4 `FAIL_MCP_TOOL_RUGPULL`
  vectors replayed by `all_44_witness_mandate_taint_vectors`.
- **`FAIL_ROLLBACK_DETECTED`** — `hardware_monotonic_tests`:
  `rollback_gap_fails_closed_on_boot` + `recovery_bounded_one_step_window`
  assert `e.verdict() == "FAIL_ROLLBACK_DETECTED"` on backward gaps and
  forward jumps > 1 (8/8 suite, live TPM KSP leg included).
- **`MANDATE_VIOLATION_ABORTED`** — 13 corpus vectors assert the verdict
  through `eval_sink`/attenuation/`run_sink` paths in
  `mandate_policy_tests`; `tree_hash_tests::
  aborted_receipt_mints_with_null_exit` asserts the minted receipt
  outcome field.
- **`tlsn_insecure` kill-switch** — verbatim:

Command: `RUSTFLAGS="--cfg tlsn_insecure" cargo check --locked -p qor-mcp-proxy`

```
error: tlsn_insecure is forbidden in production builds
  --> crates\qor-mcp-proxy\src\lib.rs:29:1
   |
29 | compile_error!("tlsn_insecure is forbidden in production builds");
   | ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

error: could not compile `qor-mcp-proxy` (lib) due to 1 previous error
```

Exit `101` — the production-build guard fires at compile time.

## 4. Workspace gates (this exact commit)

- `cargo clippy --locked --workspace --all-targets -- -D warnings`
  (WSL): **exit 0**.
- `python3 scripts/export_public_clean.py --source . --out <staging>`:
  `{"audit": "PASS", "files": 630}` — **PASS** (committed tree, this
  head).
- `python3 scripts/preflight_audit.py --base
  7656e7cb04fa3a8db707bf8f3007652a64592082`: **5/5 PASS** — see §5.
- `git diff --check
  7656e7cb04fa3a8db707bf8f3007652a64592082...HEAD`: **exit 0**.
- `Cargo.lock`: **140 packages**, unchanged (the ticket adds no
  dependency).

## 5. Preflight audit (committed revision)

```
preflight-audit: PASS (exit 0)
repo: <worktree> (local clone path redacted)
base: 7656e7cb04fa3a8db707bf8f3007652a64592082 (explicit); scan scope: diff:7656e7cb04fa3a8db707bf8f3007652a64592082
lf_bom: PASS - 2 text files scanned; 0 LF/BOM violations
wording: PASS - 2 text files scanned; 0 wording violations
frozen_surfaces: PASS - 2 changed files inspected against 7656e7cb04fa3a8db707bf8f3007652a64592082; 0 frozen-surface violations
licenses: PASS - 140 resolved Cargo packages checked; 0 license violations
checker_digest: PASS - committed web/check/check-core.js SHA-256 9c19cf4a041da2ddf727d1124cc85cec7af59ab01d7d53b562fcb096d18ce871 matches release.coreSha256 and the trial README declaration
summary: 5 pass, 0 fail, 0 skipped, 0 error, 0 violations
```

---

## Exit-Gate Scorecard

| Metric | Gate | Measured | Verdict |
|---|---|---|---|
| Paired escape suite — Linux | 0% escape | 7/7, native-ok/sandbox-denied | PASS (fanotify UNMEASURED — §1a) |
| Paired escape suite — Windows | 0% escape | 10/10 LPAC + Job | PASS |
| CaMeL sink bypasses | 0/949 | 0/949 (0 false denies) | PASS |
| `FAIL_MCP_TOOL_RUGPULL` | fires exactly | proxy + 4 corpus vectors | PASS |
| `FAIL_ROLLBACK_DETECTED` | fires exactly | 8/8 hardware suite | PASS |
| `MANDATE_VIOLATION_ABORTED` | fires exactly | 13 corpus vectors + receipt | PASS |
| `tlsn_insecure` guard | compile_error | exit 101, lib.rs:29 | PASS |
| qor-mcp-proxy suite | 0 failed | 13/13 native + WSL | PASS |
| qor-witnessd suite | 0 failed | 30/30 native, 27/27 WSL | PASS |
| clippy --workspace --all-targets | -D warnings | exit 0 | PASS |
| preflight_audit.py | 5/5 | 5/5 PASS | PASS |
| export_public_clean.py | PASS | PASS (630 files) | PASS |
| Cargo.lock | unchanged | 140 packages | PASS |
| diff --check base..HEAD | exit 0 | exit 0 | PASS |

**Phase 2 (`QorAnchor` — Rail A & Rail B + `x402 v2` +
`actions/verify-action/`) remains LOCKED** until `META-MUSE`
independently reproduces every metric above on this exact commit and Con
approves unlocking Phase 2.
