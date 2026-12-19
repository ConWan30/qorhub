# QorHub Cross-Package Interface Mismatches: U9 coverage map

This file is the U9 index for M1 to M16. The v2 integration run no longer uses e2e adapters; it executes the native package interfaces against one `qorhub.log.v0.6` spine in a real fixture git repository.

| Item | Coverage in U9 |
| --- | --- |
| M1: writer/checker and harness schema, hash, and key-shape differences | `test_full_v2_chain_real_heads_interface_parity_and_tampers`; the harness step executes `python -m qorhub_harness check-action` and its real output is recorded as a v0.6 hop. T4 in the same test mutates a harness ledger and requires fail-closed verification. |
| M2: advance consumes snapshots rather than writer logs | Same test; U9 constructs a strict advance snapshot, pins `log_head`, and calls native `qorhub_advance next --log --repo --trusted-key`. The resulting real `HOP` is required; WAIT/HOLD is failure. |
| M3: advance trusted-key forwarding | Same test; the snapshot carries `trusted_key_ids` and the CLI also receives `--trusted-key`. |
| M4: checker/reel exit-code differences | Same test; the reel hop uses reel's native `verify_log_with_checker` path and the final semantic verdict is taken from the U2 checker, not from runner/tools exit zero. T2 requires the native reel path to fail closed. |
| M5: reel author/reproducer key separation | Covered by U4's native reel suite; U9 exercises the native checker entry point in T2 rather than reusing one e2e signing key. |
| M6: reel assumes a clean owned repo | Same test; runtime artifacts stay outside the fixture repository and the reel native check receives the real fixture repo as `repo_root`. |
| M7: UI formerly lacked a headless CLI | Same test; U9 calls native `ideas/agent-hub-ui/verify_cli.mjs` with a contracts file whose per-package JCS digests are checked before use. |
| M8: runner formerly scanned only repos/tasks | Same test; U9 calls `qorhub_runner scan --log` on the single hub log and records that output as a hop. |
| M9: tools exit and canonicalization differences | Same test; U9 calls `qorhub_tools log-fingerprint` on the single hub log. Its exit zero is treated only as structural readability; the semantic verdict comes from U2. |
| M10: Windows `SystemDrive` passthrough | Covered by unit W (`T-0162`), not re-implemented in U9. |
| M11: Windows registry-path split | Covered by unit W (`T-0162`), not re-implemented in U9. |
| M12: MyTurn CRLF re-checkout | Completed on MyTurn in T-0206 at commit `44ad177`; U9 only records that fact and does not rewrite local working trees. |
| M13: placeholder heads and WAIT counted as pass | Same test; every hop `commit_head` equals the real fixture commit, every input head is spine-shaped and unique, and `_advance_step_passed` rejects WAIT, DRAFT_UP, and executing hops. |
| M14: loop formerly ran its own scenario | Same test; U9 calls `qorhub_loop --log` with `--repo-root` on the single log. |
| M15: runner/tools formerly ignored the hub log | Same test; both consume the single hub log directly. |
| M16: T2 formerly used e2e glue | Same test; T2 invokes reel's native checker path (`verify_log_with_checker`) and requires a non-zero fail-closed result. |

## Mutation matrix

`test_full_v2_chain_real_heads_interface_parity_and_tampers` requires seven fail-closed cases: T1 checker, T2 native reel, T3 native UI verifier, T4 harness ledger, T5 `INTERFACE_CONTRACT_STALE_TREE_SHA`, T6 `INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE`, and T7 `INTERFACE_VECTORS_DIGEST_MISMATCH`.
