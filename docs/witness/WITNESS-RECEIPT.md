# QorHub witness receipt — design spec (`qor-witness/v0`)

Status: EXPERIMENTAL draft (T-0234). Schema-only proposal; conformance vectors and altered-byte cases are scheduled for a later task. Nothing here changes `qor-receipt/v0`, `contracts/`, `seal.rs`, `hand_timeline.v0.jsonl`, or any other frozen surface.

## 1. What a witness receipt is

A witness receipt is a signed record that one command ran under a recorded repository state. For each command an agent runs, a collector hook gathers:

- the repository `HEAD` commit id,
- a tree digest (algorithm named in the receipt),
- the exact command argument vector,
- the reported exit code,
- a digest of the diff covering only configured test paths.

It sends those facts to a **witness** — a separate process running under a different OS identity — which inserts its own nonce and timestamp and returns an Ed25519 signature. The result is a `qor-witness/v0` object ([schema](schema/qor-witness.v0.json)).

The receipt answers one narrow question: *was this exact set of facts presented to the witness, and did the witness sign it?* It does not judge whether the change is correct, whether the reported facts were honest, or whether the command's output means anything. Those are separate checks with separate inputs.

## 2. The signed object

Field set and wire rules (canonical bytes are JCS, RFC 8785; signature covers the object with `sig` removed):

| Field | Producer | Meaning |
|---|---|---|
| `schema` | collector | Constant `qor-witness/v0`. |
| `nonce` | witness | 16 witness-drawn random bytes; the requester cannot pre-compute the payload. |
| `repo.head` | collector | HEAD commit id when the command ran. |
| `repo.tree` | collector | `{algorithm, digest}`; digest length must match the algorithm. |
| `command.argv` | collector | Exact argv as reported by the harness. |
| `command.cwd` | collector | Optional; reported working directory. |
| `command.exit_code` | collector | Reported exit code. A nonzero value is data, not a receipt failure. |
| `diff` | collector | `sha256` of the test-path unified diff + `files`/`added`/`deleted` counts + optional bounded `summary` (≤ 4096 chars). |
| `witness.key_id` | witness | `sha256(pubkey)[..16]`; a lookup hint — consumers pin the public key out of band. |
| `started_ms` / `finished_ms` | collector | Reported execution window. |
| `witnessed_ms` | witness | The witness's own clock at sign time. |
| `sig` | witness | Ed25519 signature (64 bytes, hex). |

Closed objects throughout: a consumer must reject any object containing a key not listed in the schema, at every level. Unknown top-level or nested members are an error, never silently ignored.

## 3. Tree digest algorithms

`algorithm` names the digest method so a consumer can recompute it:

- `git-tree-sha1` — the tree object id of `repo.head` in a SHA-1 repository (`git rev-parse HEAD^{tree}`). Digest is 40 hex chars.
- `git-tree-sha256` — same for a SHA-256 repository. 64 hex chars.
- `sha256-manifest` — SHA-256 over a canonical manifest: `git ls-files -z` output sorted, each entry `mode SP path NUL` followed by that blob's hex id, hashed as one stream with LF normalization. 64 hex chars. Use when the collector wants to bind working-tree content rather than the committed tree (for example, uncommitted edits under test paths).

The git-tree methods bind the commit, not the worktree; the manifest method binds worktree content. The receipt records which one was used — a consumer must not substitute its own choice when checking.

## 4. What is covered — and what is not

Covered by the signature:

- the recorded `HEAD`, tree digest, argv, exit code, and test-path diff digest;
- the witness key id and the witness's receive timestamp;
- the nonce binding the receipt to one specific witness request.

Not covered (explicit limits — a receipt does **not** say):

- whether the reported facts are true. The collector runs inside the agent's environment; a dishonest or compromised collector can report a false argv, exit code, or diff. The receipt binds the report, not ground truth. Collectors therefore must be part of the harness's own code path, not model-generated content (see section 6).
- whether the change is correct. A receipt over `cargo test` with exit code 0 records that `cargo test` was reported to have exited 0 — nothing more.
- stdout/stderr content, environment variables, files outside the configured test paths, or the integrity of the machine.
- ordering across commands. `witnessed_ms` gives a recorded order hint; a consumer that needs a strict sequence should require monotonic `witnessed_ms` values from a single witness.

## 5. Outcome statuses — the only three words

The collector writes a `qor-witness-report/v0` object ([schema](schema/qor-witness-report.v0.json)) for each command. Status rules:

- `RECORDED` — a `qor-witness/v0` receipt exists, validates against the schema (closed objects included), and its signature checks against a pinned witness public key. `receipt_sha256` is required. **This is the only status that counts as witnessed.**
- `UNCONFIRMED` — no receipt was produced: the witness socket/pipe is missing, the request timed out, or the witness could not be reached. `receipt_sha256` must be absent. The run is reported as not witnessed; consumers treat it as absent evidence, never as recorded. Retries are allowed and expected.
- `FAILED` — a receipt was produced but fails the schema, the signature, or the key pin; or the witness refused the request (malformed request, oversized payload, policy rejection). `reason` is required. `FAILED` surfaces to the operator and is never retried silently into `RECORDED`.

Hard rules:

1. Absence is never `RECORDED`.
2. A rejected or unreadable receipt is `FAILED`, not `UNCONFIRMED` — `UNCONFIRMED` is reserved for "nothing came back".
3. The three words are exhaustive; consumers reject any other status value.

## 6. Key custody — the whole point

The signing key lives strictly outside the agent's environment. Conforming placements:

- **Separate OS user + daemon.** The witness runs as a different account; the private key file is mode 0600/ACL-restricted to that account. The collector reaches it over a unix socket (`SO_PEERCRED` checked server-side) or a Windows named pipe (ACL'd to the agent's user on the write side only).
- **OS-protected store under a different identity.** The key lives in a store (TPM-bound key, macOS Keychain ACL, Windows CNG key guarded to another account) whose use requires the witness daemon's identity; the agent can request signatures but cannot read or export key material.

Either way: the agent's process can send `witness-request` messages and receive receipts; it cannot read the key, cannot mint signatures, and cannot re-sign a modified receipt.

Consequences worth stating:

- **Delete is self-defeating.** If the collector or agent deletes a receipt from an agent-writable receipts dir, the outcome degrades to `UNCONFIRMED` — the consumer fails closed. Witnesses should also keep their own append-only copy keyed by nonce, so a missing file is attributable.
- **Collector honesty is the open edge.** The witness signs what the collector sends. The mitigation is placement: the collector is fixed harness/plugin code installed by the operator — not generated by the model — and the witness enforces shape, size, and rate bounds on every request.
- **No network by default.** The transport is a local socket or pipe. A witness that needs a network round-trip is out of scope for v0.

## 7. Request/response wire shape

Collector → witness (one JSON object, JCS-parseable, ≤ 64 KiB):

```json
{"type": "qor-witness-request/v0", "repo": {"head": "…", "tree": {"algorithm": "…", "digest": "…"}},
 "command": {"argv": ["…"], "exit_code": 0},
 "diff": {"sha256": "…", "files": 0, "added": 0, "deleted": 0},
 "started_ms": 0, "finished_ms": 0}
```

Witness → collector: either the complete `qor-witness/v0` receipt, or `{"type":"qor-witness-error/v0","code":"<WORD>","message":"…"}` with codes from a closed set (`BAD_REQUEST`, `TOO_LARGE`, `RATE_LIMITED`, `REFUSED`, `INTERNAL`). Any transport failure, malformed response, or refusal produces `UNCONFIRMED`/`FAILED` per section 5 — the collector never fabricates a receipt.

## 8. Replay and freshness

- `nonce` is drawn by the witness after parsing the request; two identical requests yield different receipts.
- `witnessed_ms` orders receipts per witness; a consumer may bound `witnessed_ms − finished_ms` to catch replayed requests.
- Re-checking a receipt later needs only the pinned public key — no witness contact is required, so receipts remain checkable when the witness is down.

## 9. Adoption notes

- Receipts land in a receipts directory (default `.qor-witness/receipts/`); consumers read that directory plus the pinned key manifest. A report file per command (same basename, `.report.json`) carries the section-5 status word.
- Nothing in v0 records which key *should* have signed — the pin manifest is operator configuration and out of scope here.
- The format is additive and standalone. If a future task needs it inside a bundle, that bundle references receipts by `receipt_sha256` — it must not re-wrap or extend the v0 object in place.
