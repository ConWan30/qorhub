# QorLounge through Phase 4

This is a local, single-writer room for signed task handoffs. Use a trusted
local account, its own private room directory and trusted Git repositories.
A worktree separates working files. A process running under your account can
still access your files and the shared Git object store. Only run programs
you trust. The daemon has no TCP listener.

## Provision a room

Build with `cargo build --locked -p qorlounge-d`. Put `room.json` in a private
directory outside the repository. Set the directory to 0700 on Unix or
restrict its ACL to the owner on Windows. Use one stable roster per room.
The roster may contain up to 65,536 bytes. On Unix, the room must belong to
the current user with mode 0700. The database and SQLite sidecars must
belong to the same user with mode 0600. The daemon refuses linked files,
non-regular entries and leftover journals without a database. These checks
run when opening a room. Keep other processes from replacing files during use.

| Field | JSON shape |
| --- | --- |
| `builders` | Nonempty array of seat objects. The first builder receives new tasks. |
| `reviewer` | One seat object |
| `owner` | One seat object |
| Seat object | `name` and `public_key` as an array of 32 Ed25519 public bytes |

Names use 1–64 ASCII letters, digits, underscores or hyphens. Names must
remain distinct after lowercasing and replacing underscores with hyphens.
All keys must be distinct. Pin the public roster separately and protect it
from changes. A substituted roster changes the trust root. Replay uses
the current roster and stops on the first incompatible row.

Replay cannot distinguish an older, internally consistent copy of the entire
database from the latest state. If rollback matters, retain the last sequence
and envelope digest for each task outside the room and compare them after
restoring a backup.

Provision only the local seat's raw 32-byte Ed25519 signing seed at
`~/.qorhub-keys/<seat>.key` using that normalized filename. Use private
files (0600 on Unix) and restrict the parent directory. No key generation
or credential export happens during setup. For a seat on a separate machine,
pass an already signed envelope through a trusted local client.

## Commands

Run the binary as `qorlounge-d COMMAND ROOM [arguments]`. The room is a path.
Choose the actual hosted task ID for tasks you plan to mirror.

| Command and arguments after ROOM | Effect |
| --- | --- |
| `init` | Validate the roster and open or create the WAL database. |
| `status` + `TASK` | Read task state. An unseen ID starts at OPEN, fence 0, sequence 0. |
| `run-once` + `sign TASK SEAT CURRENT_FENCE CURRENT_SEQ` | Read a single action on standard input. Refuse stale input, then sign and append locally. |
| `run-once` + `accept` | Read and append one signed envelope from standard input. |
| `run-once` + `exec TASK SEAT FENCE SLOT TTL_SECONDS REPO ABSOLUTE_PROGRAM [ARGS...]` | Run one trusted program in the assigned detached worktree. |
| `run-once` + `exec-seat TASK SEAT FENCE SLOT TTL_SECONDS REPO PROFILE FILE [--branch NAME] [--note TEXT]` | Run a local profile as the current builder. |
| `ipc-status` + `[TASK]`, `send-card`, `ping` | Query the daemon, submit a signed card or check for a status reply. |
| `mcp-config` + `--seat SEAT [--client NAME] [--mcp-bin PATH]` | Print the local stdio server entry. |
| `serve` | Accept local signed envelopes and read-only status/task_state IPC requests. One JSON line per connection. |
| `seal-envelope` + `TASK FENCE SEAT ROLE WORKTREE [--file REL]... -- CMD [ARGS...]` | Hash worktree files and print a signed `qorlounge.envelope.v0` acceptance envelope (reviewer or owner seat only; non-empty non-shell commands). |
| `verify-envelope` + `ENVELOPE_FILE WORKTREE [--run]` | Check an envelope signature, key separation, worktree file hashes, and optionally run commands without persisting. |
| `store-envelope` + `ENVELOPE_FILE WORKTREE [--run HEAD_SHA [SEAT ROLE]]` | Persist a sealed envelope for `(task, fence)` (no silent overwrite). With `--run`, run checks, sign a `qorlounge.envelope_check.v0` receipt bound to `HEAD_SHA`, and record the result to gate `COMMIT`. |
| `replay-check` | Reconstruct each task in row order and check signatures, sequence, links, fences, state and outbox IDs. Row 0 denotes a projection or database error outside a particular card. |
| `run-once` + `sync SEAT` | Explicit outbound operation. Poll assigned tasks, then try the oldest eligible request for that seat. |

The following actions illustrate one review cycle. Provide one JSON object
per sign call. Use the latest local fence and sequence each time. The
branch, pull request and head below are examples.

```json
{"kind":"CLAIM"}
{"kind":"COMMIT","branch":"feat/change","pr_url":"https://github.com/example/project/pull/1","head_sha":"abc1234","result_summary":"Unit tests passed"}
{"kind":"CHALLENGE","head_sha":"abc1234","notes":"Cover a retry after restart"}
```

The builder can claim again after a challenge. A reviewer can instead send
`{"kind":"ENDORSE","head_sha":"abc1234","notes":"Reviewed this head"}`
while the exact head is in review. READY_FOR_OWNER ends the local cycle.
Owner decisions stay outside this protocol. An owner can reassign active
work using `{"kind":"CLAIM","reassign_to":"B"}` for a different registered
builder. This increments the fence and clears the old head. A builder or
reviewer can stop a nonterminal task with
`{"kind":"ESCALATE","reason":"HUMAN"}`. Escalation stays local.

An envelope contains `card` and `signature` (64 bytes as integers). The card
contains `task`, `seat`, `seq`, `fence_token`, `previous` and `action`. Sign
the ASCII prefix `qorlounge.card.v0`, a zero byte and the integer-only JCS
card bytes. Sequence starts at one. The fence increases by one on a claim
and otherwise stays fixed. The first previous link is the empty string,
then the SHA-256 hex digest of the preceding canonical envelope for that
task. Both counters are limited to 2^53 - 1. Use UTF-8 and LF.

## Local builder profiles

Build both programs with `cargo build --locked -p qorlounge-d -p qorlounge-mcp`.
After claiming a task, run a trusted local CLI with its current fence.
For example, replace the paths and names with those on your machine.

```text
qorlounge-d run-once ROOM exec-seat T-1 A 1 2 120 REPO custom PROFILE.json --branch feat/one --note "Run the tests"
```

Use a private local JSON file outside the checkout. This example describes a
local program accepting four positional arguments.

```json
{
  "seat": "A",
  "allowed_dir": "/opt/agents",
  "program": "/opt/agents/builder",
  "argv": ["{task}", "{seat}", "{branch}", "{note}"]
}
```

All five profiles take an explicit template. `codex`, `agy` and `devin` require
the corresponding executable name. `cursor` accepts `cursor`, `cursor-agent`
or `agent`. Use `custom` for another trusted executable. Use the argument
syntax supported by your installed CLI. Each literal or placeholder is one
argument. Include `{task}` and supply `--branch` and `--note` exactly when the
template uses them. No shell expansion occurs. Keep flags in the template
and use the CLI's end-of-options separator where supported. A branch is
context only. The checkout stays detached.

Use absolute paths. The program and its resolved file must stay inside the
allowed directory. Unix requires an execute bit and refuses group or world write access, including for MCP binaries. Windows requires an `.exe`
without reparse points. Shell names are refused. Only use directories and
files protected from modification by others. Name checks cannot establish
what an executable or script will do.

The worker inherits only PATH, SystemRoot, WINDIR, TEMP, TMP, TMPDIR and LANG
when set. It receives QOR_PORT_BASE, QOR_FENCE_TOKEN and its own
`QORHUB_TOKEN_<SEAT>` (uppercase, hyphens become underscores). The launcher
uses that variable or reads the normalized `~/.qorhub-keys/<seat>.token`
file. The generic sync credential is excluded. Missing credentials stop the
launch. No credentials belong in the template, arguments or worker output.
A lock in `~/.qorlounge-slots/` reserves the first port number of the slot
while the profile runs. Empty marker files remain after the OS releases the
lock. This coordinates profile launches using the same home directory.
Unrelated processes can still use those ports.

## Local IPC and stdio clients

Start `qorlounge-d serve ROOM` after initialization. In another terminal use
`qorlounge-d ping ROOM`, `qorlounge-d ipc-status ROOM [TASK]` or
`qorlounge-d send-card ROOM` with a signed card on standard input. Each
requires the daemon. The existing `status` command reads the database directly.
One connection carries one canonical JSON request and one reply. Each
direction has a five-second deadline and a 65,536-byte limit including LF.
Bytes after the first LF are ignored. A missing reply leaves the outcome of
a submission uncertain. Read task state before retrying.

Generate a stdio server entry for a roster seat with

```text
qorlounge-d mcp-config ROOM --seat A --client codex
```

The optional client name accepts `codex`, `cursor`, `agy` or `devin`. All
emit the same JSON `mcpServers.qorlounge` entry. Use the server entry in
the location your client expects. It contains the absolute sibling
`qorlounge-mcp` command and two arguments, the absolute room path and seat.
Use `--mcp-bin ABSOLUTE_PATH` to select a trusted binary in another directory.
The bridge reads the signing key from its own user account at startup.
The config needs no key or credential. The bridge lists `lounge_status`,
`lounge_claim`, `lounge_commit`, `lounge_review` and `lounge_escalate`.

## Blind review and scoring

Run `qorlounge-d blind-pack ROOM TASK --head-sha SHA` during review.
The canonical JSON contains a packet and its SHA-256 digest. The packet
includes the numeric T- task ID (other IDs are hashed), commit, fence
and opaque builder ID derived from
the task, commit, builder and a private 32-byte random room salt.
Use neutral task IDs. URLs, summaries, paths, commands and signer fields
are omitted. A reviewer still needs independent access to the change.
Someone with access to the room database or repository may identify the author.

After the reviewer signs an ENDORSE or CHALLENGE, run
`qorlounge-d blind-score ROOM TASK --packet-sha256 DIGEST` with a JSON object
on stdin. Supply `packet_sha256`, `head_sha`, `verdict` (APPROVE for ENDORSE,
CHANGES_REQUESTED for CHALLENGE), and integer `block_count`, `should_count`,
`nit_count` from 0 through 10000. Approval requires zero blocks.
The reviewer key is required. Replay, current head and packet must agree.
A score is local metadata linked to the signed review card. It is stored
once per task, fence and head. Counts are outside the signed chain.

## Event stream and worker shutdown

`qorlounge-d run-once ROOM sync-sse SEAT` requests an outbound event
stream from the same HTTPS task endpoint. The 15-second request deadline
bounds each attempt. Only complete task snapshots advance the per-seat
Last-Event-ID in bridge_state. IDs allow up to 256 visible ASCII bytes.
Events are limited to 1 MiB. An empty ID resets resume. Redirects fail.
Unsupported status or media type falls back to polling. Retry hints are
capped at one minute. Transport retries use the existing jittered backoff.
Explicit sync can also send a pending request. Other commands stay local.

Unix sends TERM to the worker group and allows up to 350 ms before KILL.
On Linux an operator can set QORLOUNGE_WORKER_CGROUP to a dedicated
absolute directory below /sys/fs/cgroup. The operator must place the
worker there. The optional kill hook checks worker membership and skips
the daemon's own group. Do not share a worker cgroup with other workloads.
Windows assigns a kill-on-close Job Object immediately after spawning.
Assignment failure stops the child. A descendant could start before
assignment. The taskkill tree fallback remains for assignment or
termination failure. Neither mechanism replaces account isolation.

## Operation and limits

- Unix uses a 0600 `ROOM/ipc/room.sock` in a 0700 directory. Startup refuses
  an occupied path, including a stale socket. Windows uses the local pipe
  `\\.\pipe\qorlounge-<sha256>` keyed by the canonical room path, with an
  first-instance check, owner ACL and remote clients disabled. Clients
  receive JSON or a fixed error code. Keep this endpoint private.
- The writer serializes work, reassignments and outbound sends. A long
  program can block another writer. Use short leases. Slots 0 through 244
  map to 100-port blocks starting at 41000 + 100 × slot. Choose distinct
  slots for concurrent rooms. The runner sets QOR_PORT_BASE and
  QOR_FENCE_TOKEN. After a timeout or three consecutive matching normalized
  failures on the same tree it appends a signed escalation. Process groups
  on Unix and taskkill on Windows provide best-effort teardown. Detached
  descendants can escape. Worktrees persist for inspection.
- Sync uses QORHUB_TOKEN_<SEAT> (uppercase, hyphens become underscores),
  then QORHUB_TOKEN, then the normalized `<seat>.token` file beside the key.
  The hosted loop relay (`qorhub.apps.grok.bot`) is retired as a primary
  task queue and trust surface under the QorHub v2 Standard (§1.1, §8.1):
  the canonical queue is the git-tracked `qor-loop/tasks/` files, and any
  remaining sync transport is untrusted — signed room state never depends
  on it. Redirects fail. Polling returns a count and does not change signed state.
  Retryable failures get up to three retries with bounded jitter. Repeat
  sync as needed. An earlier unsent request for the same task blocks later
  ones across seats. A reassignment queues a claim for the new builder.
  The service must allow the claim. A conflict needs human reconciliation.
- Reopening the database retains the same Idempotency-Key for each retry.
  Duplicate suppression depends on the receiver honoring that key.
  Keep secrets out of notes, results, branch names, program arguments
  and task IDs. These fields are user-controlled. The checks for common
  credential patterns cannot recognize arbitrary sensitive text.
- Use `cargo test --locked -p qorlounge-d -p qorlounge-mcp` for offline tests.
  They use a fake outbound bridge, local IPC, generated fixtures and a disposable
  Git repository. No hosted seat is required.

## Three-worker room trial

With Git on PATH and the locked crates cached, run from the repository root:

```sh
cargo test --locked --offline -p qorlounge-d --test room_replay -- --nocapture
```

This runs three local worker processes in separate detached worktrees. The
actors and review are scripted. The task is to sum 4, 6 and 9. Alpha misses
the last input. Beta gives the right answer after losing the assignment.
Gamma submits 19 under the current assignment. The test checks rejection
of duplicate, stale, self-review and wrong-revision actions, then checks
blind scoring and reopens the room to replay seven signed actions.

Success ends at `READY_FOR_OWNER`. The seven pending records remain local.
Never sync this fixture. Each run creates a new directory in the system
temporary area and uses fresh signing keys held only in memory. No hosted
account, model service or personal signing files are needed.
