# QorHub

[![QorHub MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/ConWan30/qorhub/badges/score.svg)](https://glama.ai/mcp/servers/ConWan30/qorhub) [![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/conwan30/qorhub)

QorHub is an open, offline **Post-Quantum Cryptographic Agent Security Verification Standard**. One Rust `no_std` kernel (`qor-verify-core`) checks signed agent work logs, receipts and bundles identically in a browser, in Python, in C and on constrained targets — with post-quantum hybrid signatures (IETF RFC 10073 `mldsa65-ed25519-sha512`), DSSE envelopes, hardened canonical JSON, Merkle session seals and graded machine verdicts that state exactly what was checked. It can’t decide who won, judge fair play, approve a change or confirm someone’s identity.

The normative text is the [QorHub v2 Standard](docs/architecture/QORHUB_V2_STANDARD.md) (§1.1 strategic positioning, §2.4 graded verdicts and honest limits). Verification runs on your device or in your CI: no account, no upload, no hosted trust surface. Match records and QorTrio telemetry continue as a secondary Phase 3 physical-telemetry showcase on the same kernel.

## Try it in 60 seconds

[Start here](https://conwan30.github.io/qorhub/). Tap **Start here** to check the original sample. Look for **PASS**, then tap **Now change it**. The edited copy fails with `BAD_SIGNATURE`. No install or upload.

### Install `qorhub` CLI & `qor-inspector-mcp` (prebuilt binaries)

Download prebuilt `qorhub` CLI or read-only `qor-inspector-mcp` stdio binaries from the [`v2.0.0-rc.3` release](https://github.com/ConWan30/qorhub/releases/tag/v2.0.0-rc.3) (no Rust toolchain needed). Both `qorhub` and `qor-inspector-mcp` ship for Linux (`x86_64`), macOS (`arm64`), and Windows (`x86_64`) with `SHA256SUMS.txt`.

**Linux `qorhub` CLI (x86_64):**

```sh
BASE="https://github.com/ConWan30/qorhub/releases/download/v2.0.0-rc.3" && \
  curl -fsSLO "$BASE/qorhub-linux-x86_64.tar.gz" -O "$BASE/SHA256SUMS.txt" && \
  grep "qorhub-linux-x86_64.tar.gz" SHA256SUMS.txt | sha256sum -c - && \
  tar -xzf qorhub-linux-x86_64.tar.gz && ./qorhub --version
```

**`qor-inspector-mcp` archives:**

- **Linux (x86_64)** — `qor-inspector-mcp-linux-x86_64.tar.gz`
- **macOS (Apple Silicon / arm64)** — `qor-inspector-mcp-macos-arm64.tar.gz`
- **Windows (x86_64)** — `qor-inspector-mcp-windows-x86_64.zip`
- **Checksums** — `SHA256SUMS.txt`

**Linux (x86_64):**

```sh
BASE="https://github.com/ConWan30/qorhub/releases/download/v2.0.0-rc.3" && \
  curl -fsSLO "$BASE/qor-inspector-mcp-linux-x86_64.tar.gz" -O "$BASE/SHA256SUMS.txt" && \
  grep "qor-inspector-mcp-linux-x86_64.tar.gz" SHA256SUMS.txt | sha256sum -c - && \
  tar -xzf qor-inspector-mcp-linux-x86_64.tar.gz && ./qor-inspector-mcp --version
```

**macOS (arm64):**

```sh
BASE="https://github.com/ConWan30/qorhub/releases/download/v2.0.0-rc.3" && \
  curl -fsSLO "$BASE/qor-inspector-mcp-macos-arm64.tar.gz" -O "$BASE/SHA256SUMS.txt" && \
  grep "qor-inspector-mcp-macos-arm64.tar.gz" SHA256SUMS.txt | shasum -a 256 -c - && \
  tar -xzf qor-inspector-mcp-macos-arm64.tar.gz && ./qor-inspector-mcp --version
```

**Windows (PowerShell):**

```powershell
$base = "https://github.com/ConWan30/qorhub/releases/download/v2.0.0-rc.3"
Invoke-WebRequest "$base/qor-inspector-mcp-windows-x86_64.zip" -OutFile qor-inspector-mcp-windows-x86_64.zip
Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile SHA256SUMS.txt
$expected = (Select-String "qor-inspector-mcp-windows-x86_64.zip" SHA256SUMS.txt).Line.Split()[0]
if ((Get-FileHash qor-inspector-mcp-windows-x86_64.zip -Algorithm SHA256).Hash.ToLower() -ne $expected) { throw "SHA-256 mismatch" }
Expand-Archive qor-inspector-mcp-windows-x86_64.zip -DestinationPath . -Force
.\qor-inspector-mcp.exe --version
```

Move `qor-inspector-mcp` (or `qor-inspector-mcp.exe`) onto your `PATH`, then add it to any MCP stdio client (Cursor, Claude Desktop, Windsurf):

```json
{
  "mcpServers": {
    "qorhub-inspector": {
      "command": "qor-inspector-mcp"
    }
  }
}
```

### Offline single-file checker (`qorhub-check.html`)

Download the standalone [`qorhub-check.html`](https://github.com/ConWan30/qorhub/releases/download/v2.0.0-rc.3/qorhub-check.html) from the [`v2.0.0-rc.3` release](https://github.com/ConWan30/qorhub/releases/tag/v2.0.0-rc.3), check its SHA-256 digest, and open it directly via `file://` in any browser — it bundles the WASM kernel inline with `connect-src 'none'` and makes zero network calls:

```sh
BASE="https://github.com/ConWan30/qorhub/releases/download/v2.0.0-rc.3" && \
  curl -fsSLO "$BASE/qorhub-check.html" -O "$BASE/SHA256SUMS.txt" && \
  grep "qorhub-check.html" SHA256SUMS.txt | sha256sum -c -
```

(On macOS, replace `sha256sum -c -` with `shasum -a 256 -c -`.)

### Node.js `qorhub-mcp` wrapper (`packages/qorhub-mcp`)

If you prefer Node.js over manual archive downloads, [`packages/qorhub-mcp`](packages/qorhub-mcp/README.md) is a zero-dependency wrapper that downloads the matching `qor-inspector-mcp` release archive, checks its SHA-256 digest fail-closed against `SHA256SUMS.txt`, caches the binary locally, and launches `qor-inspector-mcp` over stdio.

From a clone of this repository (or via `npx -y qorhub-mcp` once published to npm):

```sh
npx --yes --package=./packages/qorhub-mcp qorhub-mcp --version
```

### Ecosystem integrations (zero external dependencies)

- **[ConWan30/qorhub-action](https://github.com/ConWan30/qorhub-action)** (`@v1`) — GitHub Action PR gate that checks ML-DSA-65 receipts and separation of duties using the prebuilt `v2.0.0-rc.3` `qorhub` CLI with SHA-256 digest checks.
- **[ConWan30/qorhub-hooks](https://github.com/ConWan30/qorhub-hooks)** — Automatic receipt hooks for Claude Code (`Stop`) and Codex CLI (`notify`).
- **[ConWan30/qorhub-py-agents](https://github.com/ConWan30/qorhub-py-agents)** — Stdlib-only Python SDK for LangGraph, CrewAI, and OpenAI Agents SDK handoffs.
- **[ConWan30/qorhub-openfactory](https://github.com/ConWan30/qorhub-openfactory)** — Multi-agent receipt adapter for OpenFactory workflows.

## Pick your path

- **Track A · Developers (primary)** — [Issue a work log](docs/pilot/stage02/QUICKSTART.md) and check it with the [CLI or GitHub Action](actions/qorhub-verify/README.md). This is the v2 wedge: signed agent work, checked offline against caller-pinned keys.
- **Track B · Leagues (Phase 3 showcase)** — [Check a match sidecar](docs/pilot/stage02/LEAGUE-QUICKSTART.md) against a receipt. A signature cannot decide a winner. Match tooling is maintained as the secondary physical-telemetry showcase, not the primary surface.

## Everything else

| When you want to… | Open |
|---|---|
| Check format stability and run the freeze test | [Public formats](docs/specs/FORMATS.md) |
| Choose a file or tool | [Start guide](docs/START-HERE.md) |
| Check your own files | [Browser workbench](https://conwan30.github.io/qorhub/check/#mode-dock-h) |
| Review a bundle and its keys | [Bundle guide](docs/specs/QOR-BUNDLE-V1.md) |
| Replay locally | [Offline console](ideas/agent-hub-console/index.html) |
| Build the checker | [Build from source](#quickstart) |
| Release history | [Changelog](CHANGELOG.md) |

<details>
<summary>Illustrations and project links</summary>

<h1 align="center"><img src="docs/assets/qorhub-logo.svg" width="230" alt="QorHub"></h1>

<p align="center">
  <a href="https://qortime.com">QorTime</a> ·
  <a href="web/check/index.html">Browser verifier</a> ·
  <a href="ideas/agent-hub-console/index.html">Offline console</a> ·
  <a href="https://conwan30.github.io/qorhub/">QorHub home</a> ·
  <a href="https://conwan30.github.io/qorhub/check/">Try the verifier</a> (runs entirely in your browser, no uploads or telemetry)<br>
  <a href="#quickstart">Quickstart</a>
</p>

![Offline Ed25519 verification for hash-chained work logs, receipts and QorTrio sidecars](docs/assets/qorhub-hero.svg)

<p align="center">
  <a href="LICENSE"><code>Apache-2.0</code></a> &nbsp; <code>Rust · no_std</code> &nbsp; <code>Zero network · verification</code> &nbsp; <code>Phases 1–4 · shipped components</code>
</p>

![A build and review enter a hash chain. Editing a signed score fails the signature check. Full log replay and local tools report distinct results.](docs/assets/qorhub-demo.gif)

<p align="center">16-second illustration · <a href="docs/assets/qorhub-demo.mp4">Download MP4</a> · <a href="docs/demo/render_demo.py">Render locally</a></p>

</details>

## Quickstart

With Rust, the `wasm32-unknown-unknown` target and Node.js 24 installed, build the page from the repository root:

```sh
./scripts/build_check_page.sh
node web/check/tests/test_check.mjs
```

Open `web/check/index.html` from disk and choose **Run conformance vectors**. Expect **34 passed**. To check your own evidence, select **Log Chain** and supply independent role keys, or **QorTrio Sidecar** and supply the expected receipt hash and signer key. GitHub displays the HTML source; the built page runs locally.

For the workspace, native library and full sweep (Python 3.13 and `cryptography` for the Python suites):

```sh
cargo test --workspace --locked
cargo build --locked --profile release-ffi -p qor_core
./scripts/run_all_tests.sh
```

The initial build needs locally available dependencies or access to the package registry. The verifier itself needs no network. To regenerate the illustration, run `python3 docs/demo/render_demo.py` with Pillow 13, DejaVu Sans and FFmpeg installed; without FFmpeg the script produces just the GIF.

### Stage 02 offline issue & CI check

Attach caller-pinned `qorhub.log.v0.6` work logs or Track B `qortrio.sidecar.v1` records to external repositories or league match archives without a backend, account, or workflow secrets:

- [scripts/qorhub_issue.py](scripts/qorhub_issue.py): offline Ed25519 keygen and locked `qorhub.log.v0.6` issuer (`trust_root` and `hop` entries).
- [scripts/qorhub_issue_sidecar.py](scripts/qorhub_issue_sidecar.py): offline Track B `qortrio.sidecar.v1` signer bound to a read-only `qor-receipt/v0` JCS SHA-256 digest.
- [scripts/qorhub_check.sh](scripts/qorhub_check.sh): portable local CLI check running the compiled `qor-verify-wasm` kernel in `log`, `sidecar`, `receipt` or `bundle` mode with caller-supplied keys.
- [actions/qorhub-verify/README.md](actions/qorhub-verify/README.md): offline GitHub Action (`pull_request`, read-only permissions) matching `scripts/qorhub_check.sh`.
- [docs/pilot/stage02/QUICKSTART.md](docs/pilot/stage02/QUICKSTART.md): 3-minute setup guide for external repositories.
- [docs/pilot/stage02/LEAGUE-QUICKSTART.md](docs/pilot/stage02/LEAGUE-QUICKSTART.md): 3-minute Track B setup guide for non-gambling, non-wager competitive leagues.

### Coupled Proof Bundles (`qor.bundle.v1`) & Key Manifests

Package multi-layer match artifacts (`qor-receipt/v0`, optional `qortrio.sidecar.v1`, optional `qortime.aux.hash_stamp.v1`) or agent logs (`qorhub.log.v0.6`, optional `commit_sha`, optional `hash_stamp`) with explicit cross-layer SHA-256 coupling under caller-pinned `qorhub.keys.v1` manifests:

- [docs/specs/QOR-BUNDLE-V1.md](docs/specs/QOR-BUNDLE-V1.md): wire specification for `qorhub.keys.v1`, `qortime.aux.hash_stamp.v1`, and `qor.bundle.v1`, including secret-field bans (`PRIVATE_KEY_FORBIDDEN`), digest coupling rules, and honest verdict composition.
- [scripts/qorhub_bundle.py](scripts/qorhub_bundle.py): stdlib-only offline CLI (`manifest` and `pack`) with preflight coupling checks, `O_CREAT | O_EXCL` lockfiles, and atomic LF writes.
- [actions/qorhub-verify/README.md](actions/qorhub-verify/README.md): portable offline GitHub Action and local CLI (`scripts/qorhub_check.sh`) with `--mode bundle` support.
- [Try the verifier](https://conwan30.github.io/qorhub/check/) (or local [web/check/index.html](web/check/index.html)): zero-upload browser verifier; coupled bundle checks report caller-pinned cryptographic/coupling results (`ABSTAIN_UNCERTAIN` and `PARTIAL` stay distinct from `PASS`), do not grant operational `ACCEPT` or replace full log-rollback checks, and do not identify who operated a controller or machine.

### Waves W1–W5 & Phase 2A (`v2.0.0-rc.3`)

The `v2.0.0-rc.3` release candidate expands the offline v2 kernel, agent-to-agent transport, OS sandbox boundary, multi-backend adversarial suite, and read-only MCP inspection surface:

- **Wave W1 — Signed Git Outbox & Split-View Spine (`qor.lounge.inbox.v1`):** [crates/qor-lounge-a2a/](crates/qor-lounge-a2a/), [crates/qorlounge-d/](crates/qorlounge-d/), and [crates/qor-verify-core/](crates/qor-verify-core/) implement signed Git outbox transport (`refs/heads/qor/outbox/<seat>`), C2SP witness checks, and fail-closed split-view and rollback quarantine.
- **Wave W2 — Base-Pinned SoD Gate & Offline `qor.bundle.v2` `/check/`:** Base-pinned separation-of-duties enforcement (`sod_gate`) and offline `qor.bundle.v2` checking in the static `web/check/` (`connect-src 'none'`) browser workbench.
- **Wave W3 — Mandate Sandboxing, Chain Replay & MCP Tool Pinning:** [crates/qor-mcp-proxy/](crates/qor-mcp-proxy/) enforces OS sandbox boundaries, mandate-attenuation lattice checks (`check_attenuation` and `parent_mandate_sha256` replay), and SHA-256 MCP tool-schema pinning.
- **Wave W4 — Dual-Plane Taint-to-Sandbox Binding:** Cross-account dual-plane taint-DAG join semilattice propagation (`max(local, incoming)`) with fail-closed `QUARANTINE_TIER` downgrade bound directly to sandbox execution policy.
- **Wave W5 — 6-Backend Adversarial Harness & Open A2A Spec:** [docs/specs/v2/vectors/adversarial.v1.json](docs/specs/v2/vectors/adversarial.v1.json), CI mutation self-checks across verification backends, and the open [QOR_LOUNGE_INBOX_V1.md](docs/specs/v2/QOR_LOUNGE_INBOX_V1.md) / `qor.lounge.inbox.v1.schema.json` wire specification.
- **Memory Ledger v0 (`qor.memory.ledger.v1`):** [crates/qor-memory-ledger/](crates/qor-memory-ledger/) is a factory-neutral, offline-verifiable hash-chained memory ledger. Raw memory stays in a local private store; each signed entry carries `content_digest`, provenance, taint, and `prev_hash`. The tip digest `memory_ledger_head` is the value an Agent Passport or action receipt can carry. See [docs/specs/v2/QOR_MEMORY_LEDGER_V1.md](docs/specs/v2/QOR_MEMORY_LEDGER_V1.md).
- **Phase 2A — Read-Only QorHub Inspector BYOK MCP Server (`qor-inspector-mcp`):** Strictly read-only JSON-RPC stdio MCP server inside [crates/qor-mcp-proxy/](crates/qor-mcp-proxy/) (`inspect_bundle_v2`, `explain_check_ids`, `list_failure_classes`, all `readOnlyHint: true`). Runs `qor-verify-core` first to lock an authoritative deterministic header, places optional BYOK commentary underneath as strictly non-authoritative text bound only to emitted `check_id`s with deterministic wording scrubbing, enforces hard bad-BYOK abstention (`MAX_BYOK_ATTEMPTS = 2`), and defaults telemetry off behind a compile-time closed `FailureClassId` enum.

See [CHANGELOG.md](CHANGELOG.md) for the release summary.

## From records to results

![MCP and A2A transcripts become logs. The Rust core supplies strict canonical JSON and Ed25519 checks to bindings with distinct scopes.](docs/assets/qorhub-architecture.svg)

**01 · Replay agent work.** The [adapter](ideas/agent-hub-adapter/) turns recorded MCP and A2A calls into `qorhub.log.v0.6` entries. Builders and reviewers sign each hop. The [replay checker](ideas/agent-hub-checker/) evaluates the entire chain. The [end-to-end harness](ideas/agent-hub-e2e/) exercises seven edited-copy cases alongside the [34 conformance vectors](ideas/agent-hub-contract/vectors/conformance.v0.json).

**02 · Check locally.** The [Rust kernel](crates/qor-verify-core/) exposes strict JSON and signature checks through [Wasm](crates/qor-verify-wasm/) and [PyO3](crates/qor-verify-py/). The [Forge gatekeeper](python/qorhub/forge/) applies Git policy. The [Learning Graph](python/qorhub/graph/) turns reviewed failures into budgeted preflight rules.

**03 · Connect evidence.** A [QorTrio sidecar](crates/qor-verify-core/src/sidecar.rs) binds six correlations to the canonical receipt digest. The browser shows the signed summary, including uncertainty. [Replay lesson ingestion](python/qorhub/graph/sidecar_lessons.py) groups recurring failures without promoting unsigned observations to active rules.

**04 · Embed verification.** The [receipt verifier](crates/qor-verify-core/src/receipt.rs) checks `qor-receipt/v0` signatures from every player and the referee against at least one caller pin. It does not replay match evidence. The [C99 ABI](crates/qor-verify-c/) builds static and shared libraries with panic containment under `release-ffi`. The [UE5 runtime scaffold](plugins/ue5/QorTimeVerify/) wraps that ABI. The C receipt entry point (`qor_verify_receipt_v0_json`) delegates directly to the Rust core and is checked end-to-end against the real `release-ffi` static library from C++17.

> **Scope matters.** Only full log replay returns an operational `ACCEPT`. The browser checks the cryptographic chain, not rollback or high-water marks. A signed receipt is not a ruling on who played.

## Repository guide

- Repositories: [ConWan30/qorhub](https://github.com/ConWan30/qorhub) (public Apache-2.0 release; GitHub Pages at [conwan30.github.io/qorhub/](https://conwan30.github.io/qorhub/) and [/check/](https://conwan30.github.io/qorhub/check/)).
- Commit identity: `ConWan30 <218774523+ConWan30@users.noreply.github.com>` only

<details>
<summary>Package map, layout history and verification commands</summary>

This repository was split out of `ConWan30/qor-loop` at commit `cba117f`.

## Phase 1 components (shipped)

| Path | What it is |
| --- | --- |
| `ideas/agent-hub-contract/` | U0 contract core `qorhub_contract`: `SPEC-v0.6.md`, JSON schemas, strict RFC 8785 JCS, folder `tree_sha`, 34 conformance vectors pinned by SHA-256 |
| `ideas/agent-hub-writer/` | v0.6 signed log writer `qorhub_write` (append, head sidecar, locks, policy keys) plus a Windows harness |
| `ideas/agent-hub-checker/` | Offline replay checker `qorhub_replay` with the v0.6 INTERFACE gate and exact reject codes |
| `ideas/hub-harness/` | Hop and ledger harness `qorhub_harness` |
| `ideas/agent-hub-advance/` | Stateless advance gates and state machine `qorhub_advance` |
| `ideas/agent-hub-reel/` | Evidence ledger and reel verifier `qorhub_reel` |
| `ideas/agent-hub-loop/` | Print-only synthetic one-task shadow loop `qorhub_loop` |
| `ideas/agent-hub-runner/`, `ideas/agent-hub-tools/` | Repository scanner `qorhub_runner` and small tools `qorhub_tools` |
| `ideas/agent-hub-e2e/` | End-to-end harness: real fixture git repository, one log spine, nine package interfaces, seven edited-copy cases |
| `ideas/agent-hub-adapter/` | MCP and A2A recorded-transcript adapter `qorhub_adapter` (offline) |
| `ideas/agent-hub-pq/` | Post-quantum transition draft `qorhub_pq` (v0.7 draft, vectors) |
| `ideas/agent-hub-ui/`, `ideas/agent-hub-console/` | Offline browser hash-chain viewer and replay console (open from `file://`) |
| `ideas/agent-hub-v0.1/` to `ideas/agent-hub-v0.4/` | Earlier log-format prototypes; `agent-hub-v0.4` supplies the example keys used by fixtures |
| `ideas/agent-hub/` | Design notes, loop prompts, reviews, and repro scripts (including `t0091-repro`) |
| `ideas/2026-*-agent-hub-*.md` | Design documents for the log formats, writer, checker, and post-quantum transition |

### Layout note

Phase 1 keeps the `ideas/agent-hub*` directory structure exactly as it was in `qor-loop`. Every package pins its own `contract.json` with a `tree_sha` over its own folder, and the tests, the e2e harness, and the contract checks resolve sibling packages by that relative layout. Keeping the paths unchanged means all suites and `qorhub_contract validate --check-tree --check-vectors` pass with no path rewrites. Phase 2 code lives beside it in `crates/`, `python/qorhub/`, and `web/check/` and does not move the Phase 1 packages; any later move will regenerate contract pins and tree hashes in the same change.

### MCP and A2A adapter

[Bring your own agent](docs/BRING-YOUR-OWN-AGENT.md) — turn saved MCP or A2A calls into a signed example log and check it locally.

`ideas/agent-hub-adapter/` converts a recorded MCP `tools/call` transcript or a recorded A2A send, status, and artifact transcript into one signed `qorhub.log.v0.6` log and then runs the checker INTERFACE gate. The adapter verdict is the checker verdict. The new log is staged in a hidden directory beside `--out-log` so the final publish is a same-filesystem rename (no cross-device `EXDEV` failure on another mount such as `/workspace` or `/dev/shm`), and it is published only after `ACCEPT`. Refused, rejected, or crashed runs leave no output log, no staging directory, and no directory the run created. See `ideas/agent-hub-adapter/README.md`.

## Running the tests

Requirements: Python 3.13, Node.js for the console and `/check` tests, a Rust toolchain with the `wasm32-unknown-unknown` target for the `/check` Wasm build, and the `cryptography` package for the writer and adapter. The repository must have at least one commit, because contract checks read package contracts from git `HEAD`.

Run everything (Python suites under `-W error`, the e2e harness, every package contract check, vector run, the console test, and the `/check` page Wasm build and Node tests):

```sh
scripts/run_all_tests.sh
```

Run one suite, for example the adapter:

```sh
PYTHONPATH=ideas/agent-hub-adapter:ideas/agent-hub-contract:ideas/agent-hub-writer:ideas/agent-hub-checker \
  python3 -W error -m unittest discover -s ideas/agent-hub-adapter/tests -t ideas/agent-hub-adapter/tests
```

Check a package contract and the conformance vectors:

```sh
PYTHONPATH=ideas/agent-hub-contract python3 -m qorhub_contract validate ideas/agent-hub-adapter/contract.json --check-tree --check-vectors
PYTHONPATH=ideas/agent-hub-contract python3 -m qorhub_contract run-vectors
```

Whenever files inside a package folder change (other than its `contract.json`), recompute `tree_sha` with `python3 -m qorhub_contract tree-sha ideas/<package>`, update that package's `contract.json`, and commit before running the suites.

## Phase 2 components (shipped)

| Path | What it is |
| --- | --- |
| `crates/qor-verify-core/` | Shared Rust `no_std` verification kernel: strict RFC 8785 JCS (rejects duplicate keys), Ed25519, v0.6 hash-chain replay, conformance-vector runner |
| `crates/qor-verify-wasm/` | `wasm-bindgen` JSON bindings over the kernel (`verify_log_chain_pinned`, `verify_log_chain`, `canonicalize_jcs`, `run_conformance_vectors`) |
| `crates/qor-verify-py/` | PyO3 bindings over the same kernel, cross-tested against the stdlib Python verifier (`tests/test_differential.py`) |
| `python/qorhub/forge/` | Option A bare-Git gatekeeper overlay (policy, Ed25519 key classes, append-only `refs/qorhub/*`) |
| `python/qorhub/graph/` | Failure-to-Guardrail Learning Graph (`lessons.jsonl`, signed `BLOCK` findings to `CANDIDATE`, two-way counterfactual to `ACTIVE`, budgeted preflight briefs) |
| `web/check/` | Static zero-upload `/check` page: checks a `qorhub.log.v0.6` log against caller-pinned keys in the browser with `qor-verify-wasm`, plus a built-in 34-vector conformance self-test |

### `/check` page

Build and stage the Wasm kernel, then open `web/check/index.html` (from `file://` or any static host):

```sh
scripts/build_check_page.sh
```

The script runs `cargo build --locked --release --target wasm32-unknown-unknown -p qor-verify-wasm` and writes two git-ignored files under `web/check/generated/` (the Wasm bytes as a base64 script and the repository's `conformance.v0.json` as a string), so the page needs no fetch. The page sets a Content-Security-Policy with `connect-src 'none'`, reads files locally with `FileReader`, and uploads nothing. A passing check is labelled `CRYPTOGRAPHIC CHAIN VALID (caller-pinned; no rollback/high-water check)`; it is not an operational `ACCEPT`, because it does not check rollback or high-water marks, timestamps, entry limits, the full entry schema, or the v0.6 interface gate. Use the offline Python checker for full replay.

### Cold-install check

```sh
scripts/cold_install_check.sh
```

Exports the committed `HEAD` with `git archive` into a fresh temporary directory (no `.git` scratch state, no `target/`, no Python caches), then runs `cargo test --locked`, `cargo clippy --all-targets --locked -- -D warnings`, the PyO3 differential tests under `-W error`, the `web/check` Wasm build and Node tests, and `scripts/run_all_tests.sh`. It removes its temporary directory and exits `0` only if every check passes. Requirements beyond the Python suites: a Rust toolchain with the `wasm32-unknown-unknown` target, Node.js, and the crates already resolvable by `cargo --locked`.

</details>

## What `ACCEPT` means

`ACCEPT` means the checker replayed the recorded log and every pinned rule held for those bytes. It does not identify who operated a key, does not establish when something happened beyond the recorded fields, and does not describe live behavior. Fixture keys in tests are public deterministic example keys, not credentials.

## Contributing

Issues, bug reports, and Apache-2.0 contributions on the public release target [ConWan30/qorhub](https://github.com/ConWan30/qorhub).

## License

Apache-2.0. See [LICENSE](LICENSE).
