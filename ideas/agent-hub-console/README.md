# QorHub Replay Console (`ideas/agent-hub-console/`)

Offline, read-only, motion-animated control-center UI for inspecting `qorhub.log.v0.5` replay logs (`T-0186`, Draft PR #64).

> **Boundary:** Replay of a log file only · offline · read-only · no live data.

---

## How to Open

- **No server and no network required:** double-click `ideas/agent-hub-console/index.html` or open its `file:///.../ideas/agent-hub-console/index.html` path directly in Chrome, Edge, or another desktop/mobile browser.
- Use `#sample=<id>` (for example `#sample=clean-happy` or `#sample=tampered-happy`) to select a bundled sample on load, or drag and drop / choose a local `log.jsonl` file alongside its 64-hex `trust_root` pin.

---

## What Each Panel Shows

1. **Command Deck & Boundary Bar:** Persistent read-only replay banner, hash route indicator, Reduced Motion toggle, sample run selector, local `log.jsonl` loader, and 64-hex `trust_root` pin field (plus explicit `Use EXAMPLE-ONLY pin` helper).
2. **Contract Badge:** Displays `ideas/agent-hub-contract/contract.json` bundled snapshot metadata (`qorhub-contract`, `qorhub.contract.v0 · bundled snapshot`, `tree_sha cd48e6e7…7111`, `vectors_digest 3b76c4e1…1110`; not re-checked against `main` at runtime) and reports `pin_status: NOT PRESENT (v0.5 log) — not checked` for v0.5 logs.
3. **Replay Gate Verdict:** Shows overall run verdict (`ACCEPT` = green pass class `.is-pass`; every non-`ACCEPT` verdict renders as `STOPPED · <VERDICT>` with its named verifier/task/hold code or `no code emitted`), exit code, an explicit `EXAMPLE-ONLY PIN` badge whenever the active trust-root pin equals the bundled public example pin (including `ACCEPT`), and per-hop gate chips.
4. **Run Map (Role-Class Lanes & Hand-offs):** Orders hops across `BROKER → GATE → RUNNER → MANAGER → TEST_AUTHOR → BUILDER → REVIEWER → ARBITER` (plus any other observed roles), displaying role class, shortened `key_id`, line state/code, ISO timestamp, and animated `Motion.animate` connector hand-offs.
5. **Owner Approvals:** Read-only approval status (`Recorded owner approval`, `Failed approval check`, or `Waiting on Con (owner)` when no approval entry exists on a stopped run).
6. **Record Timeline & Hash-Chain Inspector:** Scrubbable range slider, Prev/Next controls, keyboard `←`/`→` navigation, animated hash-chain strip, signature/chain check badges, `prev_hash` / `entry_hash`, and canonical JCS JSON (`QORHUB_VERIFIER.jcsDumps`).
7. **Package Health:** Snapshot across all nine QorHub packages loaded from `data/status.js` (`data/status.json`).

---

## What It Does Not Do

- **Read-only replay of a log file:** Does not execute agents, open network connections, poll live feeds, or display any live data. Zero approve, merge, send, or trigger controls exist.
- **No crypto re-implementation:** All Ed25519 signature verification, SHA-256 checks, and RFC 8785 JCS canonicalization delegate strictly to `../agent-hub-ui/verifier.js` (`window.QORHUB_VERIFIER`) and `../agent-hub-ui/schema_v04.js` (`window.QORHUB_SCHEMA_V04`) read-only.
- **v0.5 verifier scope:** Uses the main-branch v0.5 verifier. `INTERFACE_*` gate error codes (from v0.6 / Wave B) are `UNKNOWN` here until the v0.6 verifier lands on `main`, and v0.5 logs show contract pin `NOT PRESENT (v0.5 log) — not checked` (never `"match"`).

---

## Bundled Sample Runs (`EXAMPLE-ONLY` Keys)

All bundled samples originate from `ideas/agent-hub-ui/` (`agent-hub-loop` outputs) using the `EXAMPLE-ONLY` test pin `eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd`. (`ideas/agent-hub-e2e/` commits no static log file, and running `ideas/agent-hub-e2e/run_e2e.py` on this Windows host stopped at its temporary `reel` `fixture_repo` `git add` step on a `D:` volume flagged for filesystem ownership, so no e2e sample is bundled.)

| Sample ID | Expected Verdict | Named Code | Entries | Traceable Origin (source path + SHA-256) |
| --- | --- | --- | ---: | --- |
| `clean-happy` | `ACCEPT` | `null` (`all checks clear`) | 18 | `ideas/agent-hub-ui/samples/clean-happy/log.jsonl` (`b393e80d0bc8b9355aca60461225ab3b4c94d9b763ec7fafb7afeecb90571f88`) |
| `tampered-happy` | `REJECT` | `BAD_SIGNATURE` (`seq 16`) | 18 | `ideas/agent-hub-ui/samples/tampered-happy/log.jsonl` (`bf0f06043045305637d48f72c58e4d8417c49e62304ee9bbf878fa9006a16462`; local `summary.json` generated from replay check) |
| `tripwire-advance` | `HOLD` | `TRIPWIRE_HOLD` (`seq 17`) | 18 | `ideas/agent-hub-ui/fixtures/tripwire-advance/log.jsonl` (`6a9358d56038e2d8f3305a75500188d7d70cdc7d0871781cea5dfcf6556a4c77`) |
| `no-approval` | `INCOMPLETE` | `null` (waiting on owner) | 16 | `ideas/agent-hub-ui/fixtures/no-approval/log.jsonl` (`cab108229ea70cf7ba92f5c4943e772fc6f3e2d4eae50e4ab598baa005197441`) |

---

## Package Health (`data/status.json`)

Measured in a single run on `MyTurn (Windows)` at commit `f38b63829348eb691bbcb07e46b8ae4dc0851333` (`last_updated: 2026-12-10 15:11 CST`, `PYTHONDONTWRITEBYTECODE=1`; snapshot at `f38b638`, not current `main`; counts are from this run only with no claims beyond `data/status.json`):
- 8 of 9 packages exited `0` (`agent-hub-writer` 58/58, `hub-harness` 12/12, `agent-hub-checker` 38/38, `agent-hub-advance` 50 passed / 1 skipped, `agent-hub-reel` 93 passed / 5 skipped, `agent-hub-loop` 9/9, `agent-hub-runner` 3/3, `agent-hub-tools` 9/9).
- `agent-hub-ui` (`python -m unittest ideas/agent-hub-ui/test_signed_log_verifier.py`) recorded `ran: 9, passed: 8, failed: 1`, `failing_test: UNKNOWN`, `error_class: UNKNOWN` — `cause not yet identified (Linux 9/9; known setUpClass flake under parallel load)`. (A standalone re-run of `test_signed_log_verifier.py` on MyTurn at `f38b638` exited `0`, `9/9` in `4.454s`; the `8/9` snapshot row is preserved as originally measured and marked `FAIL` in the table.)

---

## Vendored Motion Library

- **Package:** `motion` version `15.0.2` (MIT License, [vendor/motion/LICENSE.md](vendor/motion/LICENSE.md))
- **Source tarball:** `https://registry.npmjs.org/motion/-/motion-15.0.2.tgz`
- **Local UMD bundle:** `vendor/motion/motion.js`
- **SHA-256 (`vendor/motion/motion.js`):** `e336d2b1d398ebd0255fe3ec26eb2fceac9bae15bd3dd4b9193801e1bd2145a3`
- **Motion policy:** Animates `transform` and `opacity` only via `Motion.animate`; honors `prefers-reduced-motion: reduce` and the `Reduced Motion` header toggle (snapping straight to final state).

---

## Tests & Rebuilding Offline Data

```powershell
# Rebuild offline JSON/JS data twins (writes data/contract.*, data/samples.*, data/status.js)
python ideas/agent-hub-console/tools/build_data.py

# Run headless Node verification + static wording/offline guards
node ideas/agent-hub-console/tests/test_console.mjs

# Dev-only: drive local headless Chrome over DevTools to emulate exact viewports and write screenshots/ (not used at runtime)
node ideas/agent-hub-console/tools/capture_screenshots.mjs
```

---

## Screenshots (`ideas/agent-hub-console/screenshots/`)

- `screenshots/desktop-1440x900-accept.png` — Desktop `1440×900`, `clean-happy` (`ACCEPT`)
- `screenshots/desktop-1440x900-stopped.png` — Desktop `1440×900`, `tampered-happy` (`STOPPED · REJECT` / `BAD_SIGNATURE`)
- `screenshots/mobile-360x780-accept.png` — Mobile `360×780`, `clean-happy` (`ACCEPT`, scrolled to gate panel)
- `screenshots/mobile-360x780-stopped.png` — Mobile `360×780`, `tampered-happy` (`STOPPED · REJECT` / `BAD_SIGNATURE`, scrolled to gate panel)
