# QorHub Protocol Observatory — UI/UX Design Spec (`T-0109`)

**Status:** Draft PR revision (`EXAMPLE-ONLY` / read-only local-file viewer — **NOT** the §5.3 Trusted Desk renderer, **NOT** wired to live logs, **NOT** a live signature console).

---

## 1. Less-Compact Four-Section Architecture

`T-0109` opens up the crowded single-viewport `10–11 px` layout into four clearly spaced sections (`14 px` base body type, `16 px`–`24 px` outer breathing room, `20 px` section spacing, responsive card grids down to `390 px` mobile width with clean vertical scroll and zero horizontal overflow):

1. **Trust Boundary & Two-Row Command Workspace (`.trust-strip` + `.command-bar`):**
   - Clear non-live boundary pill (`EXAMPLE-ONLY · LOCAL FILE + FIXTURES`), reduced-motion toggle, and keyboard hint strip.
   - Row 1 houses the observatory title, **Mode Switcher (`Fixtures (8)` | `Open Signed Log`)**, and live verdict / `trust_root` / `log_head` pills.
   - Row 2 houses roomy `13 px` scenario buttons OR the local `log.jsonl` (+ optional `summary.json`) `<input type="file">` picker + explicit 64-hex `trust_root` pin field.
2. **Signed Hash-Chain Hero (`#heroStage`):**
   - Primary chain canvas using a responsive grid (`repeat(auto-fill, minmax(215px, 1fr))`, stacking cleanly to `1fr` at phone width `<= 640 px`) with generous `12 px`–`14 px` card padding, readable `12 px`–`14 px` labels, explicit `prev_hash` links, platform-origin tags, inline SVG countdown chrono-rings on leases, blind-review chamber shutter (`seq 10–11`), and fail-closed crimson `REJECT` / `HOLD` locks.
3. **Origin Platform Lanes & Cross-Platform Handoffs (`#platformLanesSection`):**
   - Organizes agents strictly from data (`platforms.json` + classic offline `platforms.js` -> `window.QORHUB_PLATFORMS`), never hard-coded per agent in `app.js`.
   - Displays a **Cross-Platform Handoff Flow** strip (`#handoffTimeline`) with origin-colored pills and explicit platform-boundary arrows (`→ <Platform>`), plus one lane card per platform below.
   - Includes a visibly-labeled **Preview MOCK Handoffs (Unsigned)** toggle (`#lanes=mock`, OFF by default) showing an illustrative `MOCK DEMO ONLY · UNSIGNED · NOT A CHECKED LOG` flow across all lanes without inventing signatures or claiming `ACCEPT`.
4. **Version-Bound `MOCK` Console & Cryptographic Inspector (`.bottom-dock`):**
   - Side-by-side workspace (`1fr 1.25fr` on desktop/laptop, stacking to `1fr` on tablet/phone) with `12.5 px`–`15 px` controls, evidence tether chips, and a spacious `220 px` scrolling JSON inspector.

---

## 2. Data-Driven Origin Platform Lanes & the `UNKNOWN` Rule

- **Platforms shipped in `platforms.json` / `platforms.js`:**
  - **Antigravity** (`#a78bfa` violet): `AG-MAIN`, `AG-SCOUT`
  - **Devin desktop** (`#2dd4bf` teal): `DEVIN-MAIN`, `DEVIN-SCOUT`, `DEVIN-DATA`, `DEVIN-BACKUP`, `DEVIN-PRODUCT`, `DEVIN-TOOLS`, `DEVIN-COS`, `DEVIN-WRITER`
  - **Grok Bot** (`#e879f9` fuchsia): `QorVolution` (`[hub]`), `QorEng`, `QorProof`, `QorData`
  - **Con** (`#fb923c` orange): `Con` (Human Operator Gate)
  - **UNKNOWN** (`#94a3b8` slate fallback): generic unmapped/other lane
- **Strict Exact-ID Lookup (Zero Prefix Heuristics):** `window.QORHUB_PLATFORMS.resolveActor(actorId)` matches `actorId` (`entry.actor_id` / `entry.agent_id` / `entry.role`) strictly against exact strings in the `platforms` array. Adding a new platform or actor requires editing only the data map (`platforms.json` / `platforms.js`).
- **No Guessing (`UNKNOWN`):** Unmapped IDs — including EXAMPLE hub roles (`BROKER`, `MANAGER`, `SPEC-A`, `BUILDER-B`, `REVIEWER-C`, `GATE`, `RUNNER`), EXAMPLE vendor strings (`VENDOR_A`, `DESKTOP_APP_Y`, `API_FRAMEWORK_Z`), or synthetic prefixed names (`DEVIN-UNLISTED`, `AG-UNLISTED`, `QorFake`) — always render honestly in **UNKNOWN** (and observed `body.holder_role` / `holder_platform` / vendor fields are shown as metadata only).
- **Schema Role Constraint Note:** `ideas/agent-hub-checker/qorhub_replay/schemas/v0.4.json` restricts `role` to `^[A-Z][A-Z0-9-]{1,31}$` (uppercase ASCII only), which excludes mixed-case names (`QorVolution`, `QorEng`, `QorProof`, `QorData`, `Con`) from signed v0.4/v0.5 logs until schema support changes. Existing checked-in signed samples and fixtures keep their unmodified EXAMPLE roles without invented signatures.

---

## 3. Offline Cryptography, Gold Reserve Rule & Wording

- **Zero-server `file://` verification:** Classic end-of-body scripts (`fixtures.js`, `schema_v04.js`, `verifier.js`, `platforms.js`, `app.js`) with no `defer`, no `type="module"`, no `fetch`, no XHR, no WebSocket, no CDN, and no trademarked brand logos.
- **Fail-closed mutation handling:** `verifier.js` ports `qorhub_replay.check_log_bytes(..., mode="v0.5-canonical", optional_checks="none")`. Tampered logs (`samples/tampered-happy/log.jsonl`) fail at `first_bad_seq 16` (`BAD_SIGNATURE`, exit `20`) even if an advisory `summary.json` claims `ACCEPT`; trailing entries collapse into `UNTRUSTED TAIL`. `MOCK` approve / advance / hold enable **only** when a **loaded** signed log is in a full checked `ACCEPT` state (`first_bad_seq` is none, report verdict `ACCEPT`, viewing the end of the chain). They stay disabled on `REJECT`, `HOLD`, `PARTIAL`, `INCOMPLETE`, mid-chain prefixes, and in `Fixtures (8)` MOCK mode.
- **Gold `#e4c56d` Reservation & Amber `#fcd34d`:** **`#e4c56d` is RESERVED exclusively for scope-limited surfaces and is absent from CSS, HTML, JS, JSON, fixtures, samples, platform accents, and every PNG/GIF pixel.** `#fcd34d` marks `MOCK` approval and unsigned mock-demo notices only. Chain links use neutral wording (`prev_hash match` / `genesis 0x64`) and never claim scope-limited a controller.
- **Reduced Motion:** `init()` seeds from `window.matchMedia("(prefers-reduced-motion: reduce)")` and listens for OS `change` events (overridden cleanly by `#reduced=1` / `#reduced=0` or `Reduced Motion` toggle).

---

## 4. Checked-In Screenshots (`ideas/agent-hub-ui/screenshots/`)

- `01-happy-mid-chain.png` (desktop `1440 px`, `#scenario=happy&step=10`)
- `02-happy-advance.png` (desktop `1440 px`, `#scenario=happy&step=17` — default fixture view)
- `03-tripwire-hold-lock.png` (desktop `1440 px`, `#scenario=tripwire-advance`)
- `04-gate-hold-refused.png` (desktop `1440 px`, `#scenario=gate-hold-advance`)
- `05-loaded-clean-signed-log.png` (desktop `1440 px`, clean `samples/clean-happy/log.jsonl` + `summary.json` -> `ACCEPT · EXIT 0`)
- `06-loaded-tampered-fail-closed.png` (desktop `1440 px`, tampered `samples/tampered-happy/log.jsonl` + `clean-happy/summary.json` -> `REJECT · EXIT 20`, approve disabled)
- `07-platform-lanes-mock-handoffs.png` (desktop `1440 px`, `#scenario=happy&step=17&lanes=mock` — visibly labeled `MOCK DEMO ONLY · UNSIGNED · NOT A CHECKED LOG`)
- `08-phone-390px-view.png` (narrow phone `390 px` width layout check)
- `happy-playthrough.gif` (retained `T-0097`/`T-0099` `960 px` sequential weld capture; `0` `#e4c56d` pixels)

## 5. Honest limits

- Local-file / `file://` viewer only; `EXAMPLE-ONLY` synthetic keys by default unless the operator enters an explicit 64-hex trust-root pin.
- Fail-closed on mutation, signature error, non-canonical formatting, truncation, or pin mismatch; untrusted entries at or after `first_bad_seq` are never displayed as approved.
- Not the §5.3 Trusted Desk renderer, not wired to live logs, live keys, or `qor-loop` operations, and never claims scope-limited a controller.
- Gold `#e4c56d` is reserved for scope-limited surfaces and is unused here. This viewer does not label a state in reserved gold.
- **Missing final newline (known shared behavior):** an otherwise complete last line that is missing only the trailing newline is `ACCEPT` in both Python `qorhub_replay.check_log_bytes(..., mode="v0.5-canonical", optional_checks="none")` and `verifier.js`. A truncated / torn last line is `REJECT` and untrusted in both. The Python checker is not changed here; the UI stays in agreement with it.
- v0.4 / v0.5 `$defs.role` is `^[A-Z][A-Z0-9-]{1,31}$`, so mixed-case ids such as `QorVolution` or `Con` cannot appear as signed `role` values. Signed EXAMPLE logs keep EXAMPLE roles and render them `UNKNOWN`.
