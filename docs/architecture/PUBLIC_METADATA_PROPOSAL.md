# Public Metadata Proposal (T-0253)

Exact copy-paste replacement strings for Con's public GitHub surfaces, aligned
to the QorHub v2 positioning in `QORHUB_V2_STANDARD.md` (§1.1, §2.4, §8.1).
**Do not apply without Con's explicit approval.** This file proposes text only;
no profile or repository metadata is edited by the T-0253 pull request.

## 1. `ConWan30` profile bio

Current state: the live one-line bio ends with a gaming overclaim (exact text
on the live profile). Replace the whole bio with:

```text
Building QorHub: an open, offline post-quantum cryptographic agent security verification standard. Rust, DSSE, RFC 10073 hybrid signatures.
```

## 2. `ConWan30/qorhub` repository description and homepage

Replace the repository description with:

```text
Open, offline post-quantum cryptographic agent security verification standard: one Rust no_std kernel checking signed work logs in browser, Python, C and CI, with graded verdicts and honest limits.
```

Set (or keep) the website/homepage field as:

```text
https://conwan30.github.io/qorhub/
```

## 3. Sibling repositories (notes only, no edits proposed in T-0253)

- `qortime-ai`: describe as a Phase 3 physical-telemetry showcase that issues
  signed timestamps consumed by QorHub checks, not as a primary trust surface.
- `QorTroller`: describe as Phase 3 physical-telemetry input (controller and
  capture sidecars) whose records QorHub can check; avoid any wording that
  suggests the tooling judges play or identifies a player.

## 4. Application checklist (for Con)

1. Paste the §1 string into the profile bio; save.
2. Paste the §2 strings into the `qorhub` repository About fields; save.
3. Optionally mirror the §3 one-liners into the sibling repositories' About
   fields.
4. Reply on the T-0253 Draft PR confirming application, so AG-MAIN can record
   the change in `qor-loop/log/`.
