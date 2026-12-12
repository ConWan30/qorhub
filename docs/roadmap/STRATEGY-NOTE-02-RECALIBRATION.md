# Strategy Note 02 · Can someone else check the record?

**Decision: test two audiences before choosing a distribution channel.** This
revises the sequence in Strategy Note 01, not the standard of evidence.
The numbers below are proposed pilot gates, not adoption results.

## What changed and why

1. **Bring matches forward from Stage 04.** A new PR check competes with
   familiar CI signals. A signed match with an uncertain observation makes
   the difference between a valid record and a ruling tangible. QorTime and
   QorCap give us both examples now. Test both before investing in either.
2. **Remove setup from Stage 01.** Cloning a repository, installing Rust and
   opening a local file measure toolchain familiarity before trust. Serve the
   built verifier at `/check/` under the public GitHub Pages project path,
   with static one-click examples, no paid infrastructure and no application
   backend. Keep the local build for offline use.
3. **Start from shipped capabilities.** The public Apache-2.0 export of
   `ConWan30/qorhub` launched at `5880490`. The native integration in PR #13
   connected the C99 receipt entry point to Rust. C++17 end-to-end checks
   linked the real `release-ffi` `libqor_core.a` and reported no ASan, LSan
   or UBSan findings. That is not an Unreal project build. Defer broader UE5
   distribution until a studio identifies a specific integration need.

## Stage 01 · ten unaided sessions

Recruit five outside developers and five gamers or league reviewers. Give
each person their track's fingerprint through a separate trusted channel
before sending the page. Alternate which example they open first. Start the
five-minute clock at page open. No hints or setup assistance. The buttons
label the examples, so repeating their labels is not evidence of understanding.

- **A — PR review.** Compare signed build and review hops with a changed
  review outcome. Ask the reviewer to locate the changed field and compare
  the full SHA-256 fingerprint of the raw Ed25519 key. Chain validity alone
  does not grant operational approval or establish that tests actually ran.
- **B — match review.** Compare two QorTrio sidecars for the signed
  `qor-receipt/v0` example in the Rust `signed_envelope` test. The example
  card supplies the expected full receipt digest as well as the signer
  fingerprint. The valid sidecar has an uncertain HUD observation. The edited
  one changes its status without a corresponding signature. The page checks
  the sidecar against the supplied digest; it does not verify the parent
  receipt or decide the winner.

Ask exactly: **What changed? Which key did you trust? What can't this result
tell you?** Count success only when both checks are completed unaided within
five minutes and all three answers identify the edit, independent key source
and limit of the result. A bundled pin is demonstration data, not an
independent trust root. Stop on a false pass, privacy leak or misleading badge.

Advance at **8/10** successful sessions. Record successes out of five per
track, time to first check, key confusion and voluntary requests to try a
second record. Prioritize the track with more successful participants who
actually bring a second record. Break ties by unaided completion, then
repeat with a fresh cohort if still tied. Do not infer market size from five
people. If the gate fails, correct the handoff and rerun before expanding.

## Later gates

- **02 · repeat use.** Test a PR action or a league handoff with five
  external repositories or leagues. Require three to repeat on a different
  record with an independent reviewer. Automatic reruns do not count.
- **03 · sharing.** Compare plain links with scope-labelled cards. Of 30
  distinct recipients completing checks, seek six new issuers and three
  whose records someone new checks. Repeat in a second cohort.
- **04 · expand carefully.** Retest the other audience with ten participants.
  Require eight correct interpretations and three voluntary repeat shares.
  For matches, include partial and uncertain outcomes before considering
  competitive uses.
- **05 · paid operations.** Seek two unrelated paid pilots for policy, key
  rotation, retention or exports. Keep independent verification free and
  require exported records to remain checkable without hosted access.

## Measurement and release boundaries

Use a 30-day observation window. Count external teams with independent checks
on two different records. Report activation (unaided successes / attempts),
median completion time, conversion (new issuers / distinct checking recipients),
sharing multiplier (new issuers independently checked / original issuers)
and retention (returning teams / eligible teams with a full window).
Deduplicate people per cohort. Record missing observations separately.
Use consented notes or voluntary confirmations only. No silent analytics,
receipt uploads or tracking links. The static host receives ordinary page
requests; after loading, sample checks run in the browser.

After review and owner approval, include the workflow and samples in the
curated public export. Select GitHub Actions as the public Pages source.
The workflow stages only the verifier under `check/` on public `main` pushes
or manual runs. Confirm the deployed path, both pairs and independent cards
before inviting participants. A private build or draft does not publish it.
