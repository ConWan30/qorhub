# QorHub V2 Verify Action

Offline pull-request gate for QorHub v2 evidence bundles. Wraps the
statically compiled `qor_verify_cli` binary: it verifies the bundle
cryptographically against a pinned `qor.anchor_policy.v2` plus a pinned
`qor.gate_trust.v1` (never a structural-only check), grades the outcome
as a `qor.verdict.v2` code, and emits a SLSA Verification Summary
(in-toto Statement v1).

## Evidence model

`VERIFIED_ANCHORED_PQ` requires BOTH legs to verify cryptographically:

1. **Session chain** — a `qor.dsse.v2` envelope (`payloadType`
   `application/vnd.qorhub.session.v2+json`) whose payload `seal_root`
   equals the anchor's `session_root_sha256`, signed by a session
   signer pinned in `qor.gate_trust.v1`. An anchor receipt without a
   cryptographically checked session envelope can never reach the top grade
   (`ABSTAIN_UNCERTAIN` / `FAILED`, non-zero exit).
2. **Anchor** — `qor.anchor.v2` rail-A checkpoint quorum
   (Rekor/C2SP/SCITT path via `evaluate_anchor_policy`), plus a real
   signed IIP-66 `rail_b_receipt` (`IotexRailBReceipt`, delegate
   signatures checked via `pq::verify`) whenever the evidence or the
   policy quorum touches rail B. A structural `rail_b` member without
   delegate signatures fails closed (`FAIL_ANCHOR_QUORUM_UNMET`).

The CLI additionally binds the anchor's `session_root_sha256` to every
checkpoint's signed tree root, and binds the DSSE payload's `seal_root`
to the same root — session, anchor, and checkpoint must all commit to
one subject digest.

`VERIFIED_ANCHORED_PQ` is a PQ-branded claim: it additionally requires
at least one post-quantum or hybrid-PQ signature on the session
envelope (e.g. `0x0201` `mldsa65-ed25519-sha512`, `ml-dsa-*`,
`slh-dsa-*`) AND PQ-signed anchor evidence (a `0x06` ML-DSA-44 C2SP
cosignature or a PQ rail-B receipt). Fully checked classical-only
Ed25519 evidence can never reach the top grade — it is a downgrade and
fails closed (`FAIL_DOWNGRADE_FORBIDDEN`, non-zero exit).

## Usage

```yaml
- name: Build the verifier CLI
  run: cargo build --release -p qor-anchor --bin qor_verify_cli

- name: QorHub offline verify
  id: qor-verify
  uses: ConWan30/qorhub/actions/verify-action@<pinned-sha>
  with:
    bundle: artifacts/submission-bundle.json
    policy: .qorhub/anchor-policy.json
    trust: .qorhub/gate-trust.json
    vsa-output: qor-vsa.json
    cli-binary: target/release/qor_verify_cli
```

The verifier binary, the anchor policy, and the gate trust file are
**trusted inputs**: build the CLI from a pinned commit and source
`policy`/`trust` from the same trusted checkout — never from the
artifact under review.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `bundle` | yes | — | Path to the submission bundle JSON `{anchor, session_envelope, rail_b_receipt?}`. |
| `policy` | yes | — | Path to the pinned `qor.anchor_policy.v2` JSON. |
| `trust` | yes | — | Path to the pinned `qor.gate_trust.v1` JSON (session signers + rail-B delegates). |
| `vsa-output` | no | `qor-vsa.json` | Where the SLSA VSA JSON is written. |
| `cli-binary` | yes | — | Path to the compiled `qor_verify_cli` binary. |

## Outputs

| Output | Description |
| --- | --- |
| `verdict` | The graded `qor.verdict.v2` code. |
| `vsa-path` | Path to the emitted SLSA VSA JSON. |

## Behavior

- The step exits non-zero (fails closed) on any parse error, missing
  artifact, malformed policy/trust, forged or unverifiable evidence,
  or a `verificationResult` other than `PASSED`.
- `verificationResult` is `PASSED` only when the verdict is
  `VERIFIED_ANCHORED_PQ` — any inconsistent `PASSED`/verdict pair is
  rejected fail closed.
- Any pre-existing file at `vsa-output` is unlinked at the very start
  of the step — before input validation — so a missing input or early
  exit can never leave a stale `PASSED` VSA on disk. The VSA is then
  written to a fresh per-run temp path and promoted to `vsa-output`
  only after full structural and consistency validation.
- The VSA predicate always carries the graded `verdict` plus an
  `honestLimits` statement; the step summary renders the same text.
  Evidence is checked locally against pinned trust inputs — this
  action does not contact any external anchor service and does not
  establish when the evidence was recorded.

## Development

- `verify_pr.py` is Python standard library only — it never makes
  network calls.
- `test_verify_pr.py` builds the CLI with the non-default `fixture`
  feature (which alone compiles the `--emit-fixture` signer) and runs
  it end-to-end:
  `python3 -m unittest actions/verify-action/test_verify_pr.py`.
