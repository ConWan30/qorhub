# Public formats

**Stable** means the existing version stays byte-compatible. **Experimental** means the format may change. The pilot uses signed logs and sidecars. Match receipts are frozen independently of pilot adoption.

The QorHub v2 wire formats (`qor.dsse.v2`, `qor.session.v2`, `qor.mandate.v1`, `qorhub.kel.v2`, graded `qor.verdict.v2` outputs) are specified normatively in the [QorHub v2 Standard](../architecture/QORHUB_V2_STANDARD.md) §2.2–§2.4 and §6.1; strict schemas land under `docs/specs/v2/` in Phase 0. Until then, the v2 formats are Experimental and the v0.6 rows below stay the stable public surface.

Paths in the vector column are relative to [Stage 01 samples](../../web/check/samples/stage01/) unless linked elsewhere. The linked Rust modules serve as implementation references where there is no separate wire specification.

| Format and reference | Status | Golden vectors or experimental examples | Use this when… |
|---|---|---|---|
| [`qorhub.log.v0.6`](../../crates/qor-verify-core/README.md) | STABLE | `pr-valid.jsonl`, `pr-tampered.jsonl`, [conformance inputs and expected outcomes](../../ideas/agent-hub-contract/vectors/conformance.v0.json) | Checking signed work steps in order. |
| [`qortrio.sidecar.v1`](../../crates/qor-verify-core/src/sidecar.rs) | STABLE | `match-valid-sidecar.json`, `match-tampered-sidecar.json` | Checking extra evidence against a particular receipt. |
| [`qor-receipt/v0`](../../crates/qor-verify-core/src/receipt.rs) | STABLE · frozen | `receipt-valid.json`, `receipt-tampered.json`, `receipt-pins.json` | Checking the signatures on a match record. |
| [`qor.bundle.v1`](QOR-BUNDLE-V1.md#4-coupled-proof-bundle-qorbundlev1) | EXPERIMENTAL | `bundle-match-pass.json`, `bundle-match-abstain.json`, `bundle-match-tampered.json` | Checking records and their links together. |
| [`qorhub.keys.v1`](QOR-BUNDLE-V1.md#2-caller-pinned-key-manifest-qorhubkeysv1) | EXPERIMENTAL | `bundle-keys-manifest.json`, `bundle-manifest-fingerprint.txt` | Supplying trusted keys by role for a bundle. |
| [`qortime.aux.hash_stamp.v1`](QOR-BUNDLE-V1.md#3-qortime-auxiliary-hash-stamp-qortimeauxhash_stampv1) | EXPERIMENTAL | Stamp inside `bundle-match-pass.json` and `bundle-match-tampered.json`, [stamp cases](../../crates/qor-verify-core/tests/hash_stamp_v1.rs) | Checking a signature over a record fingerprint. |
| [Observatory displays, SVG and Markdown cards](../../web/check/check-core.js) · no wire schema | EXPERIMENTAL | [Page rendering cases](../../web/check/tests/test_check.mjs) | Sharing a human-readable result with its limits. |
| [`qor.memory.ledger.v1`](v2/QOR_MEMORY_LEDGER_V1.md) | EXPERIMENTAL | [Memory Ledger tests](../../crates/qor-memory-ledger/tests/ledger.rs) | Committing private agent memory to a verifiable `memory_ledger_head`. |

## Change policy

Never change a stable format in place. Preserve the original inputs, expected results and pins. Put new data in a separate sidecar. For other stable formats, an incompatible change needs a new version ID, separate examples and review before adoption. Keep `qor-receipt/v0` frozen without a version bump. A rendering or card is never a replacement for a signed source file.

## Run the freeze check

From an LF checkout at the repository root, use Python 3.9 or newer. No packages or network access are required.

```sh
python3 -W error -m unittest discover -s tests/format_freeze
```

The test pins the SHA-256 of [the reviewed expectations](../../tests/format_freeze/expected.json), each stable sample and supporting file, the stable portions of the embedded examples and the conformance corpus including its expected verdicts. Restore any unintended byte changes. Do not refresh pins to make an existing version pass.

The example log passes only its chain check. The receipt passes only its envelope signature check. The signed sidecar retains `ABSTAIN_UNCERTAIN`. All three edited copies produce `BAD_SIGNATURE`. The two PASS names in the expectations file describe scope and are not new verifier codes.

The freeze check compares bytes. To exercise the actual verifier against these examples, run `scripts/build_check_page.sh && node web/check/tests/test_check.mjs` with the [build prerequisites](../../README.md#quickstart).
