# QorHub v2 Conformance Vectors

`conformance.v2.json` holds 112 deterministic conformance and adversarial
vectors for the QorHub v2 Standard (§§2.1–2.4, §6.1, §8.2), generated and
checked by `scripts/v2_ref/generate_and_check_vectors_v2.py` (Python 3
stdlib only) and consumed by `scripts/v2_ref/test_vectors_v2.py` and the
Rust kernel in T-0258. The legacy `ideas/agent-hub-contract/vectors/conformance.v0.json`
is untouched. `manifest_sha256` is the SHA-256 of the Qor-JCS-v2 canonical
bytes of the `vectors` array; any edit to a vector invalidates it.

## Categories

| Category | Count | Contents |
| --- | --- | --- |
| `acvp_rfc10073` | 31 | Official ACVP cases (below), RFC 8032 test vector, frozen PAE/M′ anchors, signer-synthesized golden records for all 8 `AlgorithmId` suites, adversarial composite cases (bit flip, wrong `ctx`, downgrade, thumbprint mismatch) |
| `ed25519_torsion` | 21 | Small-order `A`/`R` encodings (orders 1, 2, 4, 8 constructed and order-verified generator-side), non-canonical `y >= p`, `S >= L`, bit-flipped `R`/`S` |
| `jcs_dsse_pae` | 26 | Qor-JCS-v2 positives/rejections (UTF-16 ordering, lone surrogates, escaped duplicate keys, floats/exponents/`-0`, ±(2^53), BOM/CR), PAE registry and pre-parse ordering, base64url pad-bit cases |
| `merkle_verdict` | 17 | RFC 6962 roots for 0–16 leaves, 64-hop and 200-hop sealed sessions, inclusion/consistency failures, raw-signature-hash misuse, unanchored-vs-anchored non-inflation |
| `kel_duplicity` | 17 | Signed inception → rotation → recovery chain, split-view fork (`FAIL_KEL_DUPLICITY`), pre-rotation and structural rejections |

## Official vector provenance (verbatim)

- **NIST ACVP FIPS 204 (ML-DSA):** `ML-DSA-sigVer-FIPS204` prompt +
  expectedResults from `usnistgov/ACVP-Server` at commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
  (`gen-val/json-files/ML-DSA-sigVer-FIPS204/`). Embedded verbatim:
  ML-DSA-65 external-interface cases tcId 31 (ACVP `testPassed: false`),
  32 (`testPassed: true`), 33 (`testPassed: false`) — public keys, messages,
  signatures and contexts byte-identical to the ACVP prompt; verdicts taken
  from the ACVP expected results.
- **NIST ACVP FIPS 205 (SLH-DSA):** `SLH-DSA-keyGen-FIPS205` prompt +
  expectedResults, same repository and commit
  (`gen-val/json-files/SLH-DSA-keyGen-FIPS205/`). Embedded verbatim: the
  first two `SLH-DSA-SHA2-128s` key-generation cases (`skSeed`, `skPrf`,
  `pkSeed`, expected `pk`).
- **IETF RFC 8032 §7.1:** Ed25519 TEST 1 (empty message) public key and
  signature, verbatim.
- **IETF RFC 10073 / QorHub frozen anchors:** the 130-byte DSSE PAE →
  `ab918864…` and 127-byte composite M′ → `61a8ea5c…` derivations are
  specified byte-by-byte in `docs/specs/v2/QOR_JCS_V2.md` §§3–4.

ACVP data is a work of the U.S. National Institute of Standards and
Technology (public domain in the United States; NIST does not endorse this
project). RFC text and vectors are © IETF Trust, used under the IETF TLP
simplified BSD terms. No other third-party vector material is included.

## Synthesized fixtures

All newly PQ-signed golden records (`signer_*`, `kel_*_signed`) were produced
exclusively by the pinned Rust helper
`cargo run --example qor_v2_fixture_sign` (T-0256; `fips204 0.5.2`,
`slh-dsa 0.2.0`, `ed25519-dalek 2.2` — the RustCrypto implementations are
the ACVP-validated ones) from the recorded seeds, so regeneration is
byte-deterministic. Torsion encodings are constructed generator-side with
Ed25519 field arithmetic for fixture purposes only; every pass/fail verdict
in this suite is (re)checked structurally in Python and belongs to the Rust
kernel for signature decisions. No FIPS 204/205 mathematics is implemented
in Python anywhere in this suite.
