# go-cleanroom — Independent Second Checker for QorHub v2

`verifiers/go-cleanroom` is an independent, clean-room re-implementation of the
QorHub v2 conformance checks in Go 1.27.5, built for the §8.2 v2.0 Standard
freeze gate (gate 5): a second implementation authored solely from the written
wire specifications must reach 100% byte-for-byte verdict parity across the
committed conformance vectors.

It lives outside the Cargo workspace and shares no code with the Rust kernel.

## Clean-room method

Every check was written from the written specifications and the vector files
only. No Rust source file under `crates/` was read, translated, or consulted.
The inputs used were:

- `docs/architecture/QORHUB_V2_STANDARD.md`
  - §2.1 — `AlgorithmId` dispatch table (identifiers, key and signature
    lengths), strict Ed25519 canonical-encoding and small-order key admission,
    ML-DSA-44/65/87, SLH-DSA-SHA2-{128s,192s,256s}, and the RFC 10073
    `mldsa65-ed25519-sha512` composite (`M'` domain separation, downgrade and
    wrong-`ctx` rejections)
  - §2.2 — DSSE PAE framing and the registered payload types
  - §§5.1–5.2 — Layer-4 governance (SoD commit gates, high-risk action
    approvals, swarm taint propagation)
- `docs/specs/v2/QOR_JCS_V2.md` §§3–4 — strict `Qor-JCS-v2` grammar and
  canonical byte emission (BOM/CR rejection, duplicate keys, number grammar,
  string escaping, UTF-16 code-unit member ordering)
- The JSON schemas under `docs/specs/v2/` (`qor.dsse.v2`, `qor.kel.v2`,
  `qor.verdict.v2`, `qor.anchor.v2`, `qor.witness.v1`,
  `qor.sod_policy.v1`, `qor.lounge.*`). The verdict-evidence member
  shapes enforced in `internal/qorverdict` (which structured documents
  may be admitted as anchor or hardware evidence) come solely from the written
  `qor.anchor.v2` / `qor.witness.v1` schemas and the §2.4 verdict
  taxonomy — no Rust source informed that rule.
- The written Python stdlib reference notes in `scripts/v2_ref/`, read as
  spec text (they encode the same wire rules in a third language):
  `qor_v2_ref.py` (v2 signature/JCS/DSSE/Merkle/KEL/verdict rules),
  `anchor_v2_ref.py` (Layer-3 anchor receipt semantics),
  `lounge_a2a_v1_ref.py` (Layer-4 governance rules),
  `witness_v1_ref.py` (taint lattice semantics), and their accompanying
  `test_*_ref.py` files as worked examples of the same rules.
  No Rust source was consulted for any of these.
- The committed vector files themselves for expected outcomes (read-only)

## Layout

- `internal/qorjcs` — `Qor-JCS-v2` strict parser + canonical serializer on
  `encoding/json/jsontext` (duplicate-name and invalid-UTF-8 options on;
  literal-shape checks for `-0`, floats, exponents, NaN/Infinity, `2^53` bound)
- `internal/qordse` — DSSE `PAE()` and the registered payload-type set
- `internal/qorpq` — algorithm registry, `qorkey:sha256:` key thumbprints,
  RFC 10073 `M'`, strict Ed25519 signature and torsion admission gates
  (`filippo.io/edwards25519`), stdlib `crypto/mldsa` for ML-DSA, and
  `cloudflare/circl` for FIPS 205 SLH-DSA
- `internal/qormerkle` — RFC 6962 leaf/node hashing over PAE digests and the
  64-hop seal cadence
- `internal/qorkel` — KEL event shape, digest chain, sequence/prev linkage,
  and (scid, seq) duplicity detection
- `internal/qorverdict` — `qor.verdict.v2` structural checks, the 15-code
  enum, and the no-inflation rule: anchored labels
  (`VERIFIED_ANCHORED_PQ`, `VERIFIED_LOCAL_HARDWARE_ONLY`) are never
  emitted by this record-only checker because independent cryptographic
  verification of the presented rail/TPM proofs is not implemented.
  Well-formed `qor.anchor.v2` / `qor.witness.v1` evidence docs are still
  structurally admitted (`HasAnchorEvidence` / `HasHardwareEvidence`)
  without elevating the label
- `internal/qorlounge` — Layer-4 governance: SoD policy and commit checks,
  high-risk action approval gates, taint join/ingest lattice, hop-depth
  regression
- `internal/qorv0` — legacy v0 contract checks (key id, exit-code mapping,
  pin expiry, hop role, JCS class → v0 code)
- `internal/qorvec` — the single source of truth for every per-row pass/fail
  predicate; the `go test` suites and `cmd/qorhub-go-check` both consume it
- `cmd/qorhub-go-check` — standalone CLI runner (no network I/O)

## Commands

```sh
cd verifiers/go-cleanroom
go build ./...
go vet ./...
go test ./... -count=1
gofmt -l .            # must print nothing

go run ./cmd/qorhub-go-check -repo-root ../..
# conformance.v2: 112/112 vectors agree
# conformance.v0: 34/34 vectors agree
# lounge-a2a-v1: 67/67 vectors agree
# qorhub-go-check: 213/213 rows parity
```

The vector files are read from their committed paths under
`docs/specs/v2/vectors/` and `ideas/agent-hub-contract/vectors/`; nothing is
copied or edited. Each suite also recomputes the manifest `sha256` over the
canonical form of the vector array before evaluating rows.

## Coverage

In scope (full parity): `conformance.v2.json` (112 rows: `acvp_rfc10073` 31,
`ed25519_torsion` 21, `jcs_dsse_pae` 26, `merkle_verdict` 17, `kel_duplicity`
17), `conformance.v0.json` (34 rows), and `lounge_a2a_v1_vectors.json` (67
rows).

Explicitly out of scope unless review asks: `anchor_v2_vectors.json` and
`witness_mandate_taint.v1.json`.

## Honest limits

- This is a conformance checker over committed vectors. It does not run a
  chain, a witness sandbox, or a network path; matching a row here means the
  wire-format and rejection rules agree with the reference, not that a live
  deployment behaves identically.
- ML-DSA uses the Go standard library `crypto/mldsa`; SLH-DSA uses
  Cloudflare CIRCL. Any divergence between those libraries and the Rust
  implementations on inputs *outside* the committed vectors is not covered.
- The verdict emitted for a row is graded exactly as the vector file states;
  nothing here promotes an unanchored result to an anchored one — and
  anchored claims degrade to `ABSTAIN_UNCERTAIN` even when they carry
  well-formed evidence documents.

## Dependencies and licenses

The preflight license check covers Cargo packages only, so the Go module
licenses are recorded manually here. All are permissive:

| Module | Version | License |
| --- | --- | --- |
| `filippo.io/edwards25519` | v1.1.0 | BSD-3-Clause |
| `github.com/cloudflare/circl` | v1.6.5 | BSD-3-Clause |
| `golang.org/x/crypto` | v0.54.0 (indirect) | BSD-3-Clause |
| `golang.org/x/sys` | v0.47.0 (indirect) | BSD-3-Clause |

Toolchain: `go1.27.5` (`go.mod` directive `go 1.27.5`).
