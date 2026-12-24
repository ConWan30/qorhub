# Qor-JCS-v2: Hardened Canonical JSON for QorHub v2

Normative companion to the QorHub v2 Standard
(`docs/architecture/QORHUB_V2_STANDARD.md` §2.1–§2.4, §6.1). The Python
reference implementation is `scripts/v2_ref/qor_v2_ref.py` (Python 3 standard
library + `hashlib` only); strict wire schemas live in `docs/specs/v2/schema/`.

## 1. Canonicalization rules

Qor-JCS-v2 is a hardened subset of RFC 8785 (JCS). A payload is canonical
only when every rule below holds; any violation fails closed:

1. Object keys sort strictly by **unsigned 16-bit UTF-16 code units**
   (compare the UTF-16BE encoding of each key). Astral keys (U+10000 and
   above, first surrogate in D800–DBFF) therefore sort **before** BMP keys
   in U+E000–U+FFFF: `U+1F600 < U+FF5E`. Code-point order is non-canonical.
2. Strings use the RFC 8785 minimal escape set (`\"`, `\\`, `\b`, `\t`,
   `\n`, `\f`, `\r`, `\u00xx` for other C0 controls) and are emitted as UTF-8.
   Unpaired (lone) UTF-16 surrogates U+D800–U+DFFF are rejected.
3. Numbers: integers only, within **±(2^53 − 1)** (±9007199254740991).
   Every float token (including `-0`, `1.0`, exponents, `NaN`, `Infinity`)
   is rejected (`FloatForbidden`). 64-bit timestamps, monotonic counters and
   x402 atomic amounts travel as **base-10 ASCII strings**, never as numbers.
4. No duplicate object keys; absent key ≠ explicit `null`.
5. Input bytes: no UTF-8 BOM, no raw CR (0x0D), no unescaped control
   characters, no trailing whitespace. Parsers verify DSSE PAE signatures
   **before** JSON parsing (§2.2).

## 2. DSSE PAE (qor.dsse.v2)

```text
PAE(payloadType, payload) = "DSSEv1" || SP || LEN(payloadType) || SP
                          || payloadType || SP || LEN(payload) || SP || payload
```

`LEN` is the decimal ASCII byte count. In JSON transport the payload is the
base64url encoding of the Qor-JCS-v2 bytes; registered payload types are
`application/vnd.qorhub.witness.v1+json`, `…session.v2+json`,
`…mandate.v1+json` and `…kel.v2+json` (schema:
`schema/qor.dsse.v2.schema.json`).

Signatures never cover parsed JSON — they cover these exact PAE bytes.

## 3. Frozen anchor 1: 130-byte DSSE PAE → `ab918864…`

Payload type (38 bytes): `application/vnd.qorhub.witness.v1+json`
Canonical payload (78 bytes):

```json
{"argv":["pytest","-q"],"exit_code":0,"host_seq":42,"schema":"qor.witness.v1"}
```

Byte layout: `"DSSEv1"` (6) + SP (1) + `"38"` (2) + SP (1) + payloadType
(38) + SP (1) + `"78"` (2) + SP (1) + payload (78) = **130 bytes**.

```text
SHA-256(PAE) = ab918864d1cd14cd087066ec6e0c373d62daba392d4a549ccf93d57f1dbf898e
```

## 4. Frozen anchor 2: 127-byte RFC 10073 M′ → `61a8ea5c…`

```text
M' = Prefix ("CompositeAlgorithmSignatures2025", 32 B)
   || Label  ("COMPSIG-MLDSA65-Ed25519-SHA512", 30 B)
   || len(ctx) (1 B) || ctx
   || SHA-512(msg) (64 B)
```

For QorHub v2, `msg` is the DSSE PAE byte stream itself, so the SHA-512
inside M′ consumes **all 130 bytes** of the §3 PAE (not the payload alone,
not a digest of it). With `ctx = ""` (length byte `0x00`):
32 + 30 + 1 + 0 + 64 = **127 bytes**.

ML-DSA-65 is called with FIPS 204 context `ctx = Label`; Ed25519 signs the
raw M′. Merkle leaves and dedup keys never hash raw composite signature
bytes (RFC 10073 non-SUF-CMA guidance); they hash PAE digests (§5).

```text
SHA-256(M') = 61a8ea5c138095d05b6ea02c695bab5763d6e0331755b203fc8954796da73fc7
```

Every binding (Rust, Wasm, PyO3, C99) must reproduce both digests
byte-for-byte in CI. The reference tests
(`scripts/v2_ref/test_qor_v2_ref.py`) pin both, plus a bit-flip check
proving every PAE byte feeds the M′ hash.

## 5. Merkle session seals (qor.session.v2, §2.3)

- Leaf: `SHA-256(0x00 || pae_sha256)` — over the PAE **digest**, never over
  raw signature bytes.
- Interior: `SHA-256(0x01 || left || right)` (RFC 6962).
- A hybrid PQ seal (`qor.session.v2`, `seal_interval = 64`) commits every 64
  hops and unconditionally on session close (schema:
  `schema/qor.session.v2.schema.json`).

## 6. Keys, verdicts, key events

- Key thumbprints: `qorkey:sha256:<lowercase hex>` over the raw public-key
  bytes (§2.1). Caller pinning uses `#k=` URL fragments only; `?k=` query
  pins fail closed (enforced by `scripts/preflight_audit.py`).
- Verdicts use the exact `qor.verdict.v2` codes (schema:
  `schema/qor.verdict.v2.schema.json`). `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED`
  is strictly separate from `VERIFIED_ANCHORED_PQ`; weaker evidence never
  borrows a stronger label, and an Honest Limits notice sits beside every
  verdict.
- Key events follow `qorhub.kel.v2` (schema:
  `schema/qorhub.kel.v2.schema.json`): inception at `seq: 0` commits
  `next_key_digests` to offline `slh-dsa-sha2-192s` recovery keys; two
  events sharing `(scid, seq)` with distinct canonical digests halt
  verification with `FAIL_KEL_DUPLICITY`.

## 7. What this reference does not do

`qor_v2_ref.py` performs structural and hash-framing checks only. It does
not implement FIPS 204/205 signature mathematics; PQ signature verification
belongs to the pinned Rust kernel (T-0255/T-0256), and golden PQ-signed
fixtures come from that Rust helper (T-0256).
