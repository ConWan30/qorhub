# **QorHub v2: Conceptual Framework and Engineering Specification for a Post-Quantum Cryptographic Agent Security Verification Standard**

Evolving QorHub from a classical Ed25519 hash-chained log verifier into a category-defining **Cryptographic Agent Security Verification Standard** requires re-architecting the platform around four orthogonal, strictly scoped layers: **QorHub Core v2** (a post-quantum-agile Rust no\_std verification kernel, typed DSSE \+ hardened RFC 8785 JCS \+ COSE envelopes, offline SRI-pinned streaming Wasm verifier, and GitHub Action PR gate), **QorWitness v1** (an active OS-isolated sandbox supervisor on Linux and Windows with kernel-authenticated IPC, epoch-batched TPM 2.0 / TEE hardware attestation, human-signed capability mandates, and qor-mcp-proxy cryptographic taint provenance), **QorAnchor** (pluggable dual-rail finality uniting enterprise C2SP/Rekor v2/RFC 3161/IETF SCITT RFC 9943 with IoTeX's Post-Quantum AI stack across IIP-63 through IIP-67, BunkerNet, ioID/ERC-6551 Machine-Bound Accounts, and x402 v2 settlement), and **QorLounge** (a multi-agent A2A v1.0 governance extension enforcing cryptographic separation-of-duties commit gates and cross-agent swarm taint propagation). Integrating four 2026 cryptographic advances—capability-based control-data isolation (CaMeL, UCAN v1.0, and Biscuit v3), opt-in zkTLS web-proofs for external MCP inputs, post-quantum selective disclosure and pure hash-based STARK policy proofs, and KERI/did:webvh post-quantum key pre-rotation—closes the systemic gap between what an autonomous agent *claims* it executed and what an independent, offline third party can mathematically verify.
This engineering specification is anchored to primary cryptographic and protocol standards as of December 20, 2026, spanning NIST FIPS 204 and FIPS 205
1
, IETF RFC 9901, RFC 9942, RFC 9943, RFC 9964, RFC 9995, RFC 10073, and RFC 10082
3
, A2A v1.0.1
9
, MCP specification 2026-07-28
11
, x402 v2
13
, C2SP tlog-cosignature v1.1.0
15
, and IoTeX's five post-quantum and post-AI (PQAI) proposals IIP-63 through IIP-67
18
. Consistent with QorHub's foundational honesty discipline, active ecosystem rollout constraints are flagged upfront rather than papered over: IoTeX's five IIP-63–67 governance specifications merged on December 16, 2026 with a Mainnet activation target of March 31, 2027, while iotex-core implementation code remains split between dormant merged precompile/deprecation PRs (\#5111, \#5090, \#5109) and open staking/consensus PRs (\#5059, \#5113) pending audits and Canary Testnet soak
18
; Windows 11 TPM Base Services (TBS) blocks non-elevated applications from provisioning NV counters with TPM\_E\_COMMAND\_BLOCKED, mandating a dual-tier hardware binding design
22
; pairing-based BN254 zero-knowledge curves were flagged as insecure in December 2026, disqualifying BN254 SNARKs from long-lived compliance proofs
24
; and TLSNotary v0.1.0-beta.1 remains a TLS 1.2 prerelease suited exclusively to opt-in high-value provenance
25
.

## **1\. Architectural Baseline, Diagnosed Bottlenecks, and Reference Model**

QorHub v0.x established a durable design bet that v2 preserves without compromise: interoperability is achieved through shared, frozen, conformance-tested byte formats rather than runtime trust; one Rust no\_std verification kernel (qor-verify-core) compiles identically to Wasm (zero-upload browser /check/), Python (PyO3, differential-tested against stdlib Python), and panic-contained C99 ABI (native hosts and Unreal Engine 5); and graded verdicts refuse to let weaker checks borrow stronger assurance labels
26
. That unified kernel already spans both coding-agent work logs (qorhub.log.v0.6, qor-witness/v0, qor.bundle.v1) and physical hardware telemetry produced by the QorTrio ecosystem (QorCap's synchronized 60 FPS HDMI \+ 1 kHz listen-only DualSense HID capture, QorTime's Ed25519 hash-only timestamps, and QorStream's scrubbed .qormoment.tar clips)
26
.
Forensic verification of the current qorhub.log.v0.6 wire format and production deployments exposes five structural ceilings that prevent QorHub from scaling into a universal autonomous-agent standard. First, QorHub accepts only classical Ed25519 signatures
26
, leaving long-lived audit trails exposed to harvest-and-forge threats amid 2026 PQAI urgency—including industry summaries citing NIST IR 8547, Executive Order 14412, and OMB Memorandum M-26-15 deadlines requiring post-quantum signatures on high-impact federal systems by December 31, 2031
30
, crypto-press reports of AI-assisted cryptanalysis targeting ECDLP
20
, and cross-library Ed25519 cofactor (h \= 8) verification divergences across RFC 8032, WebCrypto, and BoringSSL
31
. Second, inspection of pr-valid.jsonl (SHA-256: 0c9c1983b220f17689f30e1448079007c0183ae66563272c2d97ec2f46aa857c) confirms that qorhub.log.v0.6 signs \`"qorhub.log.v0.6\\x00" \|
\| JCS(entry\_without\_sig)and chainsprev\_hashtoSHA-256(full\_previous\_line\_without\_LF)\[cite: 35\]. Because linear hash chains bind only backward, an adversary who stripsseq: 2(the reviewer'schanges\_requested hop) obtains a 945-byte prefix (SHA-256: 9781bad8badc7fc4278e93b958c9e8aed7b10e97c96a2df7d4211c09503880ec\`) whose signatures and hash links pass completely unless checked against a hardware monotonic counter or external transparency high-water mark
26
.
Third, hosted web-app caps on qorhub.apps.grok.bot limit individual files to 64 KiB and 16 entries (with 10 saved checks/day, 1,000 saved checks total, 65,536,000 bytes overall storage, and 12 registered agents)
26
. Measured against real qorhub.log.v0.6 envelope overhead (388 B per hop and 395 B for trust\_root), modeled production workloads routinely blow past those limits, as quantified in Table 1
35
. Fourth, cross-language JSON canonicalization shortcuts silently diverge from RFC 8785: Python's UTF-8/code-point sorting orders U+FF5E before astral U+1F600, inverting RFC 8785's UTF-16 code-unit order, while parsing 64-bit nanosecond timestamps into IEEE 754 float64 loses precision (\-21 ns drift on a December 2026 Unix nanosecond timestamp, and a 1 GHz counter overflows 2^53 \- 1 after 104.25 days)
35
. Fifth, qor-witness/v0 currently operates as a passive local socket signer that certifies whatever a collector reports without confining the agent process, authenticating kernel-pinned PID handles, or enforcing pre-execution capability and MCP taint boundaries
26
.

| Workload Scenario | Entries | Modeled Raw Size (KiB) | vs. Legacy 16-Entry / 64 KiB Cap | Daily Check Demand vs. 10/Day Quota |
| :---- | :---- | :---- | :---- | :---- |
| Minimal synthetic demo (pr-valid.jsonl) | 3 | 1.4 | PASS | Solo qor-loop (6/day): 0.6x |
| QorCap Match \#220105 score locks \+ 3 challenges \+ root | 12 | 9.0 | PASS | Solo review: 0.6x |
| Small coding-agent PR (15 tool hops \+ 2 reviews) | 18 | 14.4 | FAIL (1.1x entries) | Active 4-seat sprint (18/day): 1.8x |
| CI build/test/lint/SBOM pipeline (25 steps) | 26 | 39.3 | FAIL (1.6x entries) | 5-dev CI repo (30/day): 3.0x |
| Typical SWE-bench / Claude Code / Devin PR run | 50 | 62.1 | FAIL (3.1x entries) | 5-dev CI repo (30/day): 3.0x |
| Complex 4-seat qor-loop PR \+ embedded receipts | 80 | 138.4 | FAIL (5.0x entries, 2.2x size) | Active 4-seat sprint (18/day): 1.8x |
| QorCap Match \#220105 HID input chunks | 640 | 379.9 | FAIL (40.0x entries, 5.9x size) | 32-player bracket (31/day): 3.1x |
| QorCap Match \#220105 video segment manifest | 878 | 487.0 | FAIL (54.9x entries, 7.6x size) | 32-player bracket (31/day): 3.1x |

Table 1: Modeled scaling audit comparing qorhub.log.v0.6 web-app limits against realistic coding-agent runs and observed QorCap/QorTime Match \#220105 artifact counts (878 video segments, 640 HID chunks), calculated from measured 388 B hop overhead
35
.
To resolve these structural bottlenecks cleanly without tying offline verification to any single cloud, agent framework, or blockchain, QorHub v2 adopts the **Three Laws of PQAI Cryptography** codified in IoTeX's IIP-63 Security Charter as its normative security doctrine
19
: **Law I (Self-Evolving Cryptography)** treats every cryptographic assumption as perishable and builds algorithm agility and key pre-rotation into every envelope; **Law II (Wide Security Margins)** anchors long-lived roots, key delegations, and finality checkpoints on pure one-way hash cryptography (SLH-DSA, XMSS, SHA-256/SHA-512) rather than solely on younger algebraic structures; and **Law III (Defense in Depth / Safety over Liveness)** layers independent cryptographic families (hybrid classical \+ lattice \+ hash) and fail-closed OS/quorum boundaries with zero silent downgrade
19
.

| Layer | Primary Responsibility | Trust Boundary & Key Isolation | Primary Wire Artifacts | Normative Verification Output |
| :---- | :---- | :---- | :---- | :---- |
| **Layer 1: QorHub Core v2** | Universal offline cryptographic verification, canonicalization, envelope validation, and CI gating | Zero-trust verifier; requires only pinned public keys / KELs / anchor policies; never holds signing keys 26 | qor.dsse.v2, qor.session.v2, qor.bundle.v2, qorhub.kel.v2, SLSA VSA 38 | Deterministic graded verdict (VERIFIED\_ANCHORED\_PQ down to FAIL\_\*) 26 |
| **Layer 2: QorWitness v1** | Active OS confinement, kernel-authenticated IPC, hardware monotonic sealing, capability & MCP taint enforcement | Separate OS UID / LPAC AppContainer / TEE boundary; signing key unreachable by sandboxed agent 38 | qor.witness.v1, qor.mandate.v1, qor.taint.v1, tree:products Merkle root, IETF EAT (RFC 9711\) 45 | Signed per-command & session receipts; active pre-execution allow/deny 26 |
| **Layer 3: QorAnchor** | Pluggable external timestamping, append-only transparency, non-equivocation, machine identity, and payment settlement | External independent witnesses, transparency logs, or pure-hash L1 consensus delegates 19 | C2SP tlog-checkpoint v1.1, SCITT RFC 9942 COSE Receipt, RFC 3161 TSR, IoTeX IIP-64/66 Proof, x402 v2 Receipt 13 | Offline inclusion proof \+ external time bound \+ settlement binding 52 |
| **Layer 4: QorLounge** | Multi-agent A2A v1.0 governance, separation-of-duties commit gating, and cross-agent swarm taint propagation | Distinct cryptographic controllers per role (BUILDER \!= REVIEWER \!= WITNESS) verified against hardware/ioID roots 9 | A2A v1.0 A2A-Extensions metadata, Signed Agent Card (JCS+JWS PQ), SoD Threshold Bundle 9 | Authorized task transition or fail-closed rejection / TASK\_STATE\_AUTH\_REQUIRED 10 |

*Table 2: Four-layer division of responsibility, key-isolation boundaries, wire formats, and verification semantics across the QorHub v2 standard.*

## **2\. Layer 1: QorHub Core Verification Kernel (**qor-verify-core **v2)**

Layer 1 preserves QorHub's core architectural advantage—one auditable, dependency-minimal Rust no\_std kernel producing byte-identical verdicts across browsers, Python orchestrators, CI runners, native game engines, and RISC-V cipher sandboxes
19
—while upgrading its cryptographic foundation, wire envelopes, session scaling, and browser delivery to post-quantum production readiness.

### **2.1 Post-Quantum Cryptographic Agility and** no\_std **Implementation Hardening**

qor-verify-core v2 replaces hardcoded Ed25519 checks with an explicit, domain-separated AlgorithmId **registry** spanning classical legacy compatibility, hybrid classical+lattice active signing, pure-PQ federal/COSE profiles, and pure-hash long-term roots
41
. Every key and signature on the wire carries an explicit algorithm identifier; verifiers MUST fail closed on unrecognized algorithms and MUST NEVER silently downgrade a pinned hybrid or post-quantum key to a classical component
19
.

| QorHub alg Identifier | Underlying Standard & Registry ID | Public Key (B) | Private Key / Seed (B) | Signature (B) | Role in QorHub v2 |
| :---- | :---- | :---- | :---- | :---- | :---- |
| ed25519-strict | RFC 8032 \+ canonical \+ verify\_strict() 31 | 32 | 32 | 64 | Legacy v0.6 / QorCap compatibility & optional fast hop tag 26 |
| ml-dsa-44 | NIST FIPS 204 Cat 2 / COSE \-48 (RFC 9964\) / C2SP 0x06 16 | 1,312 | 32 | 2,420 | C2SP v1.1.0 PQ transparency witness cosignatures 16 |
| ml-dsa-65 | NIST FIPS 204 Cat 3 / COSE \-49 (RFC 9964\) / IoTeX 0x64000B 21 | 1,952 | 32 | 3,309 | Pure-PQ COSE/SCITT statements & compact IoTeX Type 0x05 tx 19 |
| ml-dsa-87 | NIST FIPS 204 Cat 5 / COSE \-50 (RFC 9964\) / CNSA 2.0 57 | 2,592 | 32 | 4,627 | Federal/NSS CNSA 2.0 compliance profile (where SLH-DSA is excluded) 57 |
| mldsa65-ed25519-sha512 | IETF RFC 10073 (id-MLDSA65-Ed25519-SHA512, OID 1.3.6.1.5.5.7.6.48) 56 | 1,984 | 64 | 3,373 | **Default active signing suite** for Session Seals, Mandates, A2A cards 62 |
| slh-dsa-sha2-128s | NIST FIPS 205 Cat 1 (stateless pure hash) 57 | 32 | 64 | 7,856 | Compact hash-only archival delegation & constrained ROM anchors 64 |
| slh-dsa-sha2-192s | NIST FIPS 205 Cat 3 / IoTeX IIP-65 & IIP-66 root 19 | 48 | 96 | 16,224 | **Default root-of-trust**, KERI pre-rotation recovery, IoTeX finality 19 |
| slh-dsa-sha2-256s | NIST FIPS 205 Cat 5 (stateless pure hash) 57 | 64 | 128 | 29,792 | High-assurance sovereign/commercial pure-hash long-term root anchors 64 |

Table 3: QorHub v2 cryptographic algorithm registry, exact NIST FIPS 204/205 and IETF RFC 9964/10073 byte sizes (ML-DSA private keys standardized strictly as 32-byte seeds per RFC 9964; SLH-DSA private keys are 4n bytes per FIPS 205 §3.1), and assigned roles
30
.
Three subtle cryptographic and Rust no\_std implementation hazards surfaced by 2025–2026 research MUST be enforced as compile-time and CI invariants in qor-verify-core v2. First, classical Ed25519 implementations diverge across the h \= 8 cofactor subgroup (8 canonical and 6 non-canonical small-order encodings) as well as non-canonical public-key encodings—with ed25519-dalek's verify\_strict() rejecting scalar and small-order malleability while still differing from stricter canonical-encoding checks on certain non-canonical A encodings
31
, and browser WebCrypto Ed25519 showing cross-engine verification inconsistencies
34
. Consequently, qor-verify-core executes Ed25519 verification exclusively inside the compiled Rust kernel (never delegating to browser WebCrypto), pairing ed25519-dalek::VerifyingKey::verify\_strict() with explicit canonical re-encoding checks on A and R that reject all 14 small-order torsion encodings
31
. On the signing side (qor-witnessd), private-key loaders MUST bind the derived public key internally to prevent the Double Public Key Signing Oracle private-key recovery attack documented across 45 Ed25519 libraries
68
.
Second, under IETF RFC 10073 (published November 2026), id-MLDSA65-Ed25519-SHA512 concatenates keys as \`mldsa65\_pk (1,952 B) \|
\| ed25519\_pk (32 B)and signatures asmldsa65\_sig (3,309 B) \| \| ed25519\_sig (64 B)\`
58
. Both halves sign the exact 127-byte pre-hashed message representative:
```text
M' = Prefix ("CompositeAlgorithmSignatures2025", 32 B) || Label ("COMPSIG-MLDSA65-Ed25519-SHA512", 30 B) || len(ctx) (1 B) || ctx || SHA-512(msg) (64 B)
```
Here Prefix is the 32-byte ASCII string "CompositeAlgorithmSignatures2025" (436f6d706f73697465416c676f726974686d5369676e61747572657332303235), Label is the 30-byte ASCII string "COMPSIG-MLDSA65-Ed25519-SHA512", and len(ctx) is one byte (0x00 for empty application context)
35
. ML-DSA-65 MUST be called with FIPS 204 context ctx \= Label (never empty), while Ed25519 signs raw M'
58
. Component keys MUST NEVER be reused standalone
58
. Furthermore, because RFC 10073 explicitly cautions that composite signatures are not strongly unforgeable (SUF-CMA) against a quantum adversary and provide only weak non-separability
56
, QorHub v2 MUST compute Merkle leaf hashes and log deduplication keys strictly over canonical signed payload or PAE digests, never over raw signature bytes
56
. In COSE envelopes, RFC 9964 assigns \-48/\-49/\-50 for pure ML-DSA and key type AKP (kty \= 7, 32-byte seed-only private key representation)
59
; because draft-ietf-jose-pq-composite-sigs (rev \-06, Oct/Nov 2026\) has not yet received a permanent IANA COSE integer (requesting \-55
74
), QorHub's COSE bridge uses \-49 (pure ML-DSA-65) for interoperable SCITT registration today and gates composite COSE behind an explicit private-use identifier (\-70100, aligning with emerging SCITT composite drafts
69
) until IANA registration completes. Note also that NSA CNSA 2.0 does not approve SLH-DSA for US National Security Systems (approving ML-DSA-87 plus stateful LMS/XMSS per SP 800-208)
57
, which is why QorHub registers ml-dsa-87 alongside slh-dsa-sha2-192s.
Third, Rust no\_std post-quantum crates carry concrete memory and side-channel pitfalls that must be engineered out up front. Community benchmarks on RustCrypto's ml-dsa crate (0.1.1 / master) in no\_std/no\_alloc Cortex-M builds measured peak stack consumption of **141–147 KiB** during decode \+ verify (caused by by-value returns of a 43 KiB precomputed VerifyingKey storing A\_hat, t1, and 2^d \* t1, versus \~47 KiB for verify-only on an already-decoded key)
75
. In addition, ml-dsa experienced a signing timing side-channel (RUSTSEC-2025-0144 / CVE-2026-22705, patched in 0.1.0-rc.3)
56
, and academic Cortex-M0+ measurements show FIPS 204 rejection sampling causes high ML-DSA signing latency variance (CV 61–71%, averaging 5.1 iterations for ML-DSA-65), while verification remains deterministic (CV \< 1%)
76
. For pure-hash verification, single-author x86-64/Ryzen benchmarks report RustCrypto slh-dsa (0.2.0, no\_std, 3.0K SLoC
77
) verifying SLH-DSA-SHA2-128s in \~0.495 ms in software (\~0.181 ms with SHA-NI), dropping to \~0.257 ms software / \~0.111 ms SHA-NI with SHA-2 midstate caching
78
. Accordingly, qor-verify-core v2 pins ml-dsa \>= 0.1.3 (or fips204 \>= 0.5.1) and slh-dsa \>= 0.2.0 validated in CI against official NIST ACVP vectors with zeroization on drop
1
; heap-allocates expanded VerifyingKey objects when alloc is active while configuring Wasm linkers with \-C link-arg=-zstack-size=524288 (512 KiB stack); and compiles an on-the-fly matrix-A streaming verifier (targeting \~45 KiB working RAM as demonstrated in Q-EDGE-OS
75
) or a pure-hash slh-dsa micro-profile for no\_alloc embedded and IoTeX BunkerNet RV64IM (\<= 40 KiB) targets
19
.

```rust
#![no_std]
extern crate alloc;

#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AlgorithmId {
    Ed25519Strict          = 0x0001, // Legacy v0.6 / fast hop tag
    MlDsa44                = 0x0101, // FIPS 204 Cat 2 / C2SP 0x06 / COSE -48
    MlDsa65                = 0x0102, // FIPS 204 Cat 3 / COSE -49 / IoTeX 0x64000B
    MlDsa87                = 0x0103, // FIPS 204 Cat 5 / COSE -50 / CNSA 2.0
    MlDsa65Ed25519Rfc10073 = 0x0201, // RFC 10073 OID 1.3.6.1.5.5.7.6.48 (Default)
    SlhDsaSha2_128s        = 0x0301, // FIPS 205 Cat 1 (32B PK, 7856B sig)
    SlhDsaSha2_192s        = 0x0302, // FIPS 205 Cat 3 (48B PK, 16224B sig, IoTeX Root)
    SlhDsaSha2_256s        = 0x0303, // FIPS 205 Cat 5 (64B PK, 29792B sig)
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VerifyError {
    UnsupportedAlgorithm,
    MalformedKeyEncoding,
    WeakOrTorsionKey,
    MalformedSignatureLength,
    SignatureInvalid,
    NonCanonicalJcs(JcsViolation),
    PayloadTypeMismatch,
    RollbackDetected { observed_seq: u64, floor_seq: u64 },
    AnchorQuorumUnmet,
    SeparationOfDutiesViolation,
}

pub trait PqVerifier {
    fn algorithm(&self) -> AlgorithmId;
    /// Verifies exact raw bytes (e.g., DSSE PAE or COSE Sig_structure) with optional app context.
    fn verify_raw(&self, pk_bytes: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError>;
    /// Canonical key thumbprint: SHA-256(u16_be(alg_id) || pk_bytes)
    fn key_thumbprint(&self, pk_bytes: &[u8]) -> Result<[u8; 32], VerifyError>;
}
```

### **2.2 Envelope Wire Specification: DSSE \+ Hardened Qor-JCS-v2 \+ COSE Hash Envelope**

Following in-toto v1.2 and AI-agent provenance engineering guidance, QorHub v2 decouples **envelope authentication** from **payload parsing**
38
. Every top-level signed QorHub artifact (witness receipt, session seal, human mandate, key event) is carried inside a **QorHub DSSE v2 Envelope** whose signature covers exact DSSE Pre-Authentication Encoding (PAE) bytes *prior* to invoking any JSON parser
38
:
```text
PAE(payloadType, payload) = "DSSEv1" || SP || LEN(payloadType) || SP || payloadType || SP || LEN(payload) || SP || payload
```
Here payload is the raw UTF-8 canonical JSON byte stream (base64url-encoded in JSON transport, or raw bytes inside CBOR/tar bundles) and payloadType is an explicit vendor media type (application/vnd.qorhub.witness.v1+json, application/vnd.qorhub.session.v2+json, application/vnd.qorhub.mandate.v1+json, or application/vnd.qorhub.kel.v2+json), defeating cross-type signature replay
38
.
Although DSSE prevents parser differentials from breaking signature verification, QorHub payloads still require byte-identical canonical digests across Rust, Python, JavaScript, Go, and C99 for Merkle leaf computation, cross-system action\_digest correlation, and dual-rail anchoring
26
. Every JSON payload inside a QorHub v2 DSSE envelope MUST therefore conform to **Qor-JCS-v2** (a hardened subset of RFC 8785): object keys MUST be sorted strictly by unsigned 16-bit UTF-16 code units (converting UTF-8 keys during comparison so astral U+10000+ keys sort before BMP U+E000–U+FFFF per RFC 8785 §3.2.3
35
); IEEE 754 floating-point numbers (any . or e/E token) MUST be rejected with JcsViolation::FloatForbidden, and JSON integers MUST remain within ±(2^53 \- 1\) (±9,007,199,254,740,991), encoding all 64-bit Unix nanosecond/QPC timestamps, large monotonic counters, and x402 token atomic amounts as base-10 ASCII strings
14
; duplicate keys, UTF-8 BOM (0xEF 0xBB 0xBF), unescaped control characters (U+0000..U+001F), raw CR (0x0D), trailing whitespace, and unpaired UTF-16 lone surrogates (U+D800..U+DFFF) MUST fail closed
26
; and consistent with draft-noa-scitt-ai-agent-receipt §3.3, absent keys MUST be distinguished strictly from explicit null values
83
.
As a frozen cross-language conformance primitive, for payloadType \= "application/vnd.qorhub.witness.v1+json" and canonical payload {"argv":\["pytest","-q"\],"exit\_code":0,"host\_seq":42,"schema":"qor.witness.v1"}, the exact 130-byte DSSE PAE yields SHA-256 \= ab918864d1cd14cd087066ec6e0c373d62daba392d4a549ccf93d57f1dbf898e, and the corresponding 127-byte RFC 10073 composite representative M' (ctx \= "") yields SHA-256 \= 61a8ea5c138095d05b6ea02c695bab5763d6e0331755b203fc8954796da73fc7
35
. Every language binding (Rust, Wasm, PyO3, C99) MUST reproduce both digests byte-for-byte in CI.

```json
{
  "envelopeVersion": "qor.dsse.v2",
  "payloadType": "application/vnd.qorhub.session.v2+json",
  "payloadEncoding": "base64url",
  "payload": "<base64url(Qor-JCS-v2 canonical JSON bytes)>",
  "signatures": [
    {
      "alg": "mldsa65-ed25519-sha512",
      "keyid": "qorkey:sha256:0cc42263abfb754678ab60fc3511210608a4b3a64b996170d96b4c21eb3cecbc",
      "sig": "<base64url(3373-byte RFC 10073 mldsa65_sig || ed25519_sig)>"
    }
  ]
}
```

### 2.3 Merkle-Compacted Session Seals (`qor.session.v2`), COSE Bridge, and Scaling Beyond Legacy Caps

Classical `qorhub.log.v0.6` linear chains fail at production agent scale for two compounding reasons: legacy web caps (`64 KiB` and `16` entries) block realistic coding-agent runs and physical capture manifests, and naively replacing 64-byte Ed25519 signatures with 3,373-byte RFC 10073 hybrid signatures (`mldsa65-ed25519-sha512`) on every single hop inflates a 1,000-hop session bundle to `5,410 KiB` and pushes browser Wasm verification to `2,200 ms`.

QorHub v2 eliminates both ceilings with **RFC 6962 Merkle-Compacted Session Seals (`qor.session.v2`)**:

1. **Per-Hop Canonical Leaf Hashing (Never Hashing Raw Composite Signatures):** Each witnessed hop is serialized as canonical `Qor-JCS-v2` inside a `qor.dsse.v2` payload and hashed into an RFC 6962 Merkle leaf as `SHA-256(0x00 || pae_sha256)` with interior nodes `SHA-256(0x01 || left || right)`. Per IETF RFC 10073's non-SUF-CMA guidance, Merkle leaves and deduplication keys MUST NEVER hash raw composite signature bytes. Individual hops may optionally carry a fast `ed25519-strict` local tag for low-latency incremental debugging, while authoritative session integrity rests on periodic hybrid post-quantum seals.
2. **Periodic Hybrid PQ Seals (`seal_interval = 64`):** Every `64` hops—and unconditionally on session close (`SESSION_SEAL`)—`qor-witnessd` emits a `qor.session.v2` DSSE envelope signed with `mldsa65-ed25519-sha512` committing to `(session_id, hop_range, session_merkle_root, prev_seal_root, host_epoch, mandate_sha256, max_taint_tier)`. Compacting to one hybrid PQ seal per `64` hops reduces a 1,000-hop bundle **6.5x** (from `5,410 KiB` to `828 KiB`) and cuts browser Wasm verification latency **48x** (from `2,200 ms` to `46 ms`), enabling a **10,000-hop session (`157` hybrid PQ seals)** to verify streaming in **`< 500 ms`** inside Wasm when expanded `ML-DSA` `VerifyingKey` matrices (`~43 KiB`) are cached per `keyid`.
3. **Binary COSE Bridge & Portable `qor.bundle.v2`:** For bandwidth-constrained transport and IETF SCITT (RFC 9943) interoperability, `qor-verify-core` supports a deterministic projection from `qor.dsse.v2` into CBOR Tag 18 `COSE_Sign1` Hash Envelopes (RFC 9995) using RFC 9964 algorithm `-49` (`ML-DSA-65`, with private-use `-70100` reserved for composite COSE until IANA finalizes `-55`). Offline distribution packages session logs, Merkle seals, `qorhub.kel.v2` key logs, and Layer 3 anchor proofs inside a self-contained `qor.bundle.v2` archive with zero `16`-entry or `64 KiB` ceiling.

### 2.4 Sovereign Offline Web Verifier (`/check/`), Graded Epistemic Verdicts, and GitHub Action PR Gate

To eliminate the trust contradiction created by hosting verification behind `qorhub.apps.grok.bot` (third-party account wall, `16`-entry / `64 KiB` file caps, `10` checks/day quota, and unpinned scripts), Layer 1 separates verification cleanly from any stateful service:

- **Zero-Server Static `/check/` Verifier:** Served as pure static assets (GitHub Pages / Cloudflare Pages) enforcing `Content-Security-Policy: connect-src 'none'`, visible Subresource Integrity (`SRI`) SHA-256 pins for `qor-verify-wasm` and JS glue, streaming Wasm execution compiled with `-C link-arg=-zstack-size=524288`, and zero calls to `crypto.subtle` WebCrypto for Ed25519 or PQ verification. Caller key pinning MUST use client-only URL fragments (`#k=qorkey:sha256:...`), which browsers never transmit over HTTP; `/check/` MUST fail closed and refuse `?k=` query-string key pins.
- **Graded Epistemic Verdict Taxonomy (`qor.verdict.v2`):** `qor-verify-core` emits deterministic, non-inflatable machine verdicts so weaker evidence can never borrow stronger assurance labels:
  - `VERIFIED_ANCHORED_PQ`: All Qor-JCS-v2, DSSE PAE, RFC 6962 Merkle seals, PQ/hybrid signatures, hardware witness proofs, and caller-pinned Layer 3 QorAnchor quorums (Rail A and/or Rail B) pass offline.
  - `VERIFIED_LOCAL_HARDWARE_ONLY`: Cryptographic chain and local hardware witness attestation (TPM 2.0 NV monotonic counter or Cloud TEE EAT) pass, but no external Layer 3 finality anchor is present (host-level equivocation after last boot cannot be ruled out).
  - `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED`: All signatures, canonical hashes, and Merkle links pass against caller-pinned keys, but neither hardware anti-rollback nor external high-water anchoring is verified (trailing tip truncation / open tail remains possible).
  - `TAINTED_AUTONOMOUS_ACTION` / `MANDATE_VIOLATION_ABORTED`: Cryptographically intact witness receipts documenting an unauthorized tainted sink flow or a blocked mandate violation.
  - `PARTIAL` / `ABSTAIN_UNCERTAIN`: Incomplete bundle, missing optional anchor rail, or advisory-only artifact.
  - `FAIL_*`: Hard fail-closed codes (`FAIL_SIG_INVALID`, `FAIL_NON_CANONICAL_JCS`, `FAIL_TORSION_KEY`, `FAIL_DOWNGRADE_FORBIDDEN`, `FAIL_ROLLBACK_DETECTED`, `FAIL_KEL_DUPLICITY`, `FAIL_MCP_TOOL_RUGPULL`, `FAIL_SOD_VIOLATION`, `FAIL_ANCHOR_QUORUM_UNMET`).
  Every UI surface and JSON verdict output MUST display the applicable Honest Limits notice immediately adjacent to the verdict badge.
- **GitHub Action PR Gate (`actions/verify-action/`):** Packages the identical `qor-verify-core` verifier as a zero-dependency CI step that validates committed `qor.bundle.v2` artifacts on Pull Requests against `.qorhub/trust-policy.toml`, emits an in-toto **SLSA Verification Summary Attestation (VSA)**, blocks merges on `FAIL_*` or unapproved `TAINTED_AUTONOMOUS_ACTION`, and posts a direct offline `/check/#k=...` verification link.

---

## 3. Layer 2: QorWitness v1 — Active OS-Isolated Sandbox Supervisor and Taint Provenance

`qor-witness/v0` separated the signing key across an OS boundary, but remained a passive signer certifying whatever summary a collector script submitted (SLSA L1 self-forgery risk). **QorWitness v1** inverts control: `qor-witnessd` becomes an **active execution supervisor** that confines the untrusted agent, independently measures workspace state and exit codes, gates every side effect against human-signed capability mandates, and mediates all external MCP traffic through `qor-mcp-proxy`.

### 3.1 Active OS Confinement and Kernel-Authenticated IPC (Linux & Windows)

1. **Control Inversion & Zero Untrusted Tool Execution:** The untrusted agent runs inside a restricted sandbox with zero read access to witness signing keys, TPM handles, or host credentials. Rather than executing privileged commands directly and reporting outcomes, the agent submits a structured Execution Intent (`argv`, working directory, `mandate_id`, active taint context) over authenticated local IPC. Before spawning the command, `qor-witnessd` computes a pure-Rust content-addressed Merkle root of the workspace (`tree:pre`) using direct OS file descriptors—**never** invoking `git` or shell binaries inside an agent-writable directory (eliminating `.git/hooks`, `PATH`, and `LD_PRELOAD` hijacking). After the sandboxed child terminates, `qor-witnessd` captures exact exit status, streams `stdout`/`stderr` hashes through witness-owned pipes, and computes `tree:post` and an RFC 6962 `tree:products` output Merkle root before signing the `qor.witness.v1` receipt.
2. **Linux Hardened Sandbox & IPC (`SO_PEERPIDFD`):** `qor-witnessd` runs under a dedicated non-agent UID (`qor-witness`) and spawns agent commands inside **Bubblewrap (`bwrap`)** namespaces + **Landlock LSM (ABI v6–v7)** filesystem/network rules + **seccomp-bpf** syscall filters, paired with **`fanotify` (`FAN_CLOSE_WRITE`)** write auditing. Local IPC MUST bind a `0700` filesystem Unix Domain Socket (strictly forbidding abstract namespace sockets) and authenticate every peer via **`SO_PEERPIDFD`** kernel process-descriptor handles—eliminating `SO_PEERCRED` PID-reuse TOCTOU races against `/proc/<pid>`. If the kernel returns `ENOPROTOOPT` or `EMFILE`, `qor-witnessd` MUST fail closed (refusing to sign or downgrading the verdict grade explicitly rather than silently falling back to racy PID lookups).
3. **Windows Hardened Sandbox & IPC (LPAC AppContainer):** On Windows, `qor-witnessd` confines agent children inside a **Less Privileged AppContainer (LPAC)** bound to a **Job Object** enforcing strict memory, CPU, and process-count ceilings (blocking fork/memory bombs). The supervisor named pipe MUST be created with `PIPE_REJECT_REMOTE_CLIENTS` and an explicit narrow **DACL** granting access solely to the authorized logon SID and AppContainer package SID (NEVER a NULL DACL). Because `GetNamedPipeClientProcessId` reports only the original handle opener (vulnerable to `DuplicateHandle` relay) and `QueryFullProcessImageNameW` path checks are vulnerable to atomic NTFS parent-directory rename bypasses, `qor-witnessd` MUST NOT treat PID-to-path lookups as an authorization boundary; instead, it combines narrow DACL + `ImpersonateNamedPipeClient` SID validation with a **per-operation cryptographic nonce-bound authorization token** issued only to the spawned sandbox instance.

### 3.2 Hardware-Rooted Attestation and Epoch-Batched TPM 2.0 Monotonic Sealing

To defeat local tip-truncation and rollback attacks (`T2`) without exhausting hardware flash endurance (`T8`), QorWitness v1 anchors monotonic witness sequence numbers to hardware across three platform tiers:

1. **Epoch-Batched TPM 2.0 NV Monotonic Counters (Linux & Managed Windows):** Naive per-command TPM NV increments at 500 witnessed commands/day exhaust a conservative 100,000-cycle TPM in **0.5 years** (2.7 years at 500k industrial cycles) and trigger `TPM_RC_NV_RATE` lockout throttling. QorWitness therefore batches hardware NV increments to **1 increment per 100–500 commands plus boot** (`3–7` NV writes/day), extending 100k-cycle counter lifespan **78x** to **39.1–91.3 years** (`195.6–456.3` years on industrial TPMs). Within an epoch, individual hops chain sequentially in an `fsync`-persisted local monotonic journal (`host_epoch`, `epoch_hop_seq`); crash recovery after power loss between disk write and NV increment enforces a bounded 1-step check (`nv_counter == epoch` or `epoch + 1`), rejecting any larger backward gap with `FAIL_ROLLBACK_DETECTED`.
2. **Windows 11 TBS Fallback (`TPM_E_COMMAND_BLOCKED`):** Because Windows 11 TPM Base Services (TBS) blocks non-elevated applications from provisioning or incrementing raw TPM NV counters with `TPM_E_COMMAND_BLOCKED`, unmanaged Windows 11 deployments automatically operate in **Dual-Tier Hardware Mode**: non-exportable signing keys remain hardware-bound inside the **Windows CNG TPM Key Storage Provider (KSP)**, while anti-rollback finality delegates to online Layer 3 QorAnchor checkpoints. Receipts minted in this mode explicitly declare `monotonic_source: "software_journal_anchor_required"` and cannot claim offline hardware anti-rollback.
3. **Cloud Confidential Computing Attestation (IETF EAT, RFC 9711):** When `qor-witnessd` operates inside a cloud TEE (**Intel TDX**, **AMD SEV-SNP**, or **AWS Nitro Enclaves**), it binds its ephemeral PQ witness public key into a hardware-signed **IETF Entity Attestation Token (EAT, RFC 9711)** included in the session bundle, enabling offline verification that the witness supervisor ran inside an unmodified enclave image.

### 3.3 Human-Signed Capability Mandates (`qor.mandate.v1`) and Control-Data Policy Gating

Before executing any command, filesystem mutation, MCP tool call, or `x402` payment, `qor-witnessd` enforces a human-signed **`qor.mandate.v1`** DSSE envelope uniting three 2026 security primitives: **CaMeL** control-data isolation (tracking explicit argument taint tiers and `allowed_readers` sets across tool boundaries), **UCAN v1.0** offline-verifiable capability attenuation (via `parent_mandate_sha256`, strictly forbidding privilege escalation down delegation chains), and **Biscuit v3** deterministic Datalog sink-policy evaluation.

Every mandate binds `issuer_did`, `audience_agent_did`, strict UTC validity bounds (`issued_at_unix_s`, `expires_at_unix_s` as base-10 ASCII strings), single-session `nonce_b64u`, explicit filesystem allow/deny globs (`fs_write_globs`, `fs_deny_globs`), allowlisted command templates (`cmd_allow_argv`), SHA-256-pinned MCP tool schemas (`mcp_pinned_tools`), atomic `x402` spend ceilings (`x402_spend_limit`), and Datalog sink rules (`taint_sink_policy_datalog`). Any requested side effect violating these rules is terminated **before execution** and logged as a witness-signed `MANDATE_VIOLATION_ABORTED` receipt:

```json
{
  "schema": "qor.mandate.v1",
  "mandate_id": "mnd_019b3f8c-7d2a-7000-a41e-9c2e8b1042f1",
  "issuer_did": "did:qor:kel:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
  "audience_agent_did": "did:io:5RJ1UfUCLX68KeFMmuvaVsm6m5Y7yH1bkF5CC4WpHXxa",
  "issued_at_unix_s": "1797751860",
  "expires_at_unix_s": "1797755460",
  "nonce_b64u": "k9Qp2vX8mL3nR7tW",
  "parent_mandate_sha256": null,
  "capabilities": {
    "fs_write_globs": ["src/**/*.rs", "tests/**/*.rs"],
    "fs_deny_globs": [".github/workflows/**", "**/.env*"],
    "cmd_allow_argv": [["cargo", "test"], ["git", "diff"], ["git", "status"]],
    "mcp_pinned_tools": [
      {
        "server_resource_uri": "https://mcp.docs.internal/v1",
        "tool_name": "search_specs",
        "tool_def_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
      }
    ],
    "x402_spend_limit": {
      "network": "eip155:4689",
      "asset": "0xUSDC_IOTEX_ADDR",
      "max_per_call_atomic": "1000000",
      "max_session_atomic": "5000000"
    }
  },
  "taint_sink_policy_datalog": [
    "deny if sink(\"shell_exec\"), arg_taint($t), $t >= \"UNTRUSTED_EXTERNAL\";",
    "deny if sink(\"x402_pay\"), trigger_taint($t), $t >= \"UNTRUSTED_EXTERNAL\";",
    "deny if sink(\"egress_http\"), payload_reader_acl($r), target_host($h), !$r.contains($h);",
    "allow if mandate_valid(true), within_budget(true);"
  ]
}
```

### **3.4** qor-mcp-proxy**: Cryptographic Taint Provenance, MCP Hardening, and Opt-In zkTLS**

With monthly Model Context Protocol npm downloads climbing more than 10x from \~2.7 million in October 2025 to 29.3 million in September 2026 (per npm API figures cited by TestDino
12
) and the **MCPTox (2025)** benchmark demonstrating up to a **72.8% attack success rate** across 1,348 tool-poisoning cases on 45 live MCP servers (with no tested model refusing over 3% of poisoned instructions
11
), unmediated MCP connections are the primary exploit vector against production agents. QorWitness mandates that all stdio and Streamable HTTP MCP traffic terminate in qor-mcp-proxy on the privileged side of the OS boundary.
Before exposing any tool to the sandboxed model, qor-mcp-proxy hashes the complete canonicalized tools/list definition (name, natural-language description, JSON input schema, and annotations) in accordance with 2026 OWASP MCP guidance
11
; any unapproved mid-session mutation ("rug pull") triggers an immediate fail-closed FAIL\_MCP\_TOOL\_RUGPULL halt. At the transport and auth layer, qor-mcp-proxy enforces every normative requirement of **MCP specification** 2026-07-28: OAuth 2.1 with PKCE (S256), mandatory **RFC 8707** resource **parameter** audience binding per server, strict prohibition of downstream token passthrough, iss authorization validation keyed per issuer, Client ID Metadata Documents replacing deprecated Dynamic Client Registration, removal of legacy Mcp-Session-Id headers, and loopback-only local HTTP binding with strict Host header validation against DNS rebinding
11
.
Every MCP tool response crossing qor-mcp-proxy receives a witness-signed taint record placing it on a five-level monotonic lattice—0: TRUSTED\_OPERATOR \< 1: USER\_DIRECT \< 2: ZKTLS\_AUTHENTICATED\_WEB \< 3: UNTRUSTED\_EXTERNAL \< 4: QUARANTINED\_CONFLICT—paired with CaMeL allowed\_readers and response\_sha256
47
. Whenever the agent subsequently attempts a side-effecting sink (shell command, workspace write, outbound HTTP call, or x402 spend), qor-mcp-proxy evaluates propagated argument provenance against the mandate's Datalog policy and blocks unauthorized tainted flows deterministically
47
.
For high-stakes external MCP data feeds (financial quotes, compliance queries, or paid MCPay/QuickSilver oracle responses), qor-mcp-proxy provides an opt-in **zkTLS web-proof tier** supporting **TLSNotary (**tlsn **v0.1.0-beta.1, November 14, 2026\)** and hybrid **zkPass (3P-TLS \+ VOLEitH/QuickSilver)**
25
. TLSNotary enables selective redaction of API keys and Bearer headers with zero proving overhead on undisclosed bytes (\#1006)
89
, and production builds MUST embed a compile-time \#\[cfg(tlsn\_insecure)\] compile\_error\!(...) guard so TLSNotary's testing-only crypto-elision flag can never ship
89
. Because TLSNotary Beta 1 remains a **TLS 1.2 prerelease** (accepted by 26 of 27 tested major HTTPS hosts in December 2026
25
) and carries meaningful bandwidth-versus-privacy trade-offs, QorWitness uses standard TLS \+ hash logging for routine low-latency MCP reads (tier 3), defaults opt-in web proofs to **zkTLS Proxy Mode** (0.8–1.6 s at ≥25 Mbps and \~4.0 s at 5 Mbps over \~21 RTTs, revealing destination hostname metadata to the verifier proxy
25
), and reserves **MPC-TLS Mode** (\~30.08 MB upload over \~48–56 RTTs, \~11.0 s at 25 Mbps, hiding even the URL from the notary while requiring prover-notary non-collusion or M-of-N multiparty notaries
87
) strictly for metadata-sensitive high-value attestations.

## **4\. Layer 3: QorAnchor — Pluggable Dual-Rail Finality and Machine Settlement**

A locally witnessed session proves *integrity* and *attribution*, not *when* work happened or that the issuer refrained from showing conflicting histories (equivocation) or truncating the tail of its log
38
. **QorAnchor** solves external finality through a **pluggable dual-rail architecture** backed by one unified AnchorReceipt trait inside qor-verify-core v2. Verifiers pin a static anchor-policy.toml requiring Rail A, Rail B, or Rail A ∧ Rail B; confirming either rail proves existence no later than time T, while combining both eliminates single-ecosystem trust failure
52
.

### **4.1 Rail A: Enterprise Transparency, IETF SCITT (RFC 9943), and Dual Timestamping**

Rail A serves regulated enterprises, government pipelines, and CI/CD ecosystems requiring tokenless, IETF/C2SP-standardized transparency. Its primary log substrate leverages the industry convergence of **Google Tessera**, **Sigstore Rekor v2**, and **Sigsum** on the **C2SP specification family** (signed-note, tlog-checkpoint, tlog-cosignature, tlog-tiles, tlog-witness, tlog-policy), enabling a single compact verification module in qor-verify-core v2 to validate proofs across all three log ecosystems completely offline
48
. C2SP checkpoints consist of three U+000A\-delimited text lines (origin, ASCII decimal tree\_size, canonical Base64 RFC 6962 root\_hash) followed by \`— \<key\_name\> \<base64(4B\_key\_id \|
\| sig)\>signature lines \[cite: 92, 93\]. Crucially, \*\*C2SPtlog-cosignature v1.1.0\*\* adds \*\*post-quantum witness cosignatures\*\* under signature type \*\*0x06\*\* (ML-DSA-44: 8-byte big-endian POSIX timestamp \+ 2,420-byte signature \= 2,428 B, with key\_id \= SHA-256(name \| \| 0x0A \| \| 0x06 \| \| 1312B\_pk)\[:4\]) alongside legacy \*\*0x04\*\* (Ed25519, 72 B) \[cite: 15, 16, 35, 93\]. Because \*\*Rekor v2\*\* retired legacy DSSE entry types and SignedEntryTimestamp(SET) responses, QorAnchor extracts the DSSE PAE hash and signature into ahashedrekord submission (servemode, orserve-identityaccepting Ed25519 and ML-DSA-44 SPKI DER keys), embeds the returned tiled RFC 6962 inclusion proof plus M-of-N witness-cosigned checkpoint in the offline bundle, and validates it locally against a statically pinnedc2sp.org/tlog-policy\` quorum with zero network lookups
48
.
For formal supply-chain and regulatory interoperability, Rail A implements native **IETF SCITT (RFC 9943, June 2026\)**, **COSE Receipts (RFC 9942, June 2026\)**, **COSE Hash Envelopes (RFC 9995, July 2026\)**, and **SCRAPI (**draft-ietf-scitt-scrapi-11**, RFC Editor Queue)**
3
. Following precision terminology discipline, QorHub reserves **"SCITT Receipt"** strictly for Transparency Service log-inclusion proofs rather than local witness statements
96
. QorAnchor wraps the 32-byte SHA-256 digest of a QorHub Session Seal inside a CBOR Tag 18 COSE\_Sign1 Hash Envelope carrying core-deterministic protected headers: 1 (alg) \= \-49 (ML-DSA-65, RFC 9964
59
), 4 (kid) \= \<32B RFC 9679 thumbprint\>, 15 (CWT Claims) \= { 1 (iss): \<issuer\_did\>, 2 (sub): \<session\_id\> }, 258 (payload\_hash\_alg) \= \-16 (SHA-256), 259 (payload\_preimage\_content\_type) \= "application/vnd.qorhub.session.v2+json", and optional 260 (payload\_location)—obeying RFC 9995 §4's rule forbidding 3 (content type) alongside 258..260 and forbidding 258..260 in unprotected headers
49
. Clients register via SCRAPI POST /entries (Content-Type: application/cose), handling 201 (synchronous receipt) or 202 \+ Location \+ Retry-After polling GET /entries/{entry\_id} (204 while pending, 200 on issuance) against keys pinned from /.well-known/scitt-keys
95
. The returned **RFC 9942 COSE Receipt**—carrying 395 (vds) in its protected header (1 \= RFC9162\_SHA256, 2 \= CCF, 3 \= proposed MMR) and 396 (vdp) inclusion proof (\-1: \[tree\_size, leaf\_index, inclusion\_path\]) in its unprotected header with detached nil payload—is stored in the statement's unprotected header under 394 (receipts)
49
. Because an unwitnessed Transparency Service can still execute a targeted split-view attack (draft-laurie-scitt-tmif-profile §7.1
103
), QorAnchor pairs SCITT registration with C2SP witness quorums or Rail B L1 finality
83
. Finally, for legal/eIDAS admissibility and multi-decade post-CA resilience, Rail A supports dual timestamping via **RFC 3161 TSA tokens** (enforcing RFC 5816 ESSCertIDv2, id-kp-timeStamping EKU, and revocation checks as of genTime) paired with keyless **OpenTimestamps** Bitcoin header proofs
52
.

### **4.2 Rail B: IoTeX Post-Quantum AI (PQAI) Stack, ioID/MBA, and x402 v2 Settlement**

Rail B anchors QorHub into **IoTeX's Post-Quantum AI (PQAI) Layer 1** (chainId 4689, 2.5-second instant 1-block finality, 36 Roll-DPoS delegates with 24 active block producers per epoch, \>54 million blocks since April 2019\)
19
—combining pure-hash L1 finality, decentralized hardware/agent identity (ioID \+ ERC-6551 Machine-Bound Accounts), an experimental cipher red-team testnet (BunkerNet), real-world AI infrastructure (QuickSilver serving 9.3B tokens across 90+ models and \$0.02/hr agent dev boxes, plus the Trio physical-operations stack across Trio-Retina, Trio-Lumen, and Trio-Spark), and x402 machine-to-machine settlement
19
.
*Deployment Vintage Gate:* Per IoTeX and ChainCatcher disclosures on **December 16, 2026**, all five PQAI specification proposals (**IIP-63 through IIP-67**) have been merged, targeting **Mainnet activation by March 31, 2027** pending audits and Canary Testnet (chainId 4690) soak
18
. Independent tracking of iotex-core as of December 18, 2026 confirms that PQVerifier (PR \#5111), KZG/blob retirement (PR \#5090), and pairing precompile retirement (PR \#5109) are merged dormant behind future fork heights, while IIP-65 (PR \#5059) and IIP-66's 24-validator pure-hash prototype (PR \#5113) remain open implementation PRs
21
. QorAnchor Rail B therefore gates its rollout cleanly across **BunkerNet (**4691**) / local PQ devnet** in Q1 2027, **Canary (**4690**)** in late Q1 2027, and **Mainnet (**4689**)** immediately upon fork activation.

| IoTeX PQAI Proposal | Primary Technical Specification (Dec 2026\) | Direct Integration into QorHub / QorAnchor Rail B |
| :---- | :---- | :---- |
| **IIP-63: PQAI Security Charter** 19 | Three Laws (Self-Evolving Crypto, Wide Hash Margins, Safety over Liveness); two-track separation of conservative Mainnet (4689) vs. experimental BunkerNet (4691). | Adopted verbatim as QorHub v2's cryptographic governance doctrine and zero-silent-downgrade verification rule. |
| **IIP-64: PQAI Accounts** 19 | Native EVM PQVerifier **(**0x64000B**)** supporting 9 NIST sets (ML-DSA-44/65/87 \+ 6 SLH-DSA-SHA2), PQKeyRegistry **(**0x64000C**)**, Type 0x05 PQ tx (64 KiB outer cap), same-0x PQ\_ONLY enforcement disabling retired EIP-7702 delegations; one-tap ioPay migration targeted March 2027\. | QorAnchorRegistry.sol verifies agent session roots and MBA signatures via 0x64000B \+ ERC-1271 (zero ecrecover, zero BN254/BLS12-381 pairings, zero KZG 0x0a) 21 . |
| **IIP-65: Asset Shelter** 19 | 100% opt-in SLH-DSA-SHA2-192s guard key on IOTX staking buckets (1-of-1 hard lock unbindDelay \= 0 or optional 90-day guard-cancellable recovery; optional expiring 2-of-2 institutional co-custody passively reverting to solo 1-of-1); zero dependency on IIP-64/67. | Powers **Quantum-Safe Agent Bond & Witness Slashing Vaults**, enabling operators to post verifiable collateral behind autonomous fleets with time-bounded auditor co-custody that cannot permanently freeze principal. |
| **IIP-66: PQAI Consensus** 19 | Staged Roll-DPoS fork (QConGuardHeight \-\> QConDualHeight ECDSA ∧ XMSS \-\> QConPureHeight 100% pure-hash); air-gapped SLH-DSA-SHA2-192s root \+ RAM-only XMSS-SHA2\_16\_192 votes (\~1.7 KB, \<1.2 ms verify), persistent monotonic pre-sign journal, startup abstention, non-blocking SLH-DSA epoch finality checkpoints, EmergencyElectionFreeze, go-libp2p v0.52 X25519MLKEM768 \+ DisableNoise. | Enables **100% elliptic-curve-free offline light-client finality proofs** in qor-verify-core v2: verify SLH-DSA epoch finality checkpoints \+ state/event inclusion proofs inside Wasm. |
| **IIP-67: BunkerNet (**4691**)** 19 | Permanent experimental PQAI testnet with pluggable RV64IM **Cipher Sandbox (**0x67000C**,** \<= 40 KiB **modules)** and 24/7 AI red-team commit–reveal bounty vaults guarded by post-registration anchor-block self-tests. | QorHub compiles stripped no\_std riscv64im micro-verifiers (\<= 40 KiB) for candidate QorHub v2/v3 PQC and hash-STARK envelopes directly onto 0x67000C for continuous adversarial stress-testing before graduation. |

Table 6: Verified mapping of IoTeX IIP-63 through IIP-67 specifications into QorAnchor Rail B and QorHub's cryptographic lifecycle
19
.
QorAnchorRegistry.sol **and PQ-Upgraded** ioID **/ Machine-Bound Accounts (ERC-6551):** In IoTeX's ioID architecture, every physical device (such as a QorCap rig or Trio-Retina edge camera) or autonomous software agent receives a decentralized identifier (did:io:\<identifier\>, resolved to an IPFS-hosted JSON-LD DID Document) bound on-chain via the **ioID Registry** to an ERC-721 **Device NFT** and a deterministic **Machine-Bound Account (MBA)** smart contract wallet derived through the canonical **ERC-6551** singleton registry (0x000000006551c19487814612e58FE06813775758 via account(implementation, salt, chainId, tokenContract, tokenId)) implementing ERC-165 and ERC-1271
108
. Because direct repository source inspection of iotexproject/ioID-contracts and the exact EVM ABI/gas schedule of PQVerifier (0x64000B) was unavailable in public documentation
19
, the Solidity reference contract below adheres strictly to the normative ERC-6551 / ERC-1271 contracts mandated by IoTeX's documentation
113
and uses an illustrative IIoTeXPqVerifier binding that MUST be aligned to the finalized iotex-core PR \#5111 precompile ABI prior to Canary deployment. Per IoTeX's December 2026 developer advisory, ERC-1271 alone does not confer quantum safety
41
; QorAnchor's **PQ-MBA Implementation (**QorPqMbaAccount**)** therefore routes isValidSignature() exclusively to PQKeyRegistry (0x64000C) \+ PQVerifier (0x64000B), eliminating ecrecover, EIP-712 classical permits, and deprecated BN254/BLS12-381 precompiles
21
.

```
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

/// @notice Normative IoTeX IIP-64 Native Precompile Addresses (Dormant until March 2027 Mainnet fork)
address constant IOTEX_PQ_VERIFIER     = address(0x64000B);
address constant IOTEX_PQ_KEY_REGISTRY = address(0x64000C);

interface IERC1271 {
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4 magicValue);
}

/// @dev Illustrative interface; exact ABI encoding/schemeId enum MUST bind to finalized iotex-core PR #5111 spec.
interface IIoTeXPqVerifier {
    function verify(uint8 schemeId, bytes calldata pubKey, bytes calldata message, bytes calldata sig)
        external view returns (bool);
}

/// @title QorAnchorRegistry — Post-Quantum Session & Monotonic High-Water Anchor (Zero ecrecover / Zero BN254)
contract QorAnchorRegistry {
    struct AnchorState {
        bytes32 latestSessionRoot;   // RFC 6962 Merkle root of QorHub session
        uint64  highWaterEpoch;      // Strictly monotonic sequence floor (prevents tip truncation)
        uint64  anchoredBlock;       // 2.5s instant-finality IoTeX block height
        bytes32 mandateDigest;       // SHA-256 of human-signed qor.mandate.v1
        bytes32 x402SettlementHash;  // Optional SHA-256 binding settled x402 receipts
    }

    /// @dev Maps ioID MBA address (or IIP-64 PQ_ONLY 0x address) => latest monotonic state
    mapping(address => AnchorState) public anchors;

    event SessionAnchored(
        address indexed agentMba,
        uint64  indexed highWaterEpoch,
        bytes32 sessionRoot,
        bytes32 mandateDigest,
        bytes32 x402SettlementHash
    );

    /// @notice Commits a QorHub session root; enforces strictly increasing highWaterEpoch and
    ///         validates authorization via ERC-1271 (routed to 0x64000B) or direct IIP-64 Type 0x05 sender.
    function anchorSession(
        address agentMba,
        uint64  nextEpoch,
        bytes32 sessionRoot,
        bytes32 mandateDigest,
        bytes32 x402SettlementHash,
        bytes calldata pqAuthorizationSig
    ) external {
        AnchorState storage st = anchors[agentMba];
        require(nextEpoch > st.highWaterEpoch, "QOR_ROLLBACK_REJECTED");

        if (msg.sender != agentMba) {
            bytes32 domainDigest = sha256(abi.encodePacked(
                "qorhub.anchor.v2\x00", block.chainid, agentMba, nextEpoch, sessionRoot, mandateDigest, x402SettlementHash
            ));
            require(
                IERC1271(agentMba).isValidSignature(domainDigest, pqAuthorizationSig) == IERC1271.isValidSignature.selector,
                "QOR_PQ_AUTH_INVALID"
            );
        }

        st.latestSessionRoot  = sessionRoot;
        st.highWaterEpoch     = nextEpoch;
        st.anchoredBlock      = uint64(block.number);
        st.mandateDigest      = mandateDigest;
        st.x402SettlementHash = x402SettlementHash;

        emit SessionAnchored(agentMba, nextEpoch, sessionRoot, mandateDigest, x402SettlementHash);
    }
}
```

**x402 v2 Agent Payment & Settlement Governance:** Stewarded by the Linux Foundation's x402 Foundation (operational July 14, 2026 with 40 members including Coinbase, Cloudflare, Stripe, Visa, Mastercard, Circle, AWS, and Google), x402 reached \~\$52.7 million across 198.9 million on-chain settlements by September 9, 2026 per TRM Labs analysis cited in industry reporting (99.6% USDC, with Chainalysis reporting \>87% between \$0.0001 and \$0.10)
117
. IoTeX's QuickSilver already uses x402 for cardless USDC agent payments
105
. However, x402 v2 explicitly leaves client-side budget state, concurrent spend locking, and human authorization proofs outside the protocol, and its default exact settlement scheme is irreversible once executed
14
. QorWitness and QorAnchor close that gap inside qor-mcp-proxy via a four-step mediated loop over x402 v2's standardized Base64-JSON HTTP headers (and matching MCP/A2A metadata keys)
13
:

1. Intercept HTTP 402 \+ PAYMENT-REQUIRED, parse x402Version: 2, resource.url, and accepts\[\] (scheme, CAIP-2 network, atomic amount, asset, payTo, maxTimeoutSeconds), and assert that resource.url matches the exact target endpoint to block cross-merchant quote replay
2. 13
3. .
4. Acquire a supervisor-side atomic spend lock (eliminating concurrent multi-agent budget races
5. 14
6. ) and verify that amount \<= mandate.x402\_spend\_limit.max\_per\_call\_atomic (defaulting safely to \$1.00 USD per @x402/mcp
7. 117
8. ), cumulative session spend remains within max\_session\_atomic, and the triggering tool/prompt provenance carries zero untrusted taint violating taint\_sink\_policy\_datalog.
9. Sign the PaymentPayload (EIP-3009 transferWithAuthorization, Permit2, or batch-escrow voucher
10. 13
11. ) strictly inside qor-witnessd / the hardware-isolated ioID MBA signer—never exposing payment keys to the sandboxed agent—and retry the request with PAYMENT-SIGNATURE.
12. Capture 200 OK \+ PAYMENT-RESPONSE (SettlementResponse tx hash & network
13. 14
14. ), commit the SHA-256 digests of the quote, payment payload, response body (plus optional zkTLS proof as pioneered by MCPay
15. 90
16. ), and settlement tx hash into the witness hop, and anchor via QorAnchorRegistry or draft-romo-scitt-agentic-commerce-receipts-00
17. 91
18. .

## **5\. Layer 4: QorLounge — Multi-Agent A2A v1.0 Governance Extension**

Single-agent verification collapses the moment an agent delegates work across a multi-agent swarm. Google and the Linux Foundation's **Agent2Agent (A2A) v1.0** protocol (v1.0.0 March 2026; v1.0.1 May 2026\) standardizes discovery (/.well-known/agent-card.json with RFC 8785 JCS \+ RFC 7515 JWS signatures), stateful asynchronous tasks (TASK\_STATE\_\* SCREAMING\_SNAKE\_CASE enums), google.rpc.Status / ErrorInfo responses, and first-class extensions (A2A-Extensions header, superseding v0.3 X-A2A-Extensions), while deliberately leaving authorization boundaries (§13.1), separation-of-duties, and cross-agent taint enforcement to extensions
9
. **QorLounge** formalizes QorHub's 4-seat qor-loop governance (BUILDER, REVIEWER, WITNESS, MERGE\_AUTHORITY)
26
into an interoperable **A2A v1.0 Governance Extension**.

### **5.1 Extension Registration, PQ Agent Cards, and A2A Ecosystem Composition**

QorLounge launches as an **Independent A2A v1.0 Extension** under URI https\://qorhub.dev/a2a/extensions/qorlounge-governance/v1, packaged with an RFC 2119 specification, Apache 2.0 license, MAINTAINERS.md, and conformance suite to incubate as a2aproject/experimental-ext-qorlounge-governance toward Official ext-\* graduation
55
. Governed agents advertise the URI in AgentCard.capabilities.extensions\[\] with "required": true (causing uncompliant callers to fail cleanly with ExtensionSupportRequiredError)
10
and negotiate it via the A2A-Extensions header
55
. Per A2A v1.0 §8.4, Agent Cards are canonicalized via RFC 8785 JCS (excluding signatures) and signed with RFC 7515 JWS
54
; QorLounge profiles Agent Card JWS signatures to carry **RFC 9964** ML-DSA-65 (or composite ML-DSA-65-Ed25519 per draft-ietf-jose-pq-composite-sigs)
59
alongside the agent's ioID / KERI KEL so peers verify both domain authority and non-equivocating key lineage offline
9
. Without altering core A2A task states, QorLounge composes orthogonally alongside **CRATB-Auth** (experimental-ext-cratb-auth) and **OID4VP In-Task Authorization** (experimental-ext-oid4vp-auth) for caller identity and TASK\_STATE\_AUTH\_REQUIRED human step-ups, **A2A Shared / Collaborative Task** for multi-party message-sender attribution, and **A2A x402** (https\://github.com/google-a2a/a2a-x402/v0.1, x402.payment.\* metadata) for pay-per-skill settlement
55
.

### **5.2 Cryptographic Separation-of-Duties Commit Gates and Swarm Taint Propagation**

To prevent a prompt-injected or compromised builder agent from self-approving code merges, infrastructure mutations, or treasury disbursements, QorLounge enforces a **Cryptographic Separation-of-Duties (SoD) Commit Gate** on every governed transition into TASK\_STATE\_COMPLETED. A valid commit gate requires at least three distinct QorHub DSSE v2 attestations bound to the identical artifact\_sha256 (e.g., Git commit SHA \+ tree:products root): role: BUILDER (proposal and session bundle), role: WITNESS (hardware-isolated qor-witnessd receipt), and role: REVIEWER (independent verifier confirming test and policy replay on exact pinned bytes)
26
. Because merely checking key\_id(BUILDER) \!= key\_id(REVIEWER) fails against Sybil key-splitting on a single compromised host, QorLounge verifiers MUST confirm non-overlapping **root controller identities**—distinct ioID NFTs, TPM EK / cloud TEE platform IDs, SPIFFE workload SVIDs, or distinct KERI KEL roots registered in .qorhub/sod-policy.json
46
. Actions touching high-risk paths (CI workflows, key registries, or x402 spend above autonomous limits) pause the A2A task in TASK\_STATE\_AUTH\_REQUIRED, emitting a domain-separated action\_digest (aligned with the NOA cross-system correlation pattern
83
) until an out-of-band human PQ signature approves the exact bytes.
Equally critical, multi-agent swarms suffer from **taint laundering** whenever an edge research agent reads hostile web content and forwards summarized text to a privileged coding or payment agent as "trusted peer output." QorLounge closes this vector by embedding a **Signed Swarm Taint Vector** (max\_tier, taint\_merkle\_root, reader\_acl\_digest, hop\_depth, upstream\_witness\_receipt\_sha256) inside Message.metadata and Artifact.metadata under the QorLounge URI, signed strictly by the sender's qor-witnessd supervisor
9
. Upon ingestion, the receiving agent's qor-witnessd verifies the signature and performs a monotonic lattice join (max(local\_tier, incoming\_tier) plus intersection of CaMeL allowed\_readers)
47
. Honoring A2A's security rule that external extension metadata is untrusted
9
, any incoming A2A message lacking a valid witness-signed QorLounge taint vector—or signed by an unpinned witness—is **automatically quarantined to** tier 3: UNTRUSTED\_EXTERNAL, making it mathematically impossible to scrub taint by routing inputs through an uninstrumented third-party agent.

```json
{
  "metadata": {
    "https://qorhub.dev/a2a/extensions/qorlounge-governance/v1": {
      "version": "1.0",
      "role": "REVIEWER",
      "controller_did": "did:io:9aK2...reviewer_enclave_02",
      "artifact_sha256": "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
      "builder_session_root": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
      "witness_receipt_digest": "e7f6c011776e8db7cd330b54174fd76f7d0216b612387a5ffcfb81e6f0919683",
      "mandate_sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
      "swarm_taint": {
        "max_tier": "ZKTLS_AUTHENTICATED_WEB",
        "hop_depth": 2,
        "taint_merkle_root": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35",
        "reader_acl_digest": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"
      },
      "anchor_refs": [
        {"rail": "c2sp-rekor-v2", "origin": "rekor.sigstore.dev", "leaf_index": "18492011"},
        {"rail": "iotex-pqai", "chain_id": 4689, "block": "59104210", "epoch": "142"}
      ],
      "governance_sig_dsse": "<base64url(qor.dsse.v2 envelope signed by REVIEWER RFC 10073 key)>"
    }
  }
}
```

## 6. Cross-Cutting Identity, Privacy, and Physical Ecosystem Unification

### 6.1 Post-Quantum Key Lifecycle, KERI / `did:webvh` Pre-Rotation, and Duplicity Detection (`qorhub.kel.v2`)

Static pinned keys fail once a long-lived agent or host rotates credentials, while mutable server-hosted key snapshots (such as `qorhub.apps.grok.bot`'s legacy snapshot registry) reintroduce central server trust. QorHub v2 replaces custom key registries with **`qorhub.kel.v2`**—an offline-verifiable, post-quantum **Key Event Log (KEL)** synthesizing **KERI pre-rotation** with **`did:webvh` / `did:webplus`** self-certifying identifiers (`scid`).

1. **Self-Certifying Inception & Law II Pre-Rotation:** Every agent, witness host, or human merge authority initializes a KEL at `seq: 0` (`event_type: "inception"`), deriving its immutable `scid` from the canonical digest of the inception event. The event declares active signing keys (`current_keys`, defaulting to RFC 10073 `mldsa65-ed25519-sha512`) alongside **`next_key_digests`**—salted `SHA-256` commitments to **offline pre-rotated recovery keys** (`slh-dsa-sha2-192s`, pure-hash Law II root) whose public keys remain completely unexposed on the wire until first rotation.
2. **Hot-Key Compromise Resilience (`T11`):** An adversary who exfiltrates an active hot key cannot forge a valid rotation or seize the identifier because every `rotation` or `recovery` event MUST be authorized by keys matching the prior event's `next_key_digests` commitment (plus a fresh `next_key_digests` commitment for the subsequent rotation). The legitimate controller retains sole recovery authority using the air-gapped `SLH-DSA-SHA2-192s` key.
3. **Offline Duplicity Detection (`FAIL_KEL_DUPLICITY`):** Because every event chains strictly via `(scid, seq, prev_event_sha256)`, any two validly signed events sharing the same `(scid, seq)` with distinct canonical digests form a cryptographic fraud certificate. `qor-verify-core` MUST halt immediately with `FAIL_KEL_DUPLICITY` upon observing conflicting KEL branches—whether detected inside a local bundle, across KERI watcher gossip, or against Layer 3 QorAnchor checkpoints (`anchor_policy_sha256`):

```json
{
  "schema": "qorhub.kel.v2",
  "event_type": "inception",
  "scid": "zQmQorHubRootInceptionDigest0001",
  "seq": 0,
  "prev_event_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "current_threshold": "1",
  "current_keys": [
    {"alg": "mldsa65-ed25519-sha512", "pub_b64u": "<1984B composite public key>"}
  ],
  "next_threshold": "1",
  "next_key_digests": [
    "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  ],
  "anchor_policy_sha256": "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b"
}
```

### **6.2 Privacy-Preserving Verification: RFC 9901 SD-JWT and Post-Quantum Hash-Based STARK Policy Proofs**

Regulated enterprises frequently need to prove policy compliance to external customers or A2A counterparties without exposing proprietary code, customer PII, or internal prompts
126
. QorHub v2 answers this with a **Two-Tier Post-Quantum Privacy Stack** explicitly calibrated to December 2026 cryptanalytic warnings.
For immediate, synchronous redaction, **Tier 1** adopts **IETF RFC 9901 Selective Disclosure JWTs (**SD-JWT**)** signed with **RFC 9964** ML-DSA-65 (or composite ML-DSA-65-Ed25519)
7
. Sensitive claims inside witness summaries are replaced by salted SHA-256 digests (\_sd: \[...\]) computed over base64url-encoded \[salt\_128bit\_b64u, claim\_name, claim\_value\] arrays; at presentation time, the holder reveals only required compliance fields (e.g., tests\_passed: true, taint\_violations: 0) while concealing argv, file paths, and prompts
126
. Because SD-JWT relies strictly on hash commitments and PQ JWS signatures, Tier 1 is 100% post-quantum safe and executes in microseconds inside no\_std Wasm
126
. QorHub explicitly excludes bbs-2023 (BBS+) from post-quantum profiles due to its reliance on quantum-vulnerable BLS12-381 pairings
129
, while noting that SD-JWT provides selective disclosure rather than cross-presentation unlinkability (mitigated operationally via per-session keys or single-use batched credentials
126
).
When verifiers require proof of a **derived predicate** without seeing raw inputs (for example, confirming cumulative x402 spend across 47 redacted calls stayed below \$50.00 and touched zero files inside a restricted PII Merkle set), **Tier 2** supplies asynchronous zero-knowledge policy compliance proofs
127
. Crucially, following the Ethereum Foundation's December 2026 advisory treating **BN254 as insecure** (estimated near \~78 bits of security by Vitalik Buterin, with unconfirmed advances potentially lowering it further
24
, alongside IoTeX PR \#5109 preparing BN254/BLS12-381 precompile retirement
21
), QorHub v2 **forbids BN254-wrapped SNARKs**—including standard Groth16 wrappers and BN254 Noir UltraHonk (despite UltraHonk's compact 14,592 B proof and optimized 25.1 KB Wasm verifier
131
)—for long-lived PQ compliance attestations. Instead, Tier 2 standardizes exclusively on **transparent, pure hash-based STARK / zkVM proofs**, such as RISC Zero R0VM STARKs routed through the Recursion Prover (98–99+ bits soundness, eliminating execution-length leakage
132
) or SP1 Hypercube/Plonky3 once audited zero-knowledge blinding is added (noting that base SP1 STARKs without ZK blinding provide succinct validity rather than zero knowledge
133
). Because hash-based STARK proofs currently span hundreds of kilobytes to \~3.1 MiB and take seconds to generate (e.g., \~17–21 s and \~3.11–3.17 MB in Logos Research SP1 benchmarks
133
), Tier 2 attaches asynchronously to archival audit bundles rather than blocking synchronous PR or MCP gates.

### **6.3 Cross-Ecosystem Unification: QorTrio Physical Telemetry, IoTeX Trio, and C2PA**

Because qor-verify-core v2 verifies pure canonical digests and typed envelopes, QorHub's physical-world capture stack—**QorCap**, **QorTime**, and **QorStream**—alongside IoTeX's **Trio** physical-operations stack (Trio-Retina, Trio-Lumen, Trio-Spark) upgrades on the exact same verification kernel
26
. QorCap's synchronized 60 FPS fMP4 video chain (manifest.jsonl) and 1 kHz listen-only DualSense HID timeline (inputs.jsonl) compile cleanly into QorHub v2 **RFC 6962 Merkle Session Seals**, lifting Match \#220105's 878 video segments and 640 HID chunks past the legacy 16-entry / 64 KiB cap
28
. QorTime's hash\_stamp.v1.json evolves to dual-signed RFC 10073 Hybrid stamps optionally anchored into Rail A (C2SP) or Rail B (IoTeX QorAnchorRegistry) while preserving \<1 KB zero-video-egress privacy
27
. QorStream's scrubbed .qormoment.tar clips can optionally emit a **C2PA BMFF (**c2pa.hash.bmff.v2/v3**)** sidecar manifest for media-platform compatibility
136
while retaining QorTime's transparent disclosure of limits: re-encoding strips embedded C2PA manifests (with soft bindings remaining probabilistic leads rather than proof
139
), and downstream capture hashing cannot detect upstream pre-capture hardware injection adapters such as Titan Two, Cronus Zen, or XIM Matrix computer-vision aimbots
27
.

## **7\. Comprehensive Threat-Model Matrix and Residual Honest Limits**

Table 7 maps fourteen primary adversarial vectors verified in 2025–2026 cryptographic and agent-security literature directly to QorHub v2's deterministic controls and remaining honest limits.

| \# | Threat / Attack Vector | Target Layer | Failure Mode Without Mitigation | QorHub v2 Deterministic Control | Residual Risk & Honest Limit |
| :---- | :---- | :---- | :---- | :---- | :---- |
| **T1** | **Quantum / AI-Assisted ECC Break (CRQC / ECDLP)** 20 | L1, L3 | Forged historical logs, hijacked keys, spoofed anchor finality. | RFC 10073 Hybrid ML-DSA-65 \+ Ed25519 active seals; SLH-DSA-SHA2-192s roots; IoTeX IIP-66 pure-hash finality; C2SP 0x06 ML-DSA-44 witnesses 16 . | ML-DSA lattice math is younger than hash math; mitigated by Law II (SLH-DSA root layer) & Law III (hybrid AND-verification) 19 . |
| **T2** | **Log Tip-Truncation / Rollback Attack** 26 | L1, L2, L3 | Stripping reviewer changes\_requested (seq: 2) leaves a 100% valid prefix 35 . | Epoch-batched TPM 2.0 NV monotonic counters (L2) \+ strictly monotonic highWaterEpoch on QorAnchor Rail A/B (L3) 91 . | Unanchored offline files return CRYPTOGRAPHIC\_CHAIN\_VALID\_UNANCHORED, never VERIFIED\_ANCHORED\_PQ 26 . |
| **T3** | **Ed25519 Malleability & Weak-Key Forge** 31 | L1 | Small-order A/R or non-canonical points validate in one library and fail in another. | Compiled Rust verify\_strict() \+ canonical re-encoding rejecting all 14 torsion encodings; RFC 10073 deduplication over payload digest, not sig 32 . | External legacy verifiers outside qor-verify-core must pass the shared 150+ negative vector suite. |
| **T4** | **Cross-Language JCS & Float Desync** 35 | L1 | Astral vs. BMP UTF-16 sort inversion or JS float64 timestamp drift (\-21 ns) breaks interop 35 . | DSSE PAE verifies raw bytes pre-parse; Qor-JCS-v2 forbids floats, enforces ±(2^53 \- 1\) / string 64-bit ints, strict UTF-16 sort, no dup keys/lone surrogates 38 . | Third-party producers using naive json.dumps(sort\_keys=True) will fail closed at ingestion 37 . |
| **T5** | **Agent Self-Forgery & Key Exfiltration (SLSA L1)** 38 | L2 | Prompt-injected agent reads signing key or fabricates witness records. | Separate OS UID / LPAC AppContainer / TEE boundary; signing key never mounted in sandbox; qor-witnessd measures exit state independently 38 . | Host OS kernel or hypervisor compromise breaks local OS isolation (mitigated by hardware TEEs: TDX/SEV-SNP/Nitro) 125 . |
| **T6** | **Linux Unix Socket PID-Reuse TOCTOU** 39 | L2 | Malicious client connects, sends spoofed request, exits; kernel recycles PID to trusted binary. | 0700 filesystem socket (no abstract namespace) \+ mandatory SO\_PEERPIDFD kernel handle validation; fail closed on ENOPROTOOPT / EMFILE 39 . | Requires Linux kernel supporting SO\_PEERPIDFD; older hosts must downgrade grade explicitly or refuse startup 39 . |
| **T7** | **Windows Named-Pipe** DuplicateHandle **& NTFS Rename Bypass** 146 | L2 | Attacker duplicates pipe handle to rogue exe or swaps directory with signed decoy 146 . | LPAC AppContainer \+ narrow DACL (logon SID \+ package SID \+ PIPE\_REJECT\_REMOTE\_CLIENTS) \+ per-operation nonce-bound authorization token 146 . | Deliberate malicious relay by an already-authorized broker endpoint remains outside what single-host IPC can enforce 146 . |
| **T8** | **TPM 2.0 NV Wear-Out DoS & Windows TBS Block** 22 | L2 | Per-command NV writes burn out TPM (\~0.5 yr at 100k cycles) or hit TPM\_RC\_NV\_RATE; Windows 11 returns TPM\_E\_COMMAND\_BLOCKED. | Epoch-batched NV increments (3–7/day \-\> 39.1–91.3 yr modeled life 35 ); CNG TPM key \+ online anchor fallback on unmanaged Windows 11 with explicit grade 22 . | Power loss between disk write and NV increment requires 1-step recovery check (epoch or epoch \+ 1) 143 . |
| **T9** | **MCP Tool Poisoning, Rug Pulls & Token Passthrough** 11 | L2 | 72.8% attack success rate in MCPTox; server mutates tool description post-approval or steals OAuth tokens 11 . | qor-mcp-proxy pins canonical SHA-256 of full tools/list; enforces MCP 2026-07-28 OAuth 2.1 \+ PKCE \+ RFC 8707 audience binding; CaMeL taint sink denial 11 . | Text-to-text social engineering of human reviewers without unauthorized data flows remains outside what CaMeL covers 86 . |
| **T10** | **Transparency Log Split-View Equivocation** 83 | L3 | Single malicious SCITT or transparency log shows conflicting branches to different victims 103 . | C2SP M-of-N witness cosignatures (tlog-policy quorum) \+ Rail B IoTeX IIP-66 pure-hash L1 finality \+ KERI watcher gossip 19 . | Relying on a single unwitnessed SCITT log requires continuous consistency-proof monitoring 83 . |
| **T11** | **Compromised Hot Key Takeover** 151 | L1, L3 | Attacker uses stolen active key to sign rogue rotation and seize agent identity. | qorhub.kel.v2 KERI pre-rotation hash commitments (next\_key\_digests) to offline SLH-DSA recovery keys \+ duplicity proofs 66 . | Requires offline pre-rotated recovery keys to stay uncompromised prior to first use 154 . |
| **T12** | **x402 Autonomous Spend Drain / Quote Replay** 14 | L2, L3 | Prompt injection or parallel sub-agents drain USDC wallet via irreversible exact payments 14 . | qor-mcp-proxy atomic concurrent spend lock \+ human PQ mandate ceilings \+ URL-bound quote check \+ taint sink block \+ isolated MBA signer 14 . | Irreversible on-chain transfers still require tight mandate caps; seller non-delivery requires zkTLS/escrow dispute 90 . |
| **T13** | **A2A Sybil Self-Approval & Swarm Taint Laundering** 9 | L4 | Builder generates second key to self-review, or bounces prompt injection through uninstrumented peer agent. | QorLounge SoD enforces distinct hardware/ioID controller roots across BUILDER/REVIEWER/WITNESS; uninstrumented A2A peers auto-quarantined to UNTRUSTED\_EXTERNAL 9 . | Colluding distinct human operators or compromised shared inference hardware (monitor collusion 144 ) require organizational separation. |
| **T14** | **Broken BN254 ZK Curve Forgery** 24 | L1, L3 | Pairing-based BN254 SNARKs (\~78-bit estimate as of Dec 2026\) forged classically or quantumly 24 . | Ban BN254/BLS12-381 for long-lived PQ proofs; use RFC 9901 SD-JWT (hash-only) for Tier 1 and pure hash-based STARKs for Tier 2 24 . | Hash-based STARK proofs remain large (\~0.3–3.1 MiB) and async; zkVMs require explicit ZK-blinding/recursion audits 132 . |

*Table 7: End-to-end threat-model matrix mapping 14 concrete attack vectors across all four layers of the QorHub v2 standard.*
**Normative Honest Limits Statement:** Even a VERIFIED\_ANCHORED\_PQ verdict certifies strictly bounded, mathematically checkable claims
26
. QorHub v2 **DOES NOT** and **CANNOT** prove that an AI model's reasoning was wise, safe, or bug-free (draft-noa-scitt-ai-agent-receipt
83
); that an external HTTPS server returned truthful facts (zkTLS authenticates the TLS transcript, not source veracity
25
); that physical hardware capture streams were free of upstream pre-capture adapters prior to USB/HDMI ingestion
27
; that a human holding an approved PQ signing key was not socially engineered via text-to-text persuasion
86
; or that independent zkTLS notaries or cloud silicon vendors did not secretly collude
90
. Every QorHub UI and JSON verdict report MUST surface applicable limits directly alongside the verification badge
40
.

## **8\. Phased Engineering Execution Roadmap, Repository Topology, and Acceptance Gates**

Delivering QorHub v2 demands conformance-driven phasing calibrated to external 2027 ecosystem gates—specifically closing legacy QorHub PR \#73/\#75
26
, aligning Rail B Mainnet activation with IoTeX's March 31, 2027 PQAI target
20
, tracking IETF SCRAPI RFC finalization
95
, and submitting QorLounge into a2aproject extension governance
55
.

### **8.1 Workspace Crate Topology and Build Architecture**

Consolidating QorHub v2 into one Cargo workspace with thin language projections is designed for zero verification drift across platforms. crates/qor-verify-core (\#\!\[no\_std\], optional alloc) owns every normative verification routine: Qor-JCS-v2 strict parsing, AlgorithmId dispatch (ed25519-dalek strict \+ canonical point validation, ml-dsa \>= 0.1.3, slh-dsa \>= 0.2.0, RFC 10073 composite), DSSE PAE, streaming RFC 6962 Merkle verification, qorhub.kel.v2 pre-rotation and duplicity detection, C2SP signed-note/tlog-checkpoint/tlog-policy, RFC 9942/9995 COSE receipt and hash-envelope validation, RFC 9901 SD-JWT verification, and the graded verdict state machine. Four zero-logic binding crates—crates/qor-verify-wasm (SRI-pinned streaming browser Wasm with 512 KiB stack), crates/qor-verify-py (PyO3 differential-tested against reference Python
26
), crates/qor-verify-c (panic-contained C99 ABI for UE5/native hosts
26
), and crates/qor-verify-rv64im (no\_alloc \<= 40 KiB micro-verifier for IoTeX BunkerNet 0x67000C
19
)—project that single kernel outward.
Above Layer 1, crates/qor-witnessd and crates/qor-mcp-proxy implement cross-platform OS confinement (Linux bwrap/Landlock ABI 6–7/seccomp/SO\_PEERPIDFD/fanotify; Windows LPAC AppContainer/Job Objects/narrow DACL \+ per-op nonce), epoch-batched TPM 2.0 \+ Windows CNG \+ IETF EAT (TDX/SEV-SNP/Nitro) attestation, Biscuit/UCAN/CaMeL mandate enforcement, MCP 2026-07-28 tool pinning and taint provenance, x402 v2 atomic spend gating, and opt-in TLSNotary Beta 1 web proofs (with \#\[cfg(tlsn\_insecure)\] compile\_error\!). crates/qor-anchor and contracts/iotex/ house the pluggable Rail A clients (Rekor v2, SCRAPI SCITT, RFC 3161, OpenTimestamps) and Rail B contracts (QorAnchorRegistry.sol, QorPqMbaAccount.sol, IIP-65 Asset Shelter bond adapter, and IIP-66 SLH-DSA epoch finality light verifier). Finally, crates/qor-lounge-a2a and actions/verify-action/ deliver the A2A v1.0 governance extension middleware and statically compiled GitHub Action PR gate emitting SLSA VSAs.

### **8.2 Conformance Verification Suite and Go/No-Go Release Discipline**

Extending QorHub's existing 34-vector frozen conformance suite
26
and high-assurance Rust cryptographic CI discipline
156
, every phase transition requires clearing five automated go/no-go release gates:

1. **Multi-Backend Differential Parity:** Run 150+ positive and adversarial conformance vectors across native Rust (x86\_64/aarch64), wasm32-unknown-unknown, PyO3 versus independent Python stdlib reference code, C99 FFI, and riscv64im (no\_alloc), failing CI on any single-bit digest or verdict divergence
2. 26
3. .
4. **Authoritative Standards & Adversarial Cryptographic Vectors:** Include official NIST ACVP FIPS 204/205 vectors
5. 1
6. , IETF RFC 10073 composite test vectors
7. 56
8. , all 14 Edwards25519 small-order and non-canonical point rejection vectors
9. 32
10. , RFC 8785 astral-versus-BMP UTF-16 sorting and float/lone-surrogate rejection vectors
11. 35
12. , Certificate Transparency RFC 6962 / C2SP v1.1.0 / RFC 9942 COSE Receipt vectors
13. 16
14. , and KERI duplicity fork vectors
15. 157
16. .
17. **OS Sandbox Escape & AgentDojo Policy Eval Harness:** Execute paired native-control versus confined-child suites on Linux (6.12+/6.15+ CI runners) and Windows (Server 2025 / Windows 11\) confirming every forbidden action succeeds outside the sandbox and fails deterministically inside QorWitness—covering workspace escape, secret-file read, fork/memory bombs, PID-reuse socket spoofing, DuplicateHandle pipe relay, NTFS directory rename, MCP tool rug-pulls, and CaMeL's 949-attack AgentDojo sink-protection baseline
18. 39
19. .
20. **Memory-Safety, Zeroization & Fuzzing Gates:** Enforce continuous cargo-fuzz targets across Qor-JCS-v2, DSSE PAE, CBOR/COSE, C2SP notes, and A2A metadata parsers (zero panics on arbitrary bytes), Miri \+ ASAN/LSAN checks, Wasm linear-memory zeroization scans confirming zero residual secret bytes
21. 156
22. , and cargo-audit blocking cryptographic regressions such as RUSTSEC-2025-0144 or RUSTSEC-2026-0285
23. 56
24. .
25. **Independent Clean-Room Verifier Audit (v2.0 Standard Freeze):** Prior to freezing the **QorHub Standard v2.0** specification, a second clean-room implementation (in Go or TypeScript) authored solely from the written wire specifications MUST achieve 100% byte-for-byte verdict parity across all 150+ conformance vectors—ensuring enduring trust rests permanently in open mathematics and frozen bytes rather than any single runtime or vendor
26. 26
27. .

#### **Works cited**

1. FIPS 203 and 205 Implementation: C and Rust Library Maturity, [https\://quantumsecuritydefence.com/insights/fips-203-205-implementation-c-rust-libraries/](https://quantumsecuritydefence.com/insights/fips-203-205-implementation-c-rust-libraries/)
2. Stateless Hash-Based Digital Signature Standard, [https\://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf)
3. Supply Chain Integrity, Transparency, and Trust (scitt), [https\://datatracker.ietf.org/wg/scitt/](https://datatracker.ietf.org/wg/scitt/)
4. CBOR Object Signing and Encryption (cose) \- IETF Datatracker, [https\://datatracker.ietf.org/group/cose/](https://datatracker.ietf.org/group/cose/)
5. Evidence register: every source, with status and date checked, [https\://www\.cyberseq.biz/evidence](https://www.cyberseq.biz/evidence)
6. RFCs published in 2026 \- rfc.dk, [https\://rfc.dk/browse/2026/](https://rfc.dk/browse/2026/)
7. RFC 9901 \- Selective Disclosure for JSON Web Tokens, [https\://datatracker.ietf.org/doc/rfc9901/](https://datatracker.ietf.org/doc/rfc9901/)
8. RFCs about COSE \| RFC Editor, [https\://www\.rfc-editor.org/subjects/cose/](https://www.rfc-editor.org/subjects/cose/)
9. Agent Identity and Task-Based Access Control: How A2A and, [https\://blogs.agntcy.org/technical/identity/2026/08/25/agent-identity-tbac-a2a-task-authorization.html](https://blogs.agntcy.org/technical/identity/2026/08/25/agent-identity-tbac-a2a-task-authorization.html)
10. [https\://raw.githubusercontent.com/a2aproject/A2A/v1.0.1/docs/specification.md](https://raw.githubusercontent.com/a2aproject/A2A/v1.0.1/docs/specification.md)
11. MCP Security Best Practices Checklist \- NeuralTrust, [https\://neuraltrust.ai/blog/mcp-security-best-practices](https://neuraltrust.ai/blog/mcp-security-best-practices)
12. MCP Server Security: Risks, Best Practices & 2026 Checklist, [https\://testdino.com/blog/mcp-server-security](https://testdino.com/blog/mcp-server-security)
13. What is x402? HTTP 402 payments for AI agents \- MetaMask, [https\://metamask.com/news/what-is-x402](https://metamask.com/news/what-is-x402)
14. x402: Payments by HTTP Request, and the Spend State Behind Them, [https\://tacnode.io/post/x402](https://tacnode.io/post/x402)
15. Transparency Log Cosignatures \- C2SP, [https\://c2sp.org/tlog-cosignature](https://c2sp.org/tlog-cosignature)
16. Transparency Log Cosignatures \- C2SP, [https\://c2sp.org/tlog-cosignature@v1.1.0-rc.1](https://c2sp.org/tlog-cosignature@v1.1.0-rc.1)
17. Transparency Log Cosignatures \- C2SP, [https\://c2sp.org/tlog-cosignature@v1.0.0-rc.1](https://c2sp.org/tlog-cosignature@v1.0.0-rc.1)
18. IoTeX Merges Five Post-Quantum Security Proposals, Targets, [https\://www\.tradingview.com/news/binance\_news:84cde0006094b:0-iotex-merges-five-post-quantum-security-proposals-targets-mainnet-deployment-by-march-2027/](https://www.tradingview.com/news/binance_news:84cde0006094b:0-iotex-merges-five-post-quantum-security-proposals-targets-mainnet-deployment-by-march-2027/)
19. IoTeX L1: A Self-Evolving Chain for the Post-Quantum, Post-AI Era, [https\://iotex.io/blog/making-iotex-quantum-safe-layer-1-roadmap/](https://iotex.io/blog/making-iotex-quantum-safe-layer-1-roadmap/)
20. IoTeX Merges Five Post-Quantum Security Proposals, Aiming for, [https\://www\.kucoin.com/news/flash/iotex-merges-five-post-quantum-security-proposals-aiming-for-mainnet-deployment-by-march-2027](https://www.kucoin.com/news/flash/iotex-merges-five-post-quantum-security-proposals-aiming-for-mainnet-deployment-by-march-2027)
21. IoTeX – Quantum Readiness \- KryptoMagazin Terminal, [https\://terminal.kryptomagazin.cz/en/quantum-readiness/iotex](https://terminal.kryptomagazin.cz/en/quantum-readiness/iotex)
22. Supported TPM 2.0 NV counter provisioning and attestation on, [https\://learn.microsoft.com/en-au/answers/questions/6083797/supported-tpm-2-0-nv-counter-provisioning-and-atte](https://learn.microsoft.com/en-au/answers/questions/6083797/supported-tpm-2-0-nv-counter-provisioning-and-atte)
23. Supported application TPM NV counter lifecycle after, [https\://learn.microsoft.com/en-us/answers/questions/6093269/supported-application-tpm-nv-counter-lifecycle-aft](https://learn.microsoft.com/en-us/answers/questions/6093269/supported-application-tpm-nv-counter-lifecycle-aft)
24. Zero-Knowledge Proofs: SNARKs, STARKs, BN254 and Limits, [https\://www\.insidedeeptech.com/zero-knowledge-proofs-snarks-starks-bn254-verifiable-ai-full-guide/](https://www.insidedeeptech.com/zero-knowledge-proofs-snarks-starks-bn254-verifiable-ai-full-guide/)
25. zkTLS for AI Agents: Production Guide 2026 \- Wavect, [https\://wavect.io/blog/zktls-ai-agents/](https://wavect.io/blog/zktls-ai-agents/)
26. QorHub, uploaded:QorHub
27. QorTime — Game-Agnostic Fair-Proof Records, Capture & Browser, [https\://qortime.com/](https://qortime.com/)
28. [https\://conwan30.github.io/qorcap/](https://conwan30.github.io/qorcap/)
29. [https\://qorhub.apps.grok.bot/](https://qorhub.apps.grok.bot/)
30. PQC Key and Signature Sizes: ML-KEM, ML-DSA, SLH-DSA, Falcon, [https\://guptadeepak.com/post-quantum-key-and-signature-sizes/](https://guptadeepak.com/post-quantum-key-and-signature-sizes/)
31. VerifyingKey in ed25519\_dalek \- Rust \- Docs.rs, [https\://docs.rs/ed25519-dalek/latest/ed25519\_dalek/struct.VerifyingKey.html](https://docs.rs/ed25519-dalek/latest/ed25519_dalek/struct.VerifyingKey.html)
32. Relaxing Transaction Signature Verification \- SIMD Mirror, [https\://simd.mixy.one/simd/0376-verify-strict/](https://simd.mixy.one/simd/0376-verify-strict/)
33. 【密码学百科】数字签名：ECDSA、EdDSA 与Schnorr 签名, [https\://quant67.com/post/cryptography/18-ecdsa-eddsa/ecdsa-eddsa.html](https://quant67.com/post/cryptography/18-ecdsa-eddsa/ecdsa-eddsa.html)
34. Divergences of Ed25519 in Web Crypto and beyond \- CFRG, [https\://datatracker.ietf.org/meeting/121/materials/slides-121-cfrg-divergences-of-ed25519-in-web-crypto-and-beyond-00](https://datatracker.ietf.org/meeting/121/materials/slides-121-cfrg-divergences-of-ed25519-in-web-crypto-and-beyond-00)
35. unknown\_url
36. [https\://qorhub.apps.grok.bot/how-it-works](https://qorhub.apps.grok.bot/how-it-works)
37. fix(knobs): canonical\_hash says it is the RFC 8785 JCS profile but, [https\://github.com/Traigent/Traigent/issues/3261](https://github.com/Traigent/Traigent/issues/3261)
38. in-toto and SLSA for AI agents: what build provenance teaches us, [https\://traceseal.io/blog/in-toto-slsa-provenance-ai-agents/](https://traceseal.io/blog/in-toto-slsa-provenance-ai-agents/)
39. Unix Domain Socket Access Control for Local AI Agent Supervisors, [https\://zylos.ai/research/2026-12-12-unix-domain-socket-access-control-agent-supervisors/](https://zylos.ai/research/2026-12-12-unix-domain-socket-access-control-agent-supervisors/)
40. Match record pack — QorTime, [https\://qortime.com/record-pack/](https://qortime.com/record-pack/)
41. Where Does IoTeX L1 Use Cryptography? A Post-Quantum Map, [https\://iotex.io/blog/iotex-full-stack-post-quantum-inventory/](https://iotex.io/blog/iotex-full-stack-post-quantum-inventory/)
42. Citing Signed Evaluation Receipts from Existing Envelopes \- IETF, [https\://www\.ietf.org/archive/id/draft-gruszka-evaluation-receipt-mappings-00.html](https://www.ietf.org/archive/id/draft-gruszka-evaluation-receipt-mappings-00.html)
43. How Sandlock Works, [https\://sandlock.io/how-it-works.html](https://sandlock.io/how-it-works.html)
44. Module appcontainer \- io\_harness::sandbox \- Docs.rs, [https\://docs.rs/io-harness/latest/io\_harness/sandbox/appcontainer/index.html](https://docs.rs/io-harness/latest/io_harness/sandbox/appcontainer/index.html)
45. [https\://www\.testifysec.com/docs/cilock/attestors/product/](https://www.testifysec.com/docs/cilock/attestors/product/)
46. TRACE v0.1 (superseded), [https\://trace.agentrust-io.com/spec/trace-v0.1/](https://trace.agentrust-io.com/spec/trace-v0.1/)
47. Defeating Prompt Injections by Design \- IEEE Computer Society, [https\://www\.computer.org/csdl/proceedings-article/satml/2026/785900a587/2jZks3ksGT6](https://www.computer.org/csdl/proceedings-article/satml/2026/785900a587/2jZks3ksGT6)
48. One Verifier, Three Logs · C2SP and the Transparency Log Family, [https\://ainumbers.co/chaingraph/c2sp-one-verifier-explainer.html](https://ainumbers.co/chaingraph/c2sp-one-verifier-explainer.html)
49. An Architecture for Trustworthy and Transparent Digital Supply Chains, [https\://rfcinfo.com/fr/rfc-9943/](https://rfcinfo.com/fr/rfc-9943/)
50. rekor-tiles/CLIENTS.md at main \- GitHub, [https\://github.com/sigstore/rekor-tiles/blob/main/CLIENTS.md](https://github.com/sigstore/rekor-tiles/blob/main/CLIENTS.md)
51. CBOR Object Signing and Encryption (COSE), [https\://www\.iana.org/assignments/cose](https://www.iana.org/assignments/cose)
52. RFC 3161 vs OpenTimestamps: What Each Timestamp Proves, [https\://zatona.dev/blog/rfc-3161-vs-opentimestamps](https://zatona.dev/blog/rfc-3161-vs-opentimestamps)
53. A receipt is a SCITT Signed Statement. \- Lyntway, [https\://lyntway.com/docs/scitt](https://lyntway.com/docs/scitt)
54. What's New in v1.0 \- A2A Protocol, [https\://a2a-protocol.org/latest/whats-new-v1/](https://a2a-protocol.org/latest/whats-new-v1/)
55. A2A Extensions List \- A2A Protocol, [https\://a2a-protocol.org/latest/topics/extensions-list/](https://a2a-protocol.org/latest/topics/extensions-list/)
56. README.md \- XenLook-Inc/xenseal · GitHub, [https\://github.com/XenLook-Inc/xenseal/blob/main/README.md](https://github.com/XenLook-Inc/xenseal/blob/main/README.md)
57. SLH-DSA (FIPS 205): the hash-based signature standard, explained, [https\://skopx.com/post-quantum/slh-dsa](https://skopx.com/post-quantum/slh-dsa)
58. draft-miller-sshm-mldsa65-ed25519-composite-sigs-00, [https\://datatracker.ietf.org/doc/html/draft-miller-sshm-mldsa65-ed25519-composite-sigs](https://datatracker.ietf.org/doc/html/draft-miller-sshm-mldsa65-ed25519-composite-sigs)
59. RFC 9964: ML-DSA for JSON Object Signing and Encryption (JOSE, [https\://www\.rfc-editor.org/info/rfc9964/](https://www.rfc-editor.org/info/rfc9964/)
60. Can digital certificates be used safely in the era of quantum ... \- note, [https\://note.com/vesslabs/n/nabee526f2552?hl=en](https://note.com/vesslabs/n/nabee526f2552?hl=en)
61. ML-DSA for JOSE and COSE \- IETF Datatracker, [https\://datatracker.ietf.org/doc/html/draft-ietf-cose-dilithium-10](https://datatracker.ietf.org/doc/html/draft-ietf-cose-dilithium-10)
62. AgentCiv/docs/POST\_QUANTUM\_AUTH\_AND\_TTL\_DESIGN.md at, [https\://github.com/blisspixel/AgentCiv/blob/main/docs/POST\_QUANTUM\_AUTH\_AND\_TTL\_DESIGN.md](https://github.com/blisspixel/AgentCiv/blob/main/docs/POST_QUANTUM_AUTH_AND_TTL_DESIGN.md)
63. Two Signatures, One Certificate: Composite ML-DSA Is Here \- wolfSSL, [https\://www\.wolfssl.com/two-signatures-one-certificate-composite-ml-dsa-is-here/](https://www.wolfssl.com/two-signatures-one-certificate-composite-ml-dsa-is-here/)
64. SLH-DSA (FIPS 205, SPHINCS+): Hash-Based Signatures, [https\://brandefense.io/pqc/standards/fips-205-slh-dsa/](https://brandefense.io/pqc/standards/fips-205-slh-dsa/)
65. FIPS 205 (SLH-DSA) Explained: Parameter Sets and 2027 Use, [https\://quantumsecuritydefence.com/insights/fips-205-slh-dsa/](https://quantumsecuritydefence.com/insights/fips-205-slh-dsa/)
66. KID0005 \- Next Key Commitment (Pre-Rotation) \- Commentary \| keri, [https\://identity.foundation/keri/kids/kid0005Comment.html](https://identity.foundation/keri/kids/kid0005Comment.html)
67. make everything intensely \- Planet Igalia, [https\://blogs.igalia.com/jfernandez/](https://blogs.igalia.com/jfernandez/)
68. List of unsafe ed25519 signature libs \- Kitploit, [https\://kitploit.com/en/tools/github/mystenlabs/ed25519-unsafe-libs](https://kitploit.com/en/tools/github/mystenlabs/ed25519-unsafe-libs)
69. draft-moore-scitt-ciris-ceg-03 \- Signed Attestation Rows of the CIRIS, [https\://datatracker.ietf.org/doc/draft-moore-scitt-ciris-ceg/03/](https://datatracker.ietf.org/doc/draft-moore-scitt-ciris-ceg/03/)
70. RFC 10073: Composite Module-Lattice-Based Digital Signature, [https\://ftp.fau.de/ripe.net/rfc/rfc10073.pdf](https://ftp.fau.de/ripe.net/rfc/rfc10073.pdf)
71. CIRISConstitution/constitution/part\_2\_the\_grammar.md at main, [https\://github.com/CIRISAI/CIRISConstitution/blob/main/constitution/part\_2\_the\_grammar.md](https://github.com/CIRISAI/CIRISConstitution/blob/main/constitution/part_2_the_grammar.md)
72. draft-ietf-lamps-pq-composite-sigs-08, [https\://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-08](https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-08)
73. draft-ietf-lamps-pq-composite-sigs-03, [https\://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-03](https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-sigs-03)
74. PQ/T Hybrid Composite Signatures for JOSE and COSE \- IETF, [https\://www\.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-00.html](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-00.html)
75. ml-dsa: Lower stack usage for verification on embedded targets \#1498, [https\://github.com/RustCrypto/signatures/issues/1498](https://github.com/RustCrypto/signatures/issues/1498)
76. Benchmarking NIST-Standardised ML-KEM and ML-DSA on ARM, [https\://arxiv.org/html/2603.19340v1](https://arxiv.org/html/2603.19340v1)
77. slh-dsa \- crates.io: Rust Package Registry, [https\://crates.io/crates/slh-dsa](https://crates.io/crates/slh-dsa)
78. Making SLH-DSA 10x-100x Faster \- Conduition, [https\://conduition.io/code/fast-slh-dsa/](https://conduition.io/code/fast-slh-dsa/)
79. Cryptography \- Lib.rs, [https\://lib.rs/cryptography](https://lib.rs/cryptography)
80. nervosys/HyperMachine: Agentic hypervisors for the 21st century, [https\://github.com/nervosys/HyperMachine](https://github.com/nervosys/HyperMachine)
81. Post-Quantum Cryptography for Resource-Constrained IoT and, [https\://www\.researchgate.net/publication/402492014\_Post-Quantum\_Cryptography\_for\_Resource-Constrained\_IoT\_and\_Edge\_Devices\_A\_No-Std\_Rust\_Implementation\_Framework](https://www.researchgate.net/publication/402492014_Post-Quantum_Cryptography_for_Resource-Constrained_IoT_and_Edge_Devices_A_No-Std_Rust_Implementation_Framework)
82. pic-standard/docs/canonicalization.md at main \- GitHub, [https\://github.com/pic-standard/pic-standard/blob/main/docs/canonicalization.md](https://github.com/pic-standard/pic-standard/blob/main/docs/canonicalization.md)
83. [https\://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/](https://datatracker.ietf.org/doc/draft-noa-scitt-ai-agent-receipt/)
84. RFC 8785: JSON Canonicalization Scheme (JCS), [https\://www\.rfc-editor.org/info/rfc8785/](https://www.rfc-editor.org/info/rfc8785/)
85. RFC 8785: JSON Canonicalisation Scheme \#2612 \- GitHub, [https\://github.com/nlohmann/json/discussions/2612](https://github.com/nlohmann/json/discussions/2612)
86. Defeating Prompt Injections by Design \| alphaXiv, [https\://www\.alphaxiv.org/abs/2503.18813](https://www.alphaxiv.org/abs/2503.18813)
87. Beta.1 performance and next steps \- TLSNotary, [https\://tlsnotary.org/blog/beta1-performance-next-steps/](https://tlsnotary.org/blog/beta1-performance-next-steps/)
88. Technical Overview \| zkPass, [https\://docs.zkpass.org/overview/technical-overview](https://docs.zkpass.org/overview/technical-overview)
89. Releases · tlsnotary/tlsn \- GitHub, [https\://github.com/tlsnotary/tlsn/releases](https://github.com/tlsnotary/tlsn/releases)
90. The HTTPS Receipt: zkTLS, Web Proofs, and \- What AI Agents Can, [https\://www\.blokz.dev/articles/the-https-receipt-zktls-web-proofs-and-what-ai-agents-can-finally-prove/](https://www.blokz.dev/articles/the-https-receipt-zktls-web-proofs-and-what-ai-agents-can-finally-prove/)
91. Post-Quantum Verifiable Receipts for Agentic Commerce: A SCITT, [https\://www\.ietf.org/archive/id/draft-romo-scitt-agentic-commerce-receipts-00.html](https://www.ietf.org/archive/id/draft-romo-scitt-agentic-commerce-receipts-00.html)
92. C2SP/tlog-policy.md at main \- GitHub, [https\://github.com/C2SP/C2SP/blob/main/tlog-policy.md](https://github.com/C2SP/C2SP/blob/main/tlog-policy.md)
93. draft-ietf-scitt-scrapi-11 \- Supply Chain Integrity, Transparency, and, [https\://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/](https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/)
94. Relationship to SCITT (RFC 9943\) \- Aqta-ai/attestation-spec \- GitHub, [https\://github.com/Aqta-ai/attestation-spec/blob/main/RELATIONSHIP-TO-SCITT.md](https://github.com/Aqta-ai/attestation-spec/blob/main/RELATIONSHIP-TO-SCITT.md)
95. SCITT · AI Source of Truth, [https\://aisourceoftruth.com/scitt](https://aisourceoftruth.com/scitt)
96. CBOR Object Signing and Encryption (COSE) Hash Envelope, [https\://www\.rfc-editor.org/info/rfc9995/](https://www.rfc-editor.org/info/rfc9995/)
97. cose/docs/post-quantum.md at main · ldclabs/cose \- GitHub, [https\://github.com/ldclabs/cose/blob/main/docs/post-quantum.md](https://github.com/ldclabs/cose/blob/main/docs/post-quantum.md)
98. COSE Hash Envelope \- IETF Datatracker, [https\://datatracker.ietf.org/meeting/122/materials/slides-122-cose-cose-hash-envelope-00](https://datatracker.ietf.org/meeting/122/materials/slides-122-cose-cose-hash-envelope-00)
99. Requirements and Test Cases for Identifying SCITT Signed, [https\://datatracker.ietf.org/doc/draft-gruszka-scitt-statement-identification/06/](https://datatracker.ietf.org/doc/draft-gruszka-scitt-statement-identification/06/)
100. protocol/adr/adr-0072-mmr-profile-01-adoption.md at main · forestrie, [https\://github.com/forestrie/protocol/blob/main/adr/adr-0072-mmr-profile-01-adoption.md](https://github.com/forestrie/protocol/blob/main/adr/adr-0072-mmr-profile-01-adoption.md)
101. draft-laurie-scitt-tmif-profile-00 \- IETF Datatracker, [https\://datatracker.ietf.org/doc/draft-laurie-scitt-tmif-profile/00/](https://datatracker.ietf.org/doc/draft-laurie-scitt-tmif-profile/00/)
102. Proof format specification \- VerifBox, [https\://verifbox.com/specification](https://verifbox.com/specification)
103. [https\://iotex.io/blog/five-doors-six-months-of-iotex/](https://iotex.io/blog/five-doors-six-months-of-iotex/)
104. GitHub \- iotexproject/iotex-core, [https\://github.com/iotexproject/iotex-core](https://github.com/iotexproject/iotex-core)
105. IoTeX 2025 in Review, [https\://iotex.io/blog/iotex-2025-in-review/](https://iotex.io/blog/iotex-2025-in-review/)
106. Machine-Bound Accounts (MBA) \| ioID On-chain Identities, [https\://docs.iotex.io/ioid/technical-specification/machine-bound-accounts-mba](https://docs.iotex.io/ioid/technical-specification/machine-bound-accounts-mba)
107. IoTeX Merges All Five Post-Quantum AI Security Proposals, Targets, [https\://www\.gate.com/news/detail/iotex-merges-all-five-post-quantum-ai-security-proposals-targets-mainnet-26323341](https://www.gate.com/news/detail/iotex-merges-all-five-post-quantum-ai-security-proposals-targets-mainnet-26323341)
108. ioID Registry \- IoTeX Documentation, [https\://docs.iotex.io/ioid/technical-specification/ioid-registry/](https://docs.iotex.io/ioid/technical-specification/ioid-registry/)
109. ioID: On-Chain Device Identity for Verifiable DePINs \- IoTeX, [https\://iotex.io/blog/ioid-on-chain-device-identity-for-verifiable-depins/](https://iotex.io/blog/ioid-on-chain-device-identity-for-verifiable-depins/)
110. ioID Identifier & DID Document Structure, [https\://docs.iotex.io/ioid/technical-specification/ioid-identifier-and-did-document-structure/](https://docs.iotex.io/ioid/technical-specification/ioid-identifier-and-did-document-structure/)
111. MBA Factory & Implementation \- IoTeX Documentation, [https\://docs.iotex.io/ioid/technical-specification/mba-factory-and-implementation](https://docs.iotex.io/ioid/technical-specification/mba-factory-and-implementation)
112. ERC-6551 Standard: Token Bound Accounts (TBA) \- RareSkills, [https\://rareskills.io/post/erc-6551](https://rareskills.io/post/erc-6551)
113. [https\://github.com/iotexproject/ioID-contracts](https://github.com/iotexproject/ioID-contracts)
114. ERC-6551: Non-fungible Token Bound Accounts, [https\://eips.ethereum.org/EIPS/eip-6551](https://eips.ethereum.org/EIPS/eip-6551)
115. What is x402? \- Speakeasy, [https\://www\.speakeasy.com/resources/x402](https://www.speakeasy.com/resources/x402)
116. x402 Explained: Open Payment Rail for AI Agents \- Adgentek, [https\://adgentek.ai/blog/x402-explained/](https://adgentek.ai/blog/x402-explained/)
117. What Is the x402 Protocol? HTTP 402 Payments for AI Agents, [https\://dodopayments.com/blogs/x402-protocol](https://dodopayments.com/blogs/x402-protocol)
118. x402 Payments Protocol \- Standards \- API Evangelist, [https\://standards.apievangelist.com/store/x402/](https://standards.apievangelist.com/store/x402/)
119. A2A x402 extension: pay-per-call monetisation for AI agents, [https\://www\.agentcard.net/blog/a2a-x402-agentic-commerce](https://www.agentcard.net/blog/a2a-x402-agentic-commerce)
120. @integraledger/lcp-discovery \- npm, [https\://www\.npmjs.com/package/@integraledger/lcp-discovery](https://www.npmjs.com/package/@integraledger/lcp-discovery)
121. R-093 · a2aproject/A2A · Oumua, [https\://oumuatown.com/repos/a2aproject\_\_A2A/](https://oumuatown.com/repos/a2aproject__A2A/)
122. User-Controlled Device Authorization for MLS using did:webvh, [https\://www\.ietf.org/archive/id/draft-atwood-mls-didwebvh-credential-00.html](https://www.ietf.org/archive/id/draft-atwood-mls-didwebvh-credential-00.html)
123. Remote attestation overview \| Confidential VM, [https\://docs.cloud.google.com/confidential-computing/confidential-vm/docs/attestation-overview](https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/attestation-overview)
124. SD-JWT VC Stack: Selective Disclosure Explained \| arinyo.cat, [https\://www\.arinyo.cat/credentials/sd-jwt/](https://www.arinyo.cat/credentials/sd-jwt/)
125. SD-JWT Selective Disclosure: A Deep Dive \| ElevenID LLC, [https\://elevenidllc.com/blog/sd-jwt-selective-disclosure-deep-dive](https://elevenidllc.com/blog/sd-jwt-selective-disclosure-deep-dive)
126. Selective-Disclosure-JWTs-SD-JWT-RFC-9901.md \- GitHub, [https\://github.com/shreejitverma/The-Distinguished-Engineer/blob/main/20-API-Engineering/14-API-Authentication-and-Identity/Selective-Disclosure-JWTs-SD-JWT-RFC-9901.md](https://github.com/shreejitverma/The-Distinguished-Engineer/blob/main/20-API-Engineering/14-API-Authentication-and-Identity/Selective-Disclosure-JWTs-SD-JWT-RFC-9901.md)
127. SD-JWT VC vs. BBS-2023: Why These Aren't Really the Things You, [https\://medium.com/@robert.broeckelmann/sd-jwt-vc-vs-bbs-2023-why-these-arent-really-the-things-you-re-comparing-438397847472](https://medium.com/@robert.broeckelmann/sd-jwt-vc-vs-bbs-2023-why-these-arent-really-the-things-you-re-comparing-438397847472)
128. selective disclosure \- Narrative Goldmine, [https\://narrativegoldmine.com/notes/pages/Selective-Disclosure](https://narrativegoldmine.com/notes/pages/Selective-Disclosure)
129. Making Noir Verification Cheaper on Stellar \- Nethermind, [https\://www\.nethermind.io/blog/making-noir-verification-cheaper-on-stellar](https://www.nethermind.io/blog/making-noir-verification-cheaper-on-stellar)
130. Cryptographic Security Model \| RISC Zero Developer Docs, [https\://dev.risczero.com/api/1.2/security-model](https://dev.risczero.com/api/1.2/security-model)
131. zkVM Testing Report: Evaluating Zero-Knowledge Virtual Machines, [https\://research.logos.co/rlog/zkVM-testing](https://research.logos.co/rlog/zkVM-testing)
132. SP1 Hypercube Security Model \- Succinct Docs, [https\://docs.succinct.xyz/docs/sp1/security/security-model](https://docs.succinct.xyz/docs/sp1/security/security-model)
133. SP1 Hypercube: Proving Ethereum in Real-Time \- Succinct Blog, [https\://blog.succinct.xyz/sp1-hypercube/](https://blog.succinct.xyz/sp1-hypercube/)
134. Content Credentials : C2PA Technical Specification, [https\://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA\_Specification.html](https://spec.c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html)
135. Enabling Live Video Provenance and Authenticity: A C2PA-Based, [https\://www\.researchgate.net/publication/389853225\_Enabling\_Live\_Video\_Provenance\_and\_Authenticity\_A\_C2PA-Based\_System\_with\_TPM-Based\_Security\_for\_Livestreaming\_Platforms](https://www.researchgate.net/publication/389853225_Enabling_Live_Video_Provenance_and_Authenticity_A_C2PA-Based_System_with_TPM-Based_Security_for_Livestreaming_Platforms)
136. @nettrek/c2pa-web-crypto CDN by jsDelivr \- A CDN for npm and, [https\://www\.jsdelivr.com/package/npm/@nettrek/c2pa-web-crypto](https://www.jsdelivr.com/package/npm/@nettrek/c2pa-web-crypto)
137. The C2PA Standard Explained: Spec, Trust List, Limits, [https\://aiinforemover.com/blog/c2pa-standard](https://aiinforemover.com/blog/c2pa-standard)
138. My god is just built different : r/ApexConsole \- Reddit, [https\://www\.reddit.com/r/ApexConsole/comments/1xz95fp/my\_god\_is\_just\_built\_different/](https://www.reddit.com/r/ApexConsole/comments/1xz95fp/my_god_is_just_built_different/)
139. System Requirements for AI Aim Assist \- NobleAIM, [https\://nobleaim.co.uk/requirements/](https://nobleaim.co.uk/requirements/)
140. Cronus Zen vs Titan Two vs XIM Matrix (2026): Which Is Best?, [https\://www\.ruinerlabs.com/cronus-zen-vs-titan-two-vs-xim](https://www.ruinerlabs.com/cronus-zen-vs-titan-two-vs-xim)
141. Sinha, Jia, England, & Lorch (TRUST 2014), TPM 2.0 continuous secure logging paper (CMU), https://www.andrew.cmu.edu/user/liminjia/research/papers/securelogging-trust2014.pdf
142. AI Reliability Incident Register: failures, evidence and controls, [https\://www\.deterministicai.org/incidents/](https://www.deterministicai.org/incidents/)
143. Confidential Computing Explained: Intel TDX vs AMD SEV-SNP 2026, [https\://www\.servnetuk.com/learn/confidential-computing-explained](https://www.servnetuk.com/learn/confidential-computing-explained)
144. Supported Windows IPC boundary for mutual application, [https\://learn.microsoft.com/en-us/answers/questions/6067134/supported-windows-ipc-boundary-for-mutual-applicat](https://learn.microsoft.com/en-us/answers/questions/6067134/supported-windows-ipc-boundary-for-mutual-applicat)
145. From Low Privileged User to SYSTEM by Chaining Four Bugs in an, [https\://medium.com/govtechsingapore/from-low-privileged-user-to-system-by-chaining-four-bugs-in-an-enterprise-software-thats-supposed-7d28a1aad314](https://medium.com/govtechsingapore/from-low-privileged-user-to-system-by-chaining-four-bugs-in-an-enterprise-software-thats-supposed-7d28a1aad314)
146. Named Pipes Under Attack: Securing Windows Interprocess, [https\://www\.bleepingcomputer.com/news/security/named-pipes-under-attack-securing-windows-interprocess-communication/](https://www.bleepingcomputer.com/news/security/named-pipes-under-attack-securing-windows-interprocess-communication/)
147. Trusted Platform Module Library Part 3: Commands TCG Published, [https\://cdn.trustedcomputinggroup.org/production/TPM\_Rev\_2\_0\_Part\_3\_Commands\_01\_38\_f1ed38ee7e.pdf](https://cdn.trustedcomputinggroup.org/production/TPM_Rev_2_0_Part_3_Commands_01_38_f1ed38ee7e.pdf)
148. Prompt Injection & Indirect Attacks: Anatomy and Defenses \| MLQ.ai, [https\://mlq.ai/academy/ai-and-cybersecurity/prompt-injection-and-indirect-attacks/](https://mlq.ai/academy/ai-and-cybersecurity/prompt-injection-and-indirect-attacks/)
149. Duplicity Detection \| Digital Trust Foundry Docs, [https\://docs.digitaltrustfoundry.com/keri-deep-dive/duplicity-detection](https://docs.digitaltrustfoundry.com/keri-deep-dive/duplicity-detection)
150. Microsoft's Signing Transparency Ledger concepts, [https\://learn.microsoft.com/en-us/azure/confidential-ledger/microsoft-signing-transparency-concepts](https://learn.microsoft.com/en-us/azure/confidential-ledger/microsoft-signing-transparency-concepts)
151. [https\://qorhub.apps.grok.bot/agents](https://qorhub.apps.grok.bot/agents)
152. pre-rotation \| KERISSE.org \- GLEIF .well-known Discovery, [https\://weboftrust.github.io/WOT-terms/docs/glossary/pre-rotation](https://weboftrust.github.io/WOT-terms/docs/glossary/pre-rotation)
153. zkTLS: The Next Frontier for a Verifiable and Private Web \- Medium, [https\://medium.com/@savvysid/zktls-the-next-frontier-for-a-verifiable-and-private-web-b40226441a22](https://medium.com/@savvysid/zktls-the-next-frontier-for-a-verifiable-and-private-web-b40226441a22)
154. bcrypt-rust \- Lib.rs, [https\://lib.rs/crates/bcrypt-rust](https://lib.rs/crates/bcrypt-rust)
155. KERI (Key Event Receipt Infrastructure) \- vLEI.wiki, [https\://www\.vlei.wiki/concept/keri](https://www.vlei.wiki/concept/keri)
156. sandboxrs-windows \- crates.io: Rust Package Registry, [https\://crates.io/crates/sandboxrs-windows](https://crates.io/crates/sandboxrs-windows)
157. Verify, Don't Trust: Zero-Dependency Post-Quantum WASM Core v1, [https\://agnt.gg/creation?id=IPfK1pfe](https://agnt.gg/creation?id=IPfK1pfe)
158. RUSTSEC-2026-0285: rustls: TLS 1.3 handshake messages, [https\://rustsec.org/advisories/RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285)
159. did:webplus \| did:web plus verifiable history, [https\://didwebplus.com/](https://didwebplus.com/)
