//! `qor.stark_policy.v2` — post-quantum hash-based STARK policy-proof
//! verifier (QorHub v2 Standard §6.2 Tier 2).
//!
//! Transparent, hash-only scheme over the Goldilocks prime field
//! `p = 2^64 - 2^32 + 1`. The prover interpolates the `N`-cell AIR
//! trace into a polynomial `tau` of degree `< N`, evaluates it on the
//! rate-`1/2` extension domain of size `2N` (`tau(omega_2N^{2k}) =
//! t[k]`), and commits the evaluations leaf-by-leaf through an
//! RFC 6962-style `0x00`/`0x01` domain-separated SHA-256 Merkle tree.
//! FRI then folds the committed function over power-of-two subgroups
//! of `GF(p)`; the verifier re-opens each queried `(f(x), f(-x))` pair
//! at every layer and re-checks the fold equation
//! `2x·f_next = x·(f_pos + f_neg) + alpha·(f_pos - f_neg)`, the
//! degree-2 AIR transition `t[j+1] = t[j]^2 + c_j` at every queried
//! index, deterministic first/last transition steps, terminal-layer
//! constancy, and statement-bound boundary digests. There are strictly
//! ZERO elliptic curves, ZERO BN254/BLS12-381 identifiers, ZERO
//! pairings, ZERO KZG/trusted-setup artefacts, and ZERO network I/O;
//! any banned curve/pairing proof-system identifier fails closed.
//!
//! Commitment-before-query Fiat-Shamir: `transcript_seed` binds the
//! canonical statement, the trace-evaluation commitment `trace_root`,
//! EVERY FRI layer root, and the query count. Query transition
//! indices are drawn over the full interior range `[0, N-1)` and FRI
//! pair bases over `[0, N)` from independent domain-separated hashes.
//!
//! What `STARK_POLICY_PROOF_CHECKED` certifies (and only this):
//! (a) the committed layer-0 function is consistent, at every queried
//! position, with the FRI fold chain of a degree `< N` polynomial
//! evaluated on the `2N` extension domain — a rate-`1/2` proximity
//! claim, since a degree-bound above `N` would be vacuous at blowup 1;
//! (b) the quadratic-step AIR `t[j+1] = t[j]^2 + c_j` holds at every
//! sampled transition index and at the deterministic first and last
//! steps; (c) the boundary cells `t[0]`, `t[1]`, `t[N-2]`, `t[N-1]`
//! are opened and bound to the public statement via domain-separated
//! digests; (d) the terminal 2-element layer is proven constant —
//! both authenticated values equal each other and `final_eval` — as
//! the degree < 1 bound after `log2(N)` folds requires. `claimed_predicate` is constrained to the single
//! arithmetized predicate `air.trace.quadratic_step.v1` — the claim
//! being certified is that a committed trajectory satisfying the AIR
//! exists with the declared boundary bindings; it is NOT a check of
//! any un-arithmetized semantic policy (e.g. a spending limit).
//!
//! Honest limits (Standard §6.2): interior transition steps and the
//! degree-`< N` proximity claim are enforced at Fiat-Shamir-queried
//! positions only — a cheating prover escapes detection with
//! probability bounded by the query count and domain size, as in any
//! interactive-oracle-proof compiled by Fiat-Shamir. Edge steps and
//! boundary bindings are enforced deterministically. This verifier
//! does not evaluate arbitrary policy semantics; policies that are
//! not expressible as the fixed quadratic-step trajectory must be
//! arithmetized by a reviewed AIR profile before this outcome code
//! applies to them. Full-size STARK proofs remain large and attach
//! asynchronously to archival audit bundles.
#![forbid(unsafe_code)]

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::jcs::{canonicalize, decode_hex, Value};
use crate::pq::sha256_32;

/// Success outcome code. Module-scoped on purpose: a checked STARK
/// envelope is not a `qor.verdict.v2` grade and must not borrow one.
pub const STARK_POLICY_PASS_CODE: &str = "STARK_POLICY_PROOF_CHECKED";
/// Sole accepted proof-system identifier (pure SHA-256 FRI profile).
pub const STARK_PROOF_SYSTEM: &str = "sha256-fri-v1";
/// Sole accepted hash identifier.
pub const STARK_HASH_ID: &str = "sha256";
/// Sole accepted field identifier for the declared AIR profile.
pub const STARK_FIELD_ID: &str = "qf-goldilocks-2^64";
/// Sole accepted arithmetized predicate: "a committed quadratic-step
/// trajectory with the declared boundary bindings exists". Semantic
/// policy labels (spend limits, allow-lists, ...) are NOT checked by
/// this verifier and are rejected as schema violations.
pub const STARK_PREDICATE_ID: &str = "air.trace.quadratic_step.v1";

/// Goldilocks prime `2^64 - 2^32 + 1`.
const FIELD_P: u64 = 0xFFFF_FFFF_0000_0001;
/// Primitive `2^32`-th root of unity in `GF(p)` (Plonky2's
/// `POWER_OF_TWO_GENERATOR`).
const TWO_ADIC_GENERATOR: u64 = 1_753_635_133_440_165_772;

const MIN_TRACE_LENGTH: i64 = 4;
const MAX_TRACE_LENGTH: i64 = 1 << 24;
const MIN_QUERY_COUNT: i64 = 4;
const MAX_QUERY_COUNT: i64 = 1024;
const MAX_MEMBERS: usize = 64;

const DOM_SEED: &[u8] = b"QOR.STARK_POLICY.V2.FS.SEED\x00";
const DOM_QUERY: &[u8] = b"QOR.STARK_POLICY.V2.FS.QUERY\x00";
const DOM_QPAIR: &[u8] = b"QOR.STARK_POLICY.V2.FS.QPAIR\x00";
const DOM_ALPHA: &[u8] = b"QOR.STARK_POLICY.V2.FS.ALPHA\x00";
const DOM_STEP: &[u8] = b"QOR.STARK_POLICY.V2.AIR.STEP\x00";
const DOM_BOUND_IN: &[u8] = b"QOR.STARK_POLICY.V2.BOUNDARY.IN\x00";
const DOM_BOUND_OUT: &[u8] = b"QOR.STARK_POLICY.V2.BOUNDARY.OUT\x00";
const DOM_LEAF: u8 = 0x00;
const DOM_NODE: u8 = 0x01;

/// Banned curve/pairing/trusted-setup markers inside a proof-system
/// identifier (Standard §6.2: zero BN254, zero BLS12-381, zero KZG /
/// trusted setup). Matched lowercase, fail closed.
const BANNED_PROOF_MARKERS: &[&str] = &[
    "bn254", "bn256", "bls12", "bls24", "kzg", "groth16", "ultrahonk",
    "plonk", "fflonk", "marlin", "sonic", "pairing", "secp256",
];

/// Exact `qor.stark_policy.v2` rejection codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StarkPolicyError {
    SchemaInvalid,
    CurveForbidden,
    ProofSystemRejected,
    HashRejected,
    FieldRejected,
    TranscriptMismatch,
    QueryCountInvalid,
    QueryIndexMismatch,
    DecommitmentInvalid,
    TransitionInvalid,
    FriFoldInvalid,
    FriFinalInvalid,
    BoundaryMismatch,
}

impl StarkPolicyError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::SchemaInvalid => "STARK_SCHEMA_INVALID",
            Self::CurveForbidden => "STARK_CURVE_FORBIDDEN",
            Self::ProofSystemRejected => "STARK_PROOF_SYSTEM_REJECTED",
            Self::HashRejected => "STARK_HASH_REJECTED",
            Self::FieldRejected => "STARK_FIELD_REJECTED",
            Self::TranscriptMismatch => "STARK_TRANSCRIPT_MISMATCH",
            Self::QueryCountInvalid => "STARK_QUERY_COUNT_INVALID",
            Self::QueryIndexMismatch => "STARK_QUERY_INDEX_MISMATCH",
            Self::DecommitmentInvalid => "STARK_DECOMMITMENT_INVALID",
            Self::TransitionInvalid => "STARK_TRANSITION_INVALID",
            Self::FriFoldInvalid => "STARK_FRI_FOLD_INVALID",
            Self::FriFinalInvalid => "STARK_FRI_FINAL_INVALID",
            Self::BoundaryMismatch => "STARK_BOUNDARY_MISMATCH",
        }
    }
}

/// Public inputs recovered from a checked envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StarkPolicySummary {
    pub policy_id: String,
    pub claimed_predicate: String,
    pub trace_length: u64,
    pub query_count: u64,
    pub fri_rounds: u64,
}

// ---- Goldilocks field arithmetic (u128 intermediates, no curves) ----

fn f_add(a: u64, b: u64) -> u64 {
    ((a as u128 + b as u128) % FIELD_P as u128) as u64
}

fn f_sub(a: u64, b: u64) -> u64 {
    ((a as u128 + FIELD_P as u128 - b as u128) % FIELD_P as u128) as u64
}

fn f_mul(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) % FIELD_P as u128) as u64
}

fn f_pow(mut base: u64, mut e: u64) -> u64 {
    let mut acc = 1u64;
    while e > 0 {
        if e & 1 == 1 {
            acc = f_mul(acc, base);
        }
        base = f_mul(base, base);
        e >>= 1;
    }
    acc
}

/// Generator of the multiplicative subgroup of order `n` (`n` a power
/// of two `<= 2^32`): `TWO_ADIC_GENERATOR^(2^32 / n)`.
fn domain_generator(n: u64) -> u64 {
    f_pow(TWO_ADIC_GENERATOR, (1u64 << 32) / n)
}

/// AIR round constant `c_i` (public, domain-separated).
fn air_step_const(i: u64) -> u64 {
    digest_to_field(&dom_hash(DOM_STEP, &[&i.to_le_bytes()]))
}

/// Reduce a digest's first 8 bytes to a field element.
fn digest_to_field(h: &[u8; 32]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    u64::from_le_bytes(b) % FIELD_P
}

/// Domain-separated SHA-256: `SHA256(tag || u64le(len(p1)) || p1 || ...)`.
fn dom_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(tag.len() + parts.len() * 40);
    buf.extend_from_slice(tag);
    for p in parts {
        buf.extend_from_slice(&(p.len() as u64).to_le_bytes());
        buf.extend_from_slice(p);
    }
    sha256_32(&buf)
}

/// Duplicate member names are rejected by the strict byte parser; the
/// public `Value` entry point must enforce the same closed-object
/// uniqueness on programmatically constructed values.
fn has_duplicate_keys(v: &Value) -> bool {
    match v {
        Value::Object(rows) => {
            for (i, (a, _)) in rows.iter().enumerate() {
                if rows.iter().skip(i + 1).any(|(b, _)| b == a) {
                    return true;
                }
            }
            rows.iter().any(|(_, val)| has_duplicate_keys(val))
        }
        Value::Array(items) => items.iter().any(has_duplicate_keys),
        _ => false,
    }
}

fn closed(v: &Value, allowed: &[&str]) -> bool {
    match v {
        Value::Object(rows) => {
            rows.len() <= MAX_MEMBERS
                && rows.iter().all(|(k, _)| allowed.iter().any(|a| a == k))
        }
        _ => false,
    }
}

fn non_empty_str(v: &Value, key: &str) -> Option<String> {
    match v.get(key)?.as_str() {
        Some(s) if !s.is_empty() => Some(s.to_string()),
        _ => None,
    }
}

fn hex32_key(v: &Value, key: &str) -> Option<[u8; 32]> {
    hex32_val(v.get(key)?)
}

fn hex32_val(v: &Value) -> Option<[u8; 32]> {
    let raw = decode_hex(v.as_str()?, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Some(out)
}

/// Canonical field element: exactly 16 lowercase hex digits, `< p`.
fn field_val(v: &Value) -> Option<u64> {
    let raw = decode_hex(v.as_str()?, 8)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw);
    let x = u64::from_le_bytes(b);
    if x < FIELD_P {
        Some(x)
    } else {
        None
    }
}

fn field_key(v: &Value, key: &str) -> Option<u64> {
    field_val(v.get(key)?)
}

/// Fiat-Shamir transition index for query `i`: every interior
/// transition `t[j] -> t[j+1]` with `j` in `[0, N-1)` is reachable.
/// `be64(SHA256(DOM_QUERY||seed||le64(i))) % (N-1)`.
fn fs_index(seed: &[u8; 32], i: u64, domain: u64) -> u64 {
    let h = dom_hash(DOM_QUERY, &[seed, &i.to_le_bytes()]);
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    u64::from_be_bytes(b) % domain
}

/// Fiat-Shamir FRI pair base for query `i` on the `2N` evaluation
/// domain: pair `(j_f, j_f + N)` with `j_f` uniform over `[0, N)`.
/// Independent derivation from the transition index so both ranges
/// are covered exactly.
fn fs_pair_index(seed: &[u8; 32], i: u64, domain: u64) -> u64 {
    let h = dom_hash(DOM_QPAIR, &[seed, &i.to_le_bytes()]);
    let mut b = [0u8; 8];
    b.copy_from_slice(&h[..8]);
    u64::from_be_bytes(b) % domain
}

/// Per-round Fiat-Shamir challenge `alpha_i` bound to the layer-i
/// commitment root (`trace_root` for layer 0). Sequential-transcript
/// ordering: the prover must commit layer `i` before learning
/// `alpha_i`, so `alpha_i` absorbs that root (plus the round index)
/// and NOT the query seed — otherwise commitment would be circular.
fn fs_challenge(layer_root: &[u8; 32], i: u64) -> u64 {
    digest_to_field(&dom_hash(DOM_ALPHA, &[layer_root, &i.to_le_bytes()]))
}

/// RFC 6962-style domain-separated Merkle opening: leaf is
/// `SHA256(0x00 || preimage)`, interior `SHA256(0x01 || lo || hi)`
/// with the direction taken from the index bits.
fn merkle_opens(leaf: &[u8], index: u64, path: &[Vec<u8>], root: &[u8; 32]) -> bool {
    let mut buf = Vec::with_capacity(33);
    buf.push(DOM_LEAF);
    buf.extend_from_slice(leaf);
    let mut h = sha256_32(&buf);
    for (lvl, sib) in path.iter().enumerate() {
        if sib.len() != 32 {
            return false;
        }
        buf.clear();
        buf.push(DOM_NODE);
        if (index >> lvl) & 1 == 0 {
            buf.extend_from_slice(&h);
            buf.extend_from_slice(sib);
        } else {
            buf.extend_from_slice(sib);
            buf.extend_from_slice(&h);
        }
        h = sha256_32(&buf);
    }
    h == *root
}

/// Leaf preimage for a field element: its canonical `le64` bytes.
fn eval_leaf(eval: u64) -> Vec<u8> {
    eval.to_le_bytes().to_vec()
}

fn schema_invalid<T>() -> Result<T, StarkPolicyError> {
    Err(StarkPolicyError::SchemaInvalid)
}

fn path_hex(v: &Value, key: &str) -> Result<Vec<Vec<u8>>, StarkPolicyError> {
    let arr = v
        .get(key)
        .and_then(Value::as_array)
        .ok_or(StarkPolicyError::SchemaInvalid)?;
    let mut path: Vec<Vec<u8>> = Vec::with_capacity(arr.len());
    for s in arr {
        path.push(
            decode_hex(s.as_str().ok_or(StarkPolicyError::SchemaInvalid)?, 32)
                .ok_or(StarkPolicyError::SchemaInvalid)?,
        );
    }
    Ok(path)
}

/// Open `eval` at `index` in a tree of `n` leaves against `root`.
fn open_eval(
    eval: u64,
    index: u64,
    path: &[Vec<u8>],
    n: u64,
    root: &[u8; 32],
) -> Result<(), StarkPolicyError> {
    if index >= n || path.len() as u64 != n.trailing_zeros() as u64 {
        return Err(StarkPolicyError::DecommitmentInvalid);
    }
    if !merkle_opens(&eval_leaf(eval), index, path, root) {
        return Err(StarkPolicyError::DecommitmentInvalid);
    }
    Ok(())
}

/// Verify a `qor.stark_policy.v2` envelope. Returns the recovered
/// public statement summary or an exact `STARK_*` error. All checks
/// fail closed; zero pairing/curve code paths exist.
pub fn verify_stark_policy_v2(doc: &Value) -> Result<StarkPolicySummary, StarkPolicyError> {
    if has_duplicate_keys(doc)
        || !closed(
            doc,
            &[
                "schema",
                "proof_system",
                "hash",
                "field",
                "statement",
                "commitments",
                "boundary",
                "transcript_seed",
                "query_count",
                "queries",
                "final_eval",
            ],
        )
        || doc.get("schema").and_then(Value::as_str) != Some("qor.stark_policy.v2")
    {
        return schema_invalid();
    }

    // Proof-system gate first: banned curve/pairing markers get the
    // dedicated forbidden code; anything else unknown rejects.
    let system = doc
        .get("proof_system")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_lowercase();
    if BANNED_PROOF_MARKERS.iter().any(|m| system.contains(m)) {
        return Err(StarkPolicyError::CurveForbidden);
    }
    if doc.get("proof_system").and_then(Value::as_str) != Some(STARK_PROOF_SYSTEM) {
        return Err(StarkPolicyError::ProofSystemRejected);
    }
    if doc.get("hash").and_then(Value::as_str) != Some(STARK_HASH_ID) {
        return Err(StarkPolicyError::HashRejected);
    }
    if doc.get("field").and_then(Value::as_str) != Some(STARK_FIELD_ID) {
        return Err(StarkPolicyError::FieldRejected);
    }

    // Public statement.
    let st = doc.get("statement").ok_or(StarkPolicyError::SchemaInvalid)?;
    if !closed(
        st,
        &[
            "policy_id",
            "mandate_sha256",
            "session_root_sha256",
            "claimed_predicate",
            "trace_length",
        ],
    ) {
        return schema_invalid();
    }
    let policy_id = non_empty_str(st, "policy_id").ok_or(StarkPolicyError::SchemaInvalid)?;
    let mandate = hex32_key(st, "mandate_sha256").ok_or(StarkPolicyError::SchemaInvalid)?;
    let session = hex32_key(st, "session_root_sha256").ok_or(StarkPolicyError::SchemaInvalid)?;
    let claimed =
        non_empty_str(st, "claimed_predicate").ok_or(StarkPolicyError::SchemaInvalid)?;
    if claimed != STARK_PREDICATE_ID {
        return schema_invalid();
    }
    let trace_len = st
        .get("trace_length")
        .and_then(Value::as_int)
        .filter(|i| *i >= MIN_TRACE_LENGTH && *i <= MAX_TRACE_LENGTH)
        .ok_or(StarkPolicyError::SchemaInvalid)? as u64;
    if !trace_len.is_power_of_two() {
        return schema_invalid();
    }
    // The committed evaluation domain is the rate-1/2 extension of the
    // N-cell trace: `2N` leaves on `<omega_2N>` with trace cell `k` at
    // leaf `2k` (`tau(omega_2N^{2k}) = tau(omega_N^k)`). A degree < N
    // bound on a 2N domain is a real proximity claim; the same claim
    // at blowup 1 would be vacuous.
    let eval_len = trace_len * 2;
    // FRI folds layers 0..r with `r = log2(2N)` fold steps; layer sizes
    // 2N, N, ..., 2, 1 — the terminal layer is a single element (the
    // constant a deg < N polynomial folds to).
    let rounds = eval_len.trailing_zeros() as u64;

    // Commitments: `trace_root` over layer 0 plus `fri_roots` for
    // layers 1..r (the last commits the 1-element terminal layer).
    let com = doc.get("commitments").ok_or(StarkPolicyError::SchemaInvalid)?;
    if !closed(com, &["trace_root", "fri_roots"]) {
        return schema_invalid();
    }
    let trace_root = hex32_key(com, "trace_root").ok_or(StarkPolicyError::SchemaInvalid)?;
    let fri_v = com
        .get("fri_roots")
        .and_then(Value::as_array)
        .ok_or(StarkPolicyError::SchemaInvalid)?;
    if fri_v.len() as u64 != rounds {
        return schema_invalid();
    }
    let mut fri_roots: Vec<[u8; 32]> = Vec::with_capacity(fri_v.len());
    for r in fri_v {
        fri_roots.push(hex32_val(r).ok_or(StarkPolicyError::SchemaInvalid)?);
    }

    // Boundary block: deterministic openings of t[0], t[1], t[N-2],
    // t[N-1] plus statement-binding digests.
    let bnd = doc.get("boundary").ok_or(StarkPolicyError::SchemaInvalid)?;
    if !closed(
        bnd,
        &[
            "input_eval",
            "input_path",
            "input_digest",
            "next_eval",
            "next_path",
            "prev_eval",
            "prev_path",
            "output_eval",
            "output_path",
            "output_digest",
        ],
    ) {
        return schema_invalid();
    }
    let in_eval = field_key(bnd, "input_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
    let next_eval = field_key(bnd, "next_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
    let prev_eval = field_key(bnd, "prev_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
    let out_eval = field_key(bnd, "output_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
    let in_digest = hex32_key(bnd, "input_digest").ok_or(StarkPolicyError::SchemaInvalid)?;
    let out_digest = hex32_key(bnd, "output_digest").ok_or(StarkPolicyError::SchemaInvalid)?;
    let in_path = path_hex(bnd, "input_path")?;
    let next_path = path_hex(bnd, "next_path")?;
    let prev_path = path_hex(bnd, "prev_path")?;
    let out_path = path_hex(bnd, "output_path")?;

    let seed_claimed =
        hex32_key(doc, "transcript_seed").ok_or(StarkPolicyError::SchemaInvalid)?;

    let qc = doc
        .get("query_count")
        .and_then(Value::as_int)
        .ok_or(StarkPolicyError::SchemaInvalid)?;
    if !(MIN_QUERY_COUNT..=MAX_QUERY_COUNT).contains(&qc) {
        return Err(StarkPolicyError::QueryCountInvalid);
    }
    let query_count = qc as u64;
    let queries = doc
        .get("queries")
        .and_then(Value::as_array)
        .ok_or(StarkPolicyError::SchemaInvalid)?;
    if queries.len() as u64 != query_count {
        return Err(StarkPolicyError::QueryCountInvalid);
    }

    // Commitment-before-query Fiat-Shamir: the seed binds the public
    // statement, the trace-evaluation commitment, EVERY FRI layer
    // commitment, and the query count. The layer roots are genuine
    // commitments made before challenges are derived, so they belong
    // inside the transcript — an attacker cannot swap a layer root
    // after seeing the query selection.
    let st_c = canonicalize(st);
    let qc_le = query_count.to_le_bytes();
    let mut seed_parts: Vec<&[u8]> = Vec::with_capacity(fri_roots.len() + 3);
    seed_parts.push(st_c.as_slice());
    seed_parts.push(&trace_root);
    for r in &fri_roots {
        seed_parts.push(r);
    }
    seed_parts.push(&qc_le);
    let seed = dom_hash(DOM_SEED, &seed_parts);
    if seed != seed_claimed {
        return Err(StarkPolicyError::TranscriptMismatch);
    }

    // Deterministic boundary verification: the four edge cells open
    // against `trace_root` at their even extension-domain leaf
    // positions (cell `k` -> leaf `2k`), the edge transition equations
    // hold, and the statement-binding digests match the opened cells.
    open_eval(in_eval, 0, &in_path, eval_len, &trace_root)?;
    open_eval(next_eval, 2, &next_path, eval_len, &trace_root)?;
    open_eval(prev_eval, 2 * (trace_len - 2), &prev_path, eval_len, &trace_root)?;
    open_eval(out_eval, 2 * (trace_len - 1), &out_path, eval_len, &trace_root)?;
    if f_add(f_mul(in_eval, in_eval), air_step_const(0)) != next_eval {
        return Err(StarkPolicyError::TransitionInvalid);
    }
    if f_add(f_mul(prev_eval, prev_eval), air_step_const(trace_len - 2)) != out_eval {
        return Err(StarkPolicyError::TransitionInvalid);
    }
    if in_digest
        != dom_hash(
            DOM_BOUND_IN,
            &[&eval_leaf(in_eval), &mandate, &session, policy_id.as_bytes()],
        )
    {
        return Err(StarkPolicyError::BoundaryMismatch);
    }
    if out_digest
        != dom_hash(
            DOM_BOUND_OUT,
            &[&eval_leaf(out_eval), policy_id.as_bytes(), claimed.as_bytes()],
        )
    {
        return Err(StarkPolicyError::BoundaryMismatch);
    }

    // Terminal constant: `final_eval` is the declared single-element
    // terminal layer; it must be the leaf committed by the last FRI
    // root (a 1-leaf tree whose root is the leaf digest itself).
    let fin_eval = field_key(doc, "final_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
    {
        let mut buf = Vec::with_capacity(9);
        buf.push(DOM_LEAF);
        buf.extend_from_slice(&eval_leaf(fin_eval));
        if sha256_32(&buf) != fri_roots[(rounds - 1) as usize] {
            return Err(StarkPolicyError::DecommitmentInvalid);
        }
    }

    // Per-query: Fiat-Shamir transition index (full interior range
    // [0, N-1)), four layer-0 decommitments (transition cell pair at
    // even leaves 2j_t / 2j_t+2; FRI fold pair at j_f / j_f + N), the
    // AIR transition equation, and the FRI fold equations.
    for (qi, q) in queries.iter().enumerate() {
        if !closed(
            q,
            &[
                "index",
                "cell_eval",
                "cell_path",
                "next_eval",
                "next_path",
                "pos_eval",
                "pos_path",
                "neg_eval",
                "neg_path",
                "pairs",
            ],
        ) {
            return schema_invalid();
        }
        let want = fs_index(&seed, qi as u64, trace_len - 1);
        if q.get("index").and_then(Value::as_int) != Some(want as i64) {
            return Err(StarkPolicyError::QueryIndexMismatch);
        }
        let j_t = want;
        let j_f = fs_pair_index(&seed, qi as u64, trace_len);
        let cell_eval = field_key(q, "cell_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
        let next_e = field_key(q, "next_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
        let pos_eval = field_key(q, "pos_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
        let neg_eval = field_key(q, "neg_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
        let cell_path = path_hex(q, "cell_path")?;
        let next_path = path_hex(q, "next_path")?;
        let pos_path = path_hex(q, "pos_path")?;
        let neg_path = path_hex(q, "neg_path")?;
        let pairs = q
            .get("pairs")
            .and_then(Value::as_array)
            .ok_or(StarkPolicyError::SchemaInvalid)?;
        if pairs.len() as u64 != rounds - 1 {
            return schema_invalid();
        }

        // Layer-0 openings on the 2N extension domain: transition cells
        // t[j_t] / t[j_t+1] at even leaves 2j_t / 2j_t+2, and the FRI
        // fold pair (f(x), f(-x)) at j_f / j_f + N.
        open_eval(cell_eval, 2 * j_t, &cell_path, eval_len, &trace_root)?;
        open_eval(next_e, 2 * j_t + 2, &next_path, eval_len, &trace_root)?;
        open_eval(pos_eval, j_f, &pos_path, eval_len, &trace_root)?;
        open_eval(neg_eval, j_f + trace_len, &neg_path, eval_len, &trace_root)?;

        // AIR transition at the queried index: t[j+1] == t[j]^2 + c_j.
        // j_t ranges over [0, N-1) so every interior transition is
        // reachable — there is no unqueried dead zone.
        if f_add(f_mul(cell_eval, cell_eval), air_step_const(j_t)) != next_e {
            return Err(StarkPolicyError::TransitionInvalid);
        }

        // FRI fold chain on the 2N domain: the layer-i pair opens at
        // indices (b_i, b_i + n_{i+1}) where `b_i = j_f mod n_{i+1}`,
        // and must satisfy
        // `2*x*f_next == x*(pos + neg) + alpha_i*(pos - neg)` with
        // `x = omega_i^{b_i}` and `alpha_i` bound to the layer-i
        // commitment root. Step-i's fold output lands at index b_i in
        // layer i+1 — the pos leaf of the next pair if b_i < n_{i+2},
        // else the neg leaf. The last step (i = rounds-1) folds layer
        // rounds-1 (n = 2) into the declared terminal constant.
        let mut pos = pos_eval;
        let mut neg = neg_eval;
        let mut layer_root = trace_root;
        for i in 0..rounds as usize {
            let n_i = eval_len >> i;
            let n_ip1 = n_i / 2;
            let b = j_f % n_ip1;
            let x = f_pow(domain_generator(n_i), b);
            let alpha = fs_challenge(&layer_root, i as u64);
            if i + 1 == rounds as usize {
                // Terminal constancy: the degree < 1 claim on the
                // 2-element domain means the layer is a constant
                // function — both authenticated values (eval_0, eval_1
                // of the terminal pair) MUST equal each other and the
                // declared `final_eval`. The pair is identical for
                // every query (b = j_f % 1 = 0), so a non-constant
                // terminal layer is detected deterministically.
                if pos != neg || pos != fin_eval {
                    return Err(StarkPolicyError::FriFinalInvalid);
                }
                // Terminal fold: the declared `final_eval` must be
                // exactly what this pair folds to.
                let lhs = f_mul(f_mul(2, x), fin_eval);
                let rhs =
                    f_add(f_mul(x, f_add(pos, neg)), f_mul(alpha, f_sub(pos, neg)));
                if lhs != rhs {
                    return Err(StarkPolicyError::FriFinalInvalid);
                }
                break;
            }
            let lp = &pairs[i];
            if !closed(lp, &["pos_eval", "pos_path", "neg_eval", "neg_path"]) {
                return schema_invalid();
            }
            let le = field_key(lp, "pos_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
            let ln = field_key(lp, "neg_eval").ok_or(StarkPolicyError::SchemaInvalid)?;
            let lpp = path_hex(lp, "pos_path")?;
            let lnp = path_hex(lp, "neg_path")?;
            let n_ip2 = n_ip1 / 2;
            let b_next = j_f % n_ip2;
            let next_root = fri_roots[i];
            open_eval(le, b_next, &lpp, n_ip1, &next_root)?;
            open_eval(ln, b_next + n_ip2, &lnp, n_ip1, &next_root)?;
            let f_next = if b < n_ip2 { le } else { ln };
            let lhs = f_mul(f_mul(2, x), f_next);
            let rhs =
                f_add(f_mul(x, f_add(pos, neg)), f_mul(alpha, f_sub(pos, neg)));
            if lhs != rhs {
                return Err(StarkPolicyError::FriFoldInvalid);
            }
            layer_root = fri_roots[i];
            pos = le;
            neg = ln;
        }
    }

    Ok(StarkPolicySummary {
        policy_id,
        claimed_predicate: claimed,
        trace_length: trace_len,
        query_count,
        fri_rounds: rounds,
    })
}
