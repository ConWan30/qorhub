//! QorTime `hash_stamp.v1` → dual-signed RFC 10073 hybrid stamp
//! (`qortime.aux.hash_stamp.v2`, QorHub v2 §6.3).
//!
//! The v2 stamp keeps the v1 record shape (same `unsigned_payload`
//! digest fields) but binds it to an RFC 10073
//! `mldsa65-ed25519-sha512` composite signature checked through
//! `pq::verify` — both halves must pass; there is no downgrade path.
//! Legacy `hash_stamp.v1` checking is untouched and keeps working
//! through `qor_verify_core::verify_hash_stamp_v1`.
//!
//! An optional `anchor` member records a Layer-3 reference
//! (`rail_a` / `rail_b`). It is evidence only: the stamp verdict is
//! always `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED` — a bare reference can
//! never inflate the grade, and an anchor claiming a different subject
//! digest fails closed.

use qor_verify_core::alg::AlgorithmId;
use qor_verify_core::error::VerifyError;
use qor_verify_core::hash_stamp::{
    frame_domain_message, HASH_STAMP_SERVICE,
};
use qor_verify_core::jcs::{canonicalize, decode_hex, parse_strict, sha256_hex, Value};
use qor_verify_core::jcs_v2::validate_v2;
use qor_verify_core::pq::{self, key_thumbprint};
use qor_verify_core::session_v2::KeyCache;
use qor_verify_core::verdict_v2::VerdictCode;

/// Schema identifier for the hybrid stamp.
pub const HYBRID_STAMP_SCHEMA: &str = "qortime.aux.hash_stamp.v2";
/// Composite suite bound to the stamp signature (RFC 10073).
pub const HYBRID_STAMP_ALG: &str = "mldsa65-ed25519-sha512";
/// Honest-limits disclosure carried inside every signed payload.
pub const HYBRID_STAMP_CLAIMS: &str = "Auxiliary hash-only timestamp: records when this QorTime service observed these SHA-256 digests. Not a match ruling and does not establish capture validity or controller operator identity.";

/// Framing label for `stamp_id` derivation (mirrors `hash_stamp.v1`).
pub const HYBRID_STAMP_ID_LABEL: &[u8] = b"QORTIME-AUX-STAMP-ID-v2";
/// Framing label for the signed message (mirrors `hash_stamp.v1`).
pub const HYBRID_STAMP_SIG_LABEL: &[u8] = b"QORTIME-AUX-HASH-STAMP-v2";

/// Rail names admitted inside the optional `anchor` member.
pub const ANCHOR_RAIL_A: &str = "rail_a";
pub const ANCHOR_RAIL_B: &str = "rail_b";

const TOP_KEYS: &[&str] = &[
    "anchor", "keyid", "pk", "schema", "sig", "stamp_id", "unsigned_payload",
];
const PAYLOAD_KEYS: &[&str] = &[
    "alg", "claims", "client_nonce", "digests", "issued_wall_ms", "key_id",
    "ledger_seq", "prev_ledger_sha256", "schema", "service",
];
const DIGEST_KEYS: &[&str] = &[
    "chunks", "frame_chain_head", "hand_timeline_head", "hand_timeline_sha256",
    "receipt_sha256", "session_merkle_root",
];
const ANCHOR_KEYS: &[&str] = &["rail", "ref", "subject_sha256"];

const SAFE_INT_MAX: u64 = 9_007_199_254_740_991;
const MAX_CHUNKS: u64 = 10_000_000;
/// `mldsa65-ed25519-sha512` pk is 1984 B → 3968 lowercase hex chars.
const COMPOSITE_PK_HEX: usize = 1984 * 2;
/// `mldsa65-ed25519-sha512` sig is 3373 B → 6746 lowercase hex chars.
const COMPOSITE_SIG_HEX: usize = 3373 * 2;

/// Result of a checked hybrid stamp.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridStampSummary {
    pub schema: String,
    pub stamp_id: String,
    pub stamp_jcs_sha256: String,
    pub keyid: String,
    pub issued_wall_ms: u64,
    pub ledger_seq: u64,
    pub session_merkle_root: Option<String>,
    /// Rail name carried by an `anchor` member, if present. A bare
    /// reference is evidence only — never an evaluated quorum.
    pub anchor_rail: Option<String>,
    /// Always `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED` here: no Layer-3
    /// quorum was evaluated.
    pub verdict: VerdictCode,
}

fn closed_keys(rows: &[(String, Value)], allowed: &[&str]) -> bool {
    rows.iter().all(|(k, _)| allowed.contains(&k.as_str()))
}

fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, VerifyError> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or(VerifyError::HashStampSchemaInvalid)
}

fn hex_str<'a>(v: &'a Value, key: &str, bytes: usize) -> Result<&'a str, VerifyError> {
    let s = req_str(v, key)?;
    if decode_hex(s, bytes).is_none() {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    Ok(s)
}

fn opt_hex_str(v: &Value, key: &str, bytes: usize) -> Result<Option<String>, VerifyError> {
    match v.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => {
            if decode_hex(s, bytes).is_none() {
                return Err(VerifyError::HashStampSchemaInvalid);
            }
            Ok(Some(s.clone()))
        }
        Some(_) => Err(VerifyError::HashStampSchemaInvalid),
    }
}

fn dec_u64(v: Option<&Value>, max: u64) -> Result<u64, VerifyError> {
    let s = v
        .and_then(Value::as_str)
        .ok_or(VerifyError::HashStampSchemaInvalid)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let n = s.parse::<u64>().map_err(|_| VerifyError::HashStampSchemaInvalid)?;
    if n > max {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    Ok(n)
}

/// Check the optional `anchor` member: when present it must be a closed
/// `{rail, ref, subject_sha256}` object with `rail` in
/// `{rail_a, rail_b}`, a non-empty `ref`, and `subject_sha256` bound to
/// the stamp's `stamp_id`. Returns the claimed rail name.
fn check_anchor(v: &Value, stamp_id: &str) -> Result<Option<String>, VerifyError> {
    let Some(anchor) = v.get("anchor") else {
        return Ok(None);
    };
    let Value::Object(rows) = anchor else {
        return Err(VerifyError::HashStampSchemaInvalid);
    };
    if rows.len() != ANCHOR_KEYS.len() || !closed_keys(rows, ANCHOR_KEYS) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let rail = req_str(anchor, "rail")?;
    if rail != ANCHOR_RAIL_A && rail != ANCHOR_RAIL_B {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let reference = req_str(anchor, "ref")?;
    if reference.is_empty() {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let subject = hex_str(anchor, "subject_sha256", 32)?;
    if subject != stamp_id {
        return Err(VerifyError::ParentHashMismatch);
    }
    Ok(Some(rail.to_string()))
}

/// Check a `qortime.aux.hash_stamp.v2` document end to end:
/// canonical JCS-v2, closed schema, stamp-id binding, then the RFC
/// 10073 composite signature over the framed canonical payload.
/// `expected_keyid` is the caller-pinned `qorkey:sha256:` thumbprint.
pub fn verify_hybrid_stamp(
    stamp_json: &[u8],
    expected_keyid: &str,
) -> Result<HybridStampSummary, VerifyError> {
    let want_keyid = KeyCache::parse_keyid(expected_keyid)?;
    validate_v2(stamp_json)?;
    let root = parse_strict(stamp_json)?;
    let Value::Object(top_rows) = &root else {
        return Err(VerifyError::HashStampSchemaInvalid);
    };
    if !closed_keys(top_rows, TOP_KEYS) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    if req_str(&root, "schema")? != HYBRID_STAMP_SCHEMA {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let keyid = req_str(&root, "keyid")?;
    let have_keyid = KeyCache::parse_keyid(keyid)?;
    if have_keyid != want_keyid {
        return Err(VerifyError::RoleKeyMismatch);
    }
    let pk_hex = req_str(&root, "pk")?;
    if pk_hex.len() != COMPOSITE_PK_HEX {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let pk = decode_hex(pk_hex, 1984).ok_or(VerifyError::HashStampSchemaInvalid)?;
    if key_thumbprint(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk)? != want_keyid {
        return Err(VerifyError::BadKeyId);
    }

    let payload = root
        .get("unsigned_payload")
        .ok_or(VerifyError::HashStampSchemaInvalid)?;
    let Value::Object(payload_rows) = payload else {
        return Err(VerifyError::HashStampSchemaInvalid);
    };
    if payload_rows.len() != PAYLOAD_KEYS.len() || !closed_keys(payload_rows, PAYLOAD_KEYS) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    if req_str(payload, "alg")? != HYBRID_STAMP_ALG
        || req_str(payload, "service")? != HASH_STAMP_SERVICE
        || req_str(payload, "schema")? != HYBRID_STAMP_SCHEMA
        || req_str(payload, "claims")? != HYBRID_STAMP_CLAIMS
    {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    if req_str(payload, "key_id")? != keyid {
        return Err(VerifyError::BadKeyId);
    }
    let _client_nonce = hex_str(payload, "client_nonce", 32)?;
    let _prev_ledger = hex_str(payload, "prev_ledger_sha256", 32)?;
    let issued_wall_ms = dec_u64(payload.get("issued_wall_ms"), SAFE_INT_MAX)?;
    let ledger_seq = dec_u64(payload.get("ledger_seq"), SAFE_INT_MAX)?;

    let digests = payload
        .get("digests")
        .ok_or(VerifyError::HashStampSchemaInvalid)?;
    let Value::Object(digest_rows) = digests else {
        return Err(VerifyError::HashStampSchemaInvalid);
    };
    if !closed_keys(digest_rows, DIGEST_KEYS) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let _hand_timeline_head = hex_str(digests, "hand_timeline_head", 32)?;
    let _hand_timeline_sha256 = hex_str(digests, "hand_timeline_sha256", 32)?;
    let _frame_chain_head = opt_hex_str(digests, "frame_chain_head", 32)?;
    let _receipt_sha256 = opt_hex_str(digests, "receipt_sha256", 32)?;
    let session_merkle_root = opt_hex_str(digests, "session_merkle_root", 32)?;
    if let Some(c) = digests.get("chunks") {
        dec_u64(Some(c), MAX_CHUNKS)?;
    }

    let u_bytes = canonicalize(payload);
    let stamp_id = req_str(&root, "stamp_id")?;
    let expected_id = sha256_hex(&frame_domain_message(HYBRID_STAMP_ID_LABEL, &u_bytes)?);
    if stamp_id != expected_id {
        return Err(VerifyError::StampIdMismatch);
    }

    let sig_hex = req_str(&root, "sig")?;
    if sig_hex.len() != COMPOSITE_SIG_HEX {
        return Err(VerifyError::BadSignature);
    }
    let sig = decode_hex(sig_hex, 3373).ok_or(VerifyError::BadSignature)?;
    let sig_msg = frame_domain_message(HYBRID_STAMP_SIG_LABEL, &u_bytes)?;
    pq::verify(
        AlgorithmId::MlDsa65Ed25519Rfc10073,
        &pk,
        &sig_msg,
        b"",
        &sig,
    )?;

    let anchor_rail = check_anchor(&root, stamp_id)?;

    Ok(HybridStampSummary {
        schema: HYBRID_STAMP_SCHEMA.to_string(),
        stamp_id: stamp_id.to_string(),
        stamp_jcs_sha256: sha256_hex(&canonicalize(&root)),
        keyid: keyid.to_string(),
        issued_wall_ms,
        ledger_seq,
        session_merkle_root,
        anchor_rail,
        // Evidence-only anchor: no Layer-3 quorum was evaluated, so the
        // grade can never exceed the unanchored band.
        verdict: VerdictCode::CryptographicChainValidUnanchored,
    })
}

/// `stamp_id` derivation for emitters: `SHA-256(frame(ID_LABEL, canon))`.
pub fn compute_stamp_id(canonical_payload: &[u8]) -> Result<String, VerifyError> {
    Ok(sha256_hex(&frame_domain_message(
        HYBRID_STAMP_ID_LABEL,
        canonical_payload,
    )?))
}

/// Bytes the composite signature covers: `frame(SIG_LABEL, canon)`.
pub fn signing_message(canonical_payload: &[u8]) -> Result<Vec<u8>, VerifyError> {
    frame_domain_message(HYBRID_STAMP_SIG_LABEL, canonical_payload)
}

/// Anchor member builder for emitters (`subject_sha256` must be the
/// stamp's `stamp_id` — the object the anchor claim covers).
pub fn anchor_ref_value(rail: &str, subject_sha256: &str, reference: &str) -> Value {
    Value::Object(vec![
        ("rail".to_string(), Value::String(rail.to_string())),
        ("ref".to_string(), Value::String(reference.to_string())),
        (
            "subject_sha256".to_string(),
            Value::String(subject_sha256.to_string()),
        ),
    ])
}

/// Build the `unsigned_payload` value mirroring the `hash_stamp.v1`
/// shape (64-bit quantities travel as base-10 ASCII strings per
/// Qor-JCS-v2).
pub fn unsigned_payload_value(
    keyid: &str,
    client_nonce_hex: &str,
    issued_wall_ms: u64,
    ledger_seq: u64,
    prev_ledger_sha256_hex: &str,
    digests: Value,
) -> Value {
    Value::Object(vec![
        ("alg".to_string(), Value::String(HYBRID_STAMP_ALG.to_string())),
        (
            "claims".to_string(),
            Value::String(HYBRID_STAMP_CLAIMS.to_string()),
        ),
        (
            "client_nonce".to_string(),
            Value::String(client_nonce_hex.to_string()),
        ),
        ("digests".to_string(), digests),
        (
            "issued_wall_ms".to_string(),
            Value::String(issued_wall_ms.to_string()),
        ),
        ("key_id".to_string(), Value::String(keyid.to_string())),
        (
            "ledger_seq".to_string(),
            Value::String(ledger_seq.to_string()),
        ),
        (
            "prev_ledger_sha256".to_string(),
            Value::String(prev_ledger_sha256_hex.to_string()),
        ),
        ("schema".to_string(), Value::String(HYBRID_STAMP_SCHEMA.to_string())),
        (
            "service".to_string(),
            Value::String(HASH_STAMP_SERVICE.to_string()),
        ),
    ])
}

/// Assemble the canonical signed document (keys are sorted on emit).
pub fn assemble_stamp(
    payload: &Value,
    keyid: &str,
    pk_hex: &str,
    sig_hex: &str,
    stamp_id: &str,
    anchor: Option<Value>,
) -> String {
    let mut rows = Vec::new();
    if let Some(a) = anchor {
        rows.push(("anchor".to_string(), a));
    }
    rows.push(("keyid".to_string(), Value::String(keyid.to_string())));
    rows.push(("pk".to_string(), Value::String(pk_hex.to_string())));
    rows.push((
        "schema".to_string(),
        Value::String(HYBRID_STAMP_SCHEMA.to_string()),
    ));
    rows.push(("sig".to_string(), Value::String(sig_hex.to_string())));
    rows.push((
        "stamp_id".to_string(),
        Value::String(stamp_id.to_string()),
    ));
    rows.push(("unsigned_payload".to_string(), payload.clone()));
    String::from_utf8(canonicalize(&Value::Object(rows))).expect("canonical JSON is UTF-8")
}
