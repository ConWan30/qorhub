//! CaMeL five-level taint lattice + `qor.taint.v1` records (spec §3.4).
//!
//! Every MCP tool response crossing the proxy is stamped with a
//! `qor.taint.v1` record: `level`/`level_name` on the monotonic lattice
//! `0: TRUSTED_OPERATOR < 1: USER_DIRECT < 2: ZKTLS_AUTHENTICATED_WEB
//! < 3: UNTRUSTED_EXTERNAL < 4: QUARANTINED_CONFLICT`, plus the CaMeL
//! `allowed_readers` set, `response_sha256` (canonical digest of the
//! payload), and `tool_def_sha256` (binding the record to the pinned
//! tool definition).
//!
//! Lattice join, reader intersection, and sink evaluation delegate to
//! `qor-witnessd::mandate` — the pinned T-0265 semantics live once in
//! the mandate engine; this module owns record minting, full-schema
//! validation, and provenance plumbing.

use crate::ProxyError;
use qor_verify_core::Value;
use qor_witnessd::mandate::{canonical_sha256_hex, join_taint, TaintRecord, TAINT_LEVELS};
use std::collections::BTreeSet;

/// The five CaMeL taint tiers (`0..=4`), matching `TAINT_LEVELS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TaintTier {
    TrustedOperator = 0,
    UserDirect = 1,
    ZktlsAuthenticatedWeb = 2,
    UntrustedExternal = 3,
    QuarantinedConflict = 4,
}

impl TaintTier {
    /// The canonical `level_name` for this tier.
    pub fn name(&self) -> &'static str {
        TAINT_LEVELS[*self as usize]
    }

    /// Tier from a lattice index (`0..=4`); out-of-range rejects.
    pub fn from_index(level: u8) -> Option<Self> {
        Some(match level {
            0 => Self::TrustedOperator,
            1 => Self::UserDirect,
            2 => Self::ZktlsAuthenticatedWeb,
            3 => Self::UntrustedExternal,
            4 => Self::QuarantinedConflict,
            _ => return None,
        })
    }

    /// Tier from a `level_name`; unknown names reject.
    pub fn from_name(name: &str) -> Option<Self> {
        TAINT_LEVELS
            .iter()
            .position(|n| *n == name)
            .and_then(|i| Self::from_index(i as u8))
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Mint a `qor.taint.v1` record for one tool response. `allowed_readers`
/// is deduplicated and canonically ordered; `response_sha256` covers the
/// canonical response payload; `tool_def_sha256` binds the record to the
/// pinned definition the call was authorized against.
pub fn stamp_response(
    tier: TaintTier,
    allowed_readers: &BTreeSet<String>,
    tool_def_sha256: &str,
    response: &Value,
) -> Value {
    let readers: Vec<Value> = allowed_readers
        .iter()
        .map(|r| Value::String(r.clone()))
        .collect();
    Value::Object(vec![
        (
            "allowed_readers".into(),
            Value::Array(readers),
        ),
        ("level".into(), Value::Int(tier as i64)),
        (
            "level_name".into(),
            Value::String(tier.name().to_string()),
        ),
        (
            "response_sha256".into(),
            Value::String(canonical_sha256_hex(response)),
        ),
        ("schema".into(), Value::String("qor.taint.v1".into())),
        (
            "tool_def_sha256".into(),
            Value::String(tool_def_sha256.to_string()),
        ),
    ])
}

/// Full `qor.taint.v1` schema validation — stricter than the join gate:
/// every required field must be present and well-formed before a record
/// may enter the lattice or be bound to a response.
pub fn validate_taint_record(v: &Value) -> Result<(), ProxyError> {
    if v.get("schema").and_then(Value::as_str) != Some("qor.taint.v1") {
        return Err(ProxyError::Taint("schema != qor.taint.v1"));
    }
    let level = v
        .get("level")
        .and_then(Value::as_int)
        .ok_or(ProxyError::Taint("level missing"))?;
    let name = v
        .get("level_name")
        .and_then(Value::as_str)
        .ok_or(ProxyError::Taint("level_name missing"))?;
    if !(0..=4).contains(&level)
        || TaintTier::from_index(level as u8) != TaintTier::from_name(name)
        || TaintTier::from_name(name).is_none()
    {
        return Err(ProxyError::Taint("level/level_name out of range or mismatched"));
    }
    let readers = v
        .get("allowed_readers")
        .and_then(Value::as_array)
        .ok_or(ProxyError::Taint("allowed_readers missing"))?;
    let mut seen = BTreeSet::new();
    for r in readers {
        let s = r
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(ProxyError::Taint("allowed_readers item not a non-empty string"))?;
        if !seen.insert(s) {
            return Err(ProxyError::Taint("allowed_readers not unique"));
        }
    }
    for k in ["response_sha256", "tool_def_sha256"] {
        match v.get(k).and_then(Value::as_str) {
            Some(s) if is_hex64(s) => {}
            _ => return Err(ProxyError::Taint("sha256 field missing or not hex64")),
        }
    }
    Ok(())
}

/// Bind a stamped record to the response it claims and the pinned tool
/// definition it rode in on. A record whose `response_sha256` does not
/// match the payload — or whose `tool_def_sha256` is not the pinned
/// definition — is forged provenance and fails closed.
pub fn check_record_binding(
    record: &Value,
    response: &Value,
    pinned_tool_def_sha256: &str,
) -> Result<(), ProxyError> {
    validate_taint_record(record)?;
    match record.get("response_sha256").and_then(Value::as_str) {
        Some(s) if s == canonical_sha256_hex(response) => {}
        _ => return Err(ProxyError::Taint("response_sha256 does not match payload")),
    }
    match record.get("tool_def_sha256").and_then(Value::as_str) {
        Some(s) if s == pinned_tool_def_sha256 => {}
        _ => return Err(ProxyError::Taint("tool_def_sha256 does not match pin")),
    }
    Ok(())
}

/// Join provenance records for one sink argument (or one aggregated
/// flow): full-schema validation per record, then the mandate engine's
/// lattice join — `max(level)` + `allowed_readers` intersection, taint
/// never decreasing.
pub fn join_records(records: &[&Value]) -> Result<TaintRecord, ProxyError> {
    let owned: Vec<Value> = records.iter().map(|r| (*r).clone()).collect();
    for r in &owned {
        validate_taint_record(r)?;
    }
    Ok(join_taint(&owned)?)
}
