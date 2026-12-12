use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::VerifyError;
use crate::jcs::{canonicalize, parse_canonical, parse_strict, sha256_hex, validate_key_id, Value};

pub const HOP_ROLES: [&str; 8] = ["BROKER", "GATE", "RUNNER", "MANAGER", "TEST_AUTHOR", "BUILDER", "REVIEWER", "ARBITER"];

fn lowercase_hex_digit(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        _ => None,
    }
}

fn hex_lower(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 2);
    if !data.len().is_multiple_of(2) { return None; }
    for pair in data.as_chunks::<2>().0 {
        let hi = lowercase_hex_digit(pair[0])?;
        let lo = lowercase_hex_digit(pair[1])?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn result(id: &str, status: &str, code: &str, output: Option<String>, verdict: Option<String>) -> Value {
    Value::Object(Vec::from([
        (String::from("id"), Value::String(id.into())),
        (String::from("status"), Value::String(status.into())),
        (String::from("code"), Value::String(code.into())),
        (String::from("output_sha256"), output.map(Value::String).unwrap_or(Value::Null)),
        (String::from("verdict"), verdict.map(Value::String).unwrap_or(Value::Null)),
    ]))
}

fn refuse(id: &str, err: VerifyError) -> Value { result(id, "REFUSE", err.code(), None, None) }
fn accept(id: &str, output: Option<String>, verdict: Option<String>) -> Value { result(id, "ACCEPT", "OK", output, verdict) }

const VERDICTS: [&str; 7] = ["ACCEPT", "HOLD", "REFUSE", "REJECT", "INCOMPLETE", "PARTIAL", "ERROR"];

fn canonical_exit_code_key(key: &str) -> bool {
    if key == "0" { return true; }
    let digits = key.strip_prefix('-').unwrap_or(key);
    !digits.is_empty()
        && digits.len() <= 6
        && digits.as_bytes()[0] != b'0'
        && digits.bytes().all(|b| b.is_ascii_digit())
}

fn validate_verdict_map(map: &Value) -> Result<&[(String, Value)], VerifyError> {
    let Value::Object(rows) = map else { return Err(VerifyError::ContractSchemaInvalid); };
    if rows.is_empty() { return Err(VerifyError::ContractBadExitCode); }
    for (key, verdict) in rows {
        if !canonical_exit_code_key(key) { return Err(VerifyError::ContractBadExitCode); }
        let Some(v) = verdict.as_str() else { return Err(VerifyError::ContractBadVerdict); };
        if !VERDICTS.contains(&v) { return Err(VerifyError::ContractBadVerdict); }
    }
    Ok(rows)
}

fn map_verdict(map: &Value, exit_code: &Value) -> Result<String, VerifyError> {
    let rows = validate_verdict_map(map)?;
    let Some(code) = exit_code.as_int() else { return Err(VerifyError::ContractBadExitCode); };
    let key = code.to_string();
    match rows.iter().find(|(k, _)| *k == key).and_then(|(_, v)| v.as_str()) {
        Some(v) => Ok(v.into()),
        None => Err(VerifyError::VerdictUnmappedExit),
    }
}

pub fn evaluate_vector(vec: &Value) -> Value {
    let id = vec.get("id").and_then(Value::as_str).unwrap_or("");
    let kind = vec.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "jcs_canon" => {
            let Some(hex) = vec.get("input_hex").and_then(Value::as_str) else { return refuse(id, VerifyError::JsonParseError); };
            let Some(raw) = hex_lower(hex.as_bytes()) else { return refuse(id, VerifyError::JsonParseError); };
            match parse_strict(&raw) {
                Ok(v) => accept(id, Some(sha256_hex(&canonicalize(&v))), None),
                Err(e) => refuse(id, e),
            }
        }
        "jcs_strict_bytes" => {
            let Some(hex) = vec.get("input_hex").and_then(Value::as_str) else { return refuse(id, VerifyError::JsonParseError); };
            let Some(raw) = hex_lower(hex.as_bytes()) else { return refuse(id, VerifyError::JsonParseError); };
            match parse_canonical(&raw) {
                Ok(_) => accept(id, Some(sha256_hex(&raw)), None),
                Err(e) => refuse(id, e),
            }
        }
        "key_id_check" => {
            let Some(key) = vec.get("key_id").and_then(Value::as_str) else { return refuse(id, VerifyError::BadKeyId); };
            match validate_key_id(key) {
                Ok(()) => accept(id, Some(sha256_hex(key.as_bytes())), None),
                Err(e) => refuse(id, e),
            }
        }
        "verdict_map_check" => {
            let Some(map) = vec.get("verdict_map") else { return refuse(id, VerifyError::ContractSchemaInvalid); };
            let Some(code) = vec.get("exit_code") else { return refuse(id, VerifyError::ContractBadExitCode); };
            match map_verdict(map, code) {
                Ok(v) => accept(id, None, Some(v)),
                Err(e) => refuse(id, e),
            }
        }
        "pin_expiry_check" => {
            let valid = vec.get("valid_until_ms").and_then(Value::as_int);
            let now = vec.get("now_ms").and_then(Value::as_int);
            match (valid, now) {
                (Some(valid), Some(now)) if valid >= 0 && now >= 0 => {
                    if now <= valid { accept(id, None, None) } else { refuse(id, VerifyError::ContractPinExpired) }
                }
                _ => refuse(id, VerifyError::ContractPinInvalid),
            }
        }
        "hop_role_check" => {
            let Some(role_value) = vec.get("role") else { return refuse(id, VerifyError::RoleKeyMismatch); };
            let Some(role) = role_value.as_str() else { return refuse(id, VerifyError::ContractSchemaInvalid); };
            let bytes = role.as_bytes();
            let well_formed = !bytes.is_empty()
                && bytes.len() <= 32
                && bytes[0].is_ascii_uppercase()
                && bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-');
            if !well_formed { return refuse(id, VerifyError::ContractSchemaInvalid); }
            if HOP_ROLES.contains(&role) { accept(id, None, None) } else { refuse(id, VerifyError::RoleKeyMismatch) }
        }
        _ => refuse(id, VerifyError::SchemaError),
    }
}

fn expected_matches(vec: &Value, actual: &Value) -> bool {
    let Some(exp) = vec.get("expected") else { return false; };
    for key in ["status", "code", "output_sha256", "verdict"] {
        if exp.get(key) != actual.get(key) { return false; }
    }
    true
}

/// Execute the pinned conformance document and return canonical result bytes plus pass count.
pub fn run_vector_document(raw: &[u8]) -> Result<(Vec<u8>, usize, usize), VerifyError> {
    let doc = parse_canonical(raw)?;
    if doc.get("schema").and_then(Value::as_str) != Some("qorhub.vectors.v0") { return Err(VerifyError::SchemaError); }
    let vectors = doc.get("vectors").and_then(Value::as_array).ok_or(VerifyError::SchemaError)?;
    let mut rows = Vec::new();
    let mut passed = 0usize;
    for vec in vectors {
        let row = evaluate_vector(vec);
        if expected_matches(vec, &row) { passed += 1; }
        rows.push(row);
    }
    let result_doc = Value::Object(Vec::from([
        (String::from("schema"), Value::String("qorhub.vectors.result.v0".into())),
        (String::from("vectors_schema"), Value::String("qorhub.vectors.v0".into())),
        (String::from("vectors_sha256"), Value::String(sha256_hex(raw))),
        (String::from("byte_rule"), Value::String("jcs-strict-v1".into())),
        (String::from("key_id_format"), Value::String("ed25519:<64-hex>".into())),
        (String::from("results"), Value::Array(rows)),
    ]));
    Ok((canonicalize(&result_doc), passed, vectors.len()))
}

/// Validate an exit-code map represented as key/value rows. This is shared by callers
/// rather than duplicating the fail-closed mapping predicate.
pub fn map_exit_code(rows: &[(String, String)], exit_code: i64) -> Result<String, VerifyError> {
    let map = Value::Object(rows.iter().cloned().map(|(k, v)| (k, Value::String(v))).collect());
    map_verdict(&map, &Value::Int(exit_code))
}

pub fn verdict_map_rows(map: &BTreeMap<String, String>) -> Vec<(String, String)> {
    map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}
