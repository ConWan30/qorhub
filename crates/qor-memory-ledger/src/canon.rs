use qor_verify_core::jcs::parse_canonical;
use qor_verify_core::{canonicalize, parse_strict, sha256_hex, Value};

use crate::error::{schema, Result};
use crate::hexutil::is_hex64;
use crate::sign::LEDGER_DOMAIN;

pub fn canonical_bytes(value: &Value) -> Vec<u8> {
    canonicalize(value)
}

pub fn parse_entry_line(line: &[u8]) -> Result<Value> {
    parse_canonical(line).map_err(|e| schema(format!("non-canonical ledger line: {e:?}")))
}

pub fn parse_json_value(raw: &[u8]) -> Result<Value> {
    parse_strict(raw).map_err(|e| schema(format!("json parse: {e:?}")))
}

/// SHA-256 of canonicalized memory content.
///
/// JSON payloads are reduced to QorHub strict JCS bytes. Non-JSON payloads
/// are hashed as exact UTF-8 / raw bytes so private stores stay byte-stable.
pub fn content_digest(payload: &[u8]) -> String {
    match parse_strict(payload) {
        Ok(value) => sha256_hex(&canonicalize(&value)),
        Err(_) => sha256_hex(payload),
    }
}

pub fn entry_hash(signed_canonical: &[u8]) -> String {
    sha256_hex(signed_canonical)
}

pub fn unsigned_message(entry: &Value) -> Result<Vec<u8>> {
    let rows = match entry {
        Value::Object(rows) => rows,
        _ => return Err(schema("entry must be an object")),
    };
    let unsigned = Value::Object(
        rows.iter()
            .filter(|(k, _)| k != "sig")
            .cloned()
            .collect(),
    );
    let mut msg = LEDGER_DOMAIN.to_vec();
    msg.extend_from_slice(&canonicalize(&unsigned));
    Ok(msg)
}

pub fn required_str<'a>(entry: &'a Value, key: &str) -> Result<&'a str> {
    entry
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| schema(format!("missing string field {key}")))
}

pub fn required_int(entry: &Value, key: &str) -> Result<i64> {
    entry
        .get(key)
        .and_then(Value::as_int)
        .ok_or_else(|| schema(format!("missing integer field {key}")))
}

pub fn required_bool(entry: &Value, key: &str) -> Result<bool> {
    match entry.get(key) {
        Some(Value::Bool(v)) => Ok(*v),
        _ => Err(schema(format!("missing boolean field {key}"))),
    }
}

pub fn optional_str<'a>(entry: &'a Value, key: &str) -> Result<Option<&'a str>> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        _ => Err(schema(format!("field {key} must be string or null"))),
    }
}

pub fn require_hex64_field(entry: &Value, key: &str) -> Result<String> {
    let s = required_str(entry, key)?;
    if !is_hex64(s) {
        return Err(schema(format!("{key} must be 64 lowercase hex")));
    }
    Ok(s.to_string())
}

pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Object(
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

pub fn s(v: impl Into<String>) -> Value {
    Value::String(v.into())
}
