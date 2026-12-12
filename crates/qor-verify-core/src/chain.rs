use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::error::VerifyError;
use crate::jcs::{canonicalize, decode_hex, parse_canonical, sha256_hex, validate_key_id, Value};

pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const LOG_DOMAIN: &[u8] = b"qorhub.log.v0.6\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoleKey {
    pub role: String,
    pub key_id: String,
}

fn required<'a>(entry: &'a Value, key: &str) -> Result<&'a Value, VerifyError> {
    entry.get(key).ok_or(VerifyError::SchemaError)
}

fn entry_hash(entry: &Value) -> String { sha256_hex(&canonicalize(entry)) }

fn unsigned_message(entry: &Value) -> Result<Vec<u8>, VerifyError> {
    let rows = match entry {
        Value::Object(rows) => rows,
        _ => return Err(VerifyError::SchemaError),
    };
    let unsigned = Value::Object(rows.iter().filter(|(k, _)| k != "sig").cloned().collect());
    let mut msg = LOG_DOMAIN.to_vec();
    msg.extend_from_slice(&canonicalize(&unsigned));
    Ok(msg)
}

/// Verify the cryptographic kernel of canonical v0.6 line bytes: strict JCS form,
/// contiguous sequence numbers, `prev_hash` linking, caller-supplied role/key binding,
/// and strict Ed25519 signatures.
///
/// This is intentionally not the full `qorhub_replay` checker. It does not validate
/// trust-root pinning or schema, entry types, `ts_ms` monotonicity, line/entry limits,
/// or the v0.6 INTERFACE gate. A missing final LF is treated as a torn tail; dropping
/// whole tail lines is outside this kernel and must be detected by the full checker.
pub fn verify_log_chain(log: &[u8], role_keys: &[RoleKey]) -> Result<Vec<String>, VerifyError> {
    if log.is_empty() { return Err(VerifyError::NoTrustRoot); }
    if !log.ends_with(b"\n") { return Err(VerifyError::TruncatedLog); }
    let lines: Vec<&[u8]> = log[..log.len() - 1].split(|b| *b == b'\n').collect();
    let mut hashes = Vec::with_capacity(lines.len());
    let mut previous = String::from(ZERO_HASH);
    for (index, line) in lines.iter().enumerate() {
        let entry = parse_canonical(line).map_err(|e| match e {
            VerifyError::CrForbidden => VerifyError::CrInLog,
            VerifyError::NonCanonicalBytes => VerifyError::NonCanonicalLine,
            VerifyError::JsonParseError => VerifyError::ParseError,
            other => other,
        })?;
        if required(&entry, "schema_version")?.as_str() != Some("qorhub.log.v0.6") {
            return Err(VerifyError::SchemaError);
        }
        if required(&entry, "seq")?.as_int() != Some(index as i64) { return Err(VerifyError::SeqGap); }
        if required(&entry, "prev_hash")?.as_str() != Some(previous.as_str()) { return Err(VerifyError::PrevHashMismatch); }
        let role = required(&entry, "role")?.as_str().ok_or(VerifyError::SchemaError)?;
        let key_id = required(&entry, "key_id")?.as_str().ok_or(VerifyError::SchemaError)?;
        validate_key_id(key_id)?;
        if !role_keys.iter().any(|rk| rk.role == role && rk.key_id == key_id) { return Err(VerifyError::RoleKeyMismatch); }
        let sig_hex = required(&entry, "sig")?.as_str().ok_or(VerifyError::SchemaError)?;
        let sig_bytes = decode_hex(sig_hex, 64).ok_or(VerifyError::BadSignature)?;
        let key_bytes = decode_hex(&key_id[8..], 32).ok_or(VerifyError::BadKeyId)?;
        let key_array: [u8; 32] = key_bytes.try_into().map_err(|_| VerifyError::BadKeyId)?;
        let key = VerifyingKey::from_bytes(&key_array).map_err(|_| VerifyError::BadKeyId)?;
        let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| VerifyError::BadSignature)?;
        let sig = Signature::from_bytes(&sig_array);
        let msg = unsigned_message(&entry)?;
        key.verify_strict(&msg, &sig).map_err(|_| VerifyError::BadSignature)?;
        let hash = entry_hash(&entry);
        previous = hash.clone();
        hashes.push(hash);
    }
    if hashes.is_empty() { return Err(VerifyError::NoTrustRoot); }
    Ok(hashes)
}
