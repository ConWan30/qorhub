use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::error::VerifyError;
use crate::jcs::{canonicalize, decode_hex, parse_strict, sha256_hex, Value};
use crate::keys::{parse_ed25519_pubkey_hex, scan_secrets};

pub const HASH_STAMP_SCHEMA_V1: &str = "qortime.aux.hash_stamp.v1";
pub const HASH_STAMP_SERVICE: &str = "qortime-aux-hash-stamp";
pub const HASH_STAMP_ALG: &str = "Ed25519";
pub const HASH_STAMP_CLAIMS: &str = "Auxiliary hash-only timestamp: records when this QorTime service observed these SHA-256 digests. Not a referee match ruling, no \u{67}old, and does not establish capture validity or who held the controller.";

pub const HASH_STAMP_ID_LABEL: &[u8] = b"QORTIME-AUX-STAMP-ID-v1";
pub const HASH_STAMP_SIG_LABEL: &[u8] = b"QORTIME-AUX-HASH-STAMP-v1";

const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;
const MAX_CHUNKS: i64 = 10_000_000;

const TOP_KEYS: &[&str] = &[
    "public_key",
    "schema",
    "sig",
    "stamp_id",
    "unsigned_payload",
];

const PAYLOAD_KEYS: &[&str] = &[
    "alg",
    "claims",
    "client_nonce",
    "digests",
    "issued_wall_ms",
    "key_id",
    "ledger_seq",
    "prev_ledger_sha256",
    "schema",
    "service",
];

const DIGEST_KEYS: &[&str] = &[
    "hand_timeline_head",
    "hand_timeline_sha256",
    "frame_chain_head",
    "receipt_sha256",
    "chunks",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HashStampSummary {
    pub schema: String,
    pub stamp_id: String,
    pub stamp_jcs_sha256: String,
    pub key_id: String,
    pub public_key: String,
    pub service: String,
    pub claims: String,
    pub issued_wall_ms: i64,
    pub ledger_seq: i64,
    pub hand_timeline_head: String,
    pub hand_timeline_sha256: String,
    pub frame_chain_head: Option<String>,
    pub receipt_sha256: Option<String>,
    pub chunks: Option<i64>,
}

pub fn frame_domain_message(label: &[u8], data: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let total = 8usize
        .checked_add(label.len())
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(data.len()))
        .ok_or(VerifyError::IntOutOfRange)?;
    let label_len = u64::try_from(label.len()).map_err(|_| VerifyError::IntOutOfRange)?;
    let data_len = u64::try_from(data.len()).map_err(|_| VerifyError::IntOutOfRange)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&label_len.to_be_bytes());
    out.extend_from_slice(label);
    out.extend_from_slice(&data_len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

fn check_closed_keys(rows: &[(String, Value)], allowed: &[&str]) -> bool {
    rows.iter().all(|(k, _)| allowed.contains(&k.as_str()))
}

fn hex_str<'a>(v: &'a Value, key: &str, bytes: usize) -> Result<&'a str, VerifyError> {
    let s = v
        .get(key)
        .and_then(Value::as_str)
        .ok_or(VerifyError::HashStampSchemaInvalid)?;
    if decode_hex(s, bytes).is_none() {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    Ok(s)
}

fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, VerifyError> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or(VerifyError::HashStampSchemaInvalid)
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

pub(crate) fn verify_hash_stamp_v1_value(
    root: &Value,
    pinned_pubkey_hex: &str,
) -> Result<HashStampSummary, VerifyError> {
    let pub_arr = parse_ed25519_pubkey_hex(pinned_pubkey_hex)?;
    let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|_| VerifyError::PinnedPubkeyInvalid)?;

    let Value::Object(top_rows) = root else {
        return Err(VerifyError::HashStampSchemaInvalid);
    };
    if top_rows.len() != TOP_KEYS.len() || !check_closed_keys(top_rows, TOP_KEYS) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }

    if req_str(root, "schema")? != HASH_STAMP_SCHEMA_V1 {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let public_key = hex_str(root, "public_key", 32)?;
    let sig_hex = hex_str(root, "sig", 64)?;
    let stamp_id = hex_str(root, "stamp_id", 32)?;

    if public_key != pinned_pubkey_hex {
        return Err(VerifyError::RoleKeyMismatch);
    }

    let unsigned_payload = root
        .get("unsigned_payload")
        .ok_or(VerifyError::HashStampSchemaInvalid)?;
    let Value::Object(payload_rows) = unsigned_payload else {
        return Err(VerifyError::HashStampSchemaInvalid);
    };
    if payload_rows.len() != PAYLOAD_KEYS.len() || !check_closed_keys(payload_rows, PAYLOAD_KEYS) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }

    if req_str(unsigned_payload, "alg")? != HASH_STAMP_ALG {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let service = req_str(unsigned_payload, "service")?;
    if service != HASH_STAMP_SERVICE {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    if req_str(unsigned_payload, "schema")? != HASH_STAMP_SCHEMA_V1 {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let claims = req_str(unsigned_payload, "claims")?;
    if claims != HASH_STAMP_CLAIMS {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let _client_nonce = hex_str(unsigned_payload, "client_nonce", 32)?;
    let _prev_ledger = hex_str(unsigned_payload, "prev_ledger_sha256", 32)?;

    let key_id = req_str(unsigned_payload, "key_id")?;
    let expected_key_id = &sha256_hex(&pub_arr)[..16];
    if decode_hex(key_id, 8).is_none() || key_id != expected_key_id {
        return Err(VerifyError::BadKeyId);
    }

    let issued_wall_ms = unsigned_payload
        .get("issued_wall_ms")
        .and_then(Value::as_int)
        .ok_or(VerifyError::HashStampSchemaInvalid)?;
    if !(0..=SAFE_INT_MAX).contains(&issued_wall_ms) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let ledger_seq = unsigned_payload
        .get("ledger_seq")
        .and_then(Value::as_int)
        .ok_or(VerifyError::HashStampSchemaInvalid)?;
    if !(0..=SAFE_INT_MAX).contains(&ledger_seq) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }

    let digests = unsigned_payload
        .get("digests")
        .ok_or(VerifyError::HashStampSchemaInvalid)?;
    let Value::Object(digest_rows) = digests else {
        return Err(VerifyError::HashStampSchemaInvalid);
    };
    if !check_closed_keys(digest_rows, DIGEST_KEYS) {
        return Err(VerifyError::HashStampSchemaInvalid);
    }
    let hand_timeline_head = hex_str(digests, "hand_timeline_head", 32)?;
    let hand_timeline_sha256 = hex_str(digests, "hand_timeline_sha256", 32)?;
    let frame_chain_head = opt_hex_str(digests, "frame_chain_head", 32)?;
    let receipt_sha256 = opt_hex_str(digests, "receipt_sha256", 32)?;
    let chunks = match digests.get("chunks") {
        None => None,
        Some(Value::Int(c)) if (0..=MAX_CHUNKS).contains(c) => Some(*c),
        Some(_) => return Err(VerifyError::HashStampSchemaInvalid),
    };

    let u_bytes = canonicalize(unsigned_payload);
    let id_msg = frame_domain_message(HASH_STAMP_ID_LABEL, &u_bytes)?;
    let expected_stamp_id = sha256_hex(&id_msg);
    if stamp_id != expected_stamp_id {
        return Err(VerifyError::StampIdMismatch);
    }

    let sig_bytes = decode_hex(sig_hex, 64).ok_or(VerifyError::HashStampSchemaInvalid)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| VerifyError::BadSignature)?;
    let signature = Signature::from_bytes(&sig_arr);
    let sig_msg = frame_domain_message(HASH_STAMP_SIG_LABEL, &u_bytes)?;
    vk.verify_strict(&sig_msg, &signature)
        .map_err(|_| VerifyError::BadSignature)?;

    let stamp_jcs_sha256 = sha256_hex(&canonicalize(root));

    Ok(HashStampSummary {
        schema: String::from(HASH_STAMP_SCHEMA_V1),
        stamp_id: String::from(stamp_id),
        stamp_jcs_sha256,
        key_id: String::from(key_id),
        public_key: String::from(public_key),
        service: String::from(service),
        claims: String::from(claims),
        issued_wall_ms,
        ledger_seq,
        hand_timeline_head: String::from(hand_timeline_head),
        hand_timeline_sha256: String::from(hand_timeline_sha256),
        frame_chain_head,
        receipt_sha256,
        chunks,
    })
}

pub fn verify_hash_stamp_v1(
    stamp_json: &str,
    pinned_pubkey_hex: &str,
) -> Result<HashStampSummary, VerifyError> {
    let _pub_arr = parse_ed25519_pubkey_hex(pinned_pubkey_hex)?;
    let root = parse_strict(stamp_json.as_bytes())?;
    scan_secrets(&root)?;
    verify_hash_stamp_v1_value(&root, pinned_pubkey_hex)
}
