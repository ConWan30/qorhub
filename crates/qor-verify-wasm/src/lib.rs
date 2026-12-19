#![forbid(unsafe_code)]

pub mod blast_radius;

use qor_verify_core::jcs::{
    canonicalize, decode_hex, parse_strict, sha256_hex, validate_key_id, Value,
};
use qor_verify_core::vectors::run_vector_document;
use qor_verify_core::{
    verify_bundle_v1 as verify_bundle_v1_core, verify_hash_stamp_v1 as verify_hash_stamp_v1_core,
    verify_log_chain as verify_log_chain_core, verify_receipt_v0 as verify_receipt_v0_core,
    verify_sidecar_v1 as verify_sidecar_v1_core, ReceiptVerdict, RoleKey, VerifyError,
};
use wasm_bindgen::prelude::*;

fn obj(rows: Vec<(&str, Value)>) -> Value {
    Value::Object(rows.into_iter().map(|(k, v)| (String::from(k), v)).collect())
}

fn emit(value: &Value) -> String {
    match String::from_utf8(canonicalize(value)) {
        Ok(text) => text,
        Err(_) => String::from("{\"code\":\"JSON_PARSE_ERROR\",\"ok\":false}"),
    }
}

fn error_value(code: &str) -> Value {
    obj(vec![
        ("code", Value::String(code.into())),
        ("ok", Value::Bool(false)),
    ])
}

fn canonicalize_impl(input: &str) -> Value {
    match parse_strict(input.as_bytes()) {
        Ok(value) => match String::from_utf8(canonicalize(&value)) {
            Ok(canonical) => obj(vec![
                ("canonical", Value::String(canonical)),
                ("ok", Value::Bool(true)),
            ]),
            Err(_) => error_value(VerifyError::JsonParseError.code()),
        },
        Err(err) => error_value(err.code()),
    }
}

fn role_key(role: &str, key_id: &str) -> Option<RoleKey> {
    if validate_key_id(key_id).is_ok() {
        Some(RoleKey {
            role: role.into(),
            key_id: key_id.into(),
        })
    } else {
        None
    }
}

fn push_unique(keys: &mut Vec<RoleKey>, role: &str, key_id: &str) {
    if let Some(key) = role_key(role, key_id) {
        if !keys
            .iter()
            .any(|old| old.role == key.role && old.key_id == key.key_id)
        {
            keys.push(key);
        }
    }
}

/// Extract the self-described role/key table for the one-string convenience binding.
///
/// A trust-root `body.roles` table is preferred because it matches the Python checker's
/// role binding. If the field is present but no row is usable, fail closed instead of
/// silently trusting per-entry keys. Simple kernel fixtures without that table fall back
/// to the role/key pairs embedded in entries. This is not a caller-supplied trust decision.
fn embedded_role_keys(log: &str) -> Result<Vec<RoleKey>, VerifyError> {
    let mut table_keys = Vec::new();
    let mut roles_present = false;
    let mut roles_shape_valid = false;
    let mut lines = log.split('\n').filter(|line| !line.is_empty());
    if let Some(first) = lines.next() {
        if let Ok(entry) = parse_strict(first.as_bytes()) {
            if let Some(roles_value) = entry.get("body").and_then(|b| b.get("roles")) {
                roles_present = true;
                if let Some(roles) = roles_value.as_array() {
                    roles_shape_valid = true;
                    for row in roles {
                        if let (Some(role), Some(key_id)) = (
                            row.get("role").and_then(Value::as_str),
                            row.get("key_id").and_then(Value::as_str),
                        ) {
                            push_unique(&mut table_keys, role, key_id);
                        }
                    }
                }
            }
        }
    }
    if roles_present {
        if roles_shape_valid && !table_keys.is_empty() {
            return Ok(table_keys);
        }
        return Err(VerifyError::SchemaError);
    }

    let mut keys = Vec::new();
    for line in log.split('\n').filter(|line| !line.is_empty()) {
        if let Ok(entry) = parse_strict(line.as_bytes()) {
            if let (Some(role), Some(key_id)) = (
                entry.get("role").and_then(Value::as_str),
                entry.get("key_id").and_then(Value::as_str),
            ) {
                push_unique(&mut keys, role, key_id);
            }
        }
    }
    Ok(keys)
}

fn verify_success(hashes: Vec<String>, scope: &str, trust: &str) -> Value {
    let entries = i64::try_from(hashes.len()).unwrap_or(i64::MAX);
    obj(vec![
        ("entries", Value::Int(entries)),
        (
            "hashes",
            Value::Array(hashes.into_iter().map(Value::String).collect()),
        ),
        ("ok", Value::Bool(true)),
        ("scope", Value::String(scope.into())),
        ("trust", Value::String(trust.into())),
    ])
}

fn verify_impl(log: &str) -> Value {
    let keys = match embedded_role_keys(log) {
        Ok(keys) => keys,
        Err(err) => return error_value(err.code()),
    };
    match verify_log_chain_core(log.as_bytes(), &keys) {
        Ok(hashes) => verify_success(hashes, "cryptographic-chain-only", "self-described"),
        Err(err) => error_value(err.code()),
    }
}

fn pinned_role_keys(pinned_json: &str) -> Result<Vec<RoleKey>, VerifyError> {
    let value = parse_strict(pinned_json.as_bytes())?;
    let rows = value.as_array().ok_or(VerifyError::SchemaError)?;
    if rows.is_empty() {
        return Err(VerifyError::RoleKeyMismatch);
    }
    let mut keys = Vec::new();
    for row in rows {
        let role = row
            .get("role")
            .and_then(Value::as_str)
            .ok_or(VerifyError::SchemaError)?;
        let key_id = row
            .get("key_id")
            .and_then(Value::as_str)
            .ok_or(VerifyError::SchemaError)?;
        validate_key_id(key_id)?;
        push_unique(&mut keys, role, key_id);
    }
    if keys.is_empty() {
        Err(VerifyError::RoleKeyMismatch)
    } else {
        Ok(keys)
    }
}

fn verify_pinned_impl(log: &str, pinned_json: &str) -> Value {
    let keys = match pinned_role_keys(pinned_json) {
        Ok(keys) => keys,
        Err(err) => return error_value(err.code()),
    };
    match verify_log_chain_core(log.as_bytes(), &keys) {
        Ok(hashes) => verify_success(hashes, "cryptographic-chain-only", "caller-pinned"),
        Err(err) => error_value(err.code()),
    }
}

fn vectors_impl(vectors_json: &str) -> Value {
    match run_vector_document(vectors_json.as_bytes()) {
        Ok((result_bytes, passed, total)) => {
            let failed = total.saturating_sub(passed);
            let ok = total != 0 && failed == 0;
            let mut rows = vec![
                ("digest", Value::String(sha256_hex(&result_bytes))),
                (
                    "failed",
                    Value::Int(i64::try_from(failed).unwrap_or(i64::MAX)),
                ),
                ("ok", Value::Bool(ok)),
                (
                    "passed",
                    Value::Int(i64::try_from(passed).unwrap_or(i64::MAX)),
                ),
                (
                    "total",
                    Value::Int(i64::try_from(total).unwrap_or(i64::MAX)),
                ),
            ];
            if total == 0 {
                rows.push(("code", Value::String("CONTRACT_SCHEMA_INVALID".into())));
            } else if failed != 0 {
                rows.push(("code", Value::String("VECTORS_MISMATCH".into())));
            }
            obj(rows)
        }
        Err(err) => error_value(err.code()),
    }
}

/// Canonicalize strict JSON with qor-verify-core and return a canonical JSON result object.
#[wasm_bindgen]
pub fn canonicalize_jcs(input: &str) -> String {
    emit(&canonicalize_impl(input))
}

/// Verify the self-described cryptographic v0.6 chain kernel.
///
/// This is partial replay only. It does not validate trust-root pinning, full entry
/// schema, timestamps, limits, or the v0.6 interface gate, and it must not be shown as
/// an operational acceptance result.
#[wasm_bindgen]
pub fn verify_log_chain(log_jsonl: &str) -> String {
    emit(&verify_impl(log_jsonl))
}

/// Verify a chain against caller-pinned role/key bindings.
///
/// `pinned_role_keys_json` must be a non-empty JSON array of objects with string `role`
/// and `key_id` fields, for example `[{"role":"RUNNER","key_id":"ed25519:..."}]`.
/// This remains partial cryptographic-chain replay, but the signer binding is caller-pinned
/// rather than self-described.
#[wasm_bindgen]
pub fn verify_log_chain_pinned(log_jsonl: &str, pinned_role_keys_json: &str) -> String {
    emit(&verify_pinned_impl(log_jsonl, pinned_role_keys_json))
}

/// Run a qorhub.vectors.v0 document and return digest/counts as a canonical JSON object.
#[wasm_bindgen]
pub fn run_conformance_vectors(vectors_json: &str) -> String {
    emit(&vectors_impl(vectors_json))
}

fn verify_sidecar_impl(
    sidecar_json: &str,
    expected_parent_sha256: &str,
    pinned_pubkey_hex: &str,
) -> Value {
    match verify_sidecar_v1_core(sidecar_json, expected_parent_sha256, pinned_pubkey_hex) {
        Ok(summary) => {
            let summary_obj = obj(vec![
                ("abstain_count", Value::Int(i64::from(summary.abstain_count))),
                ("fail_count", Value::Int(i64::from(summary.fail_count))),
                ("key_id", Value::String(summary.key_id)),
                (
                    "not_scorable_count",
                    Value::Int(i64::from(summary.not_scorable_count)),
                ),
                (
                    "parent_receipt_jcs_sha256",
                    Value::String(summary.parent_receipt_jcs_sha256),
                ),
                ("pass_count", Value::Int(i64::from(summary.pass_count))),
                (
                    "sidecar_jcs_sha256",
                    Value::String(summary.sidecar_jcs_sha256),
                ),
                ("verdict", Value::String(summary.verdict.as_str().into())),
            ]);
            obj(vec![
                ("ok", Value::Bool(true)),
                ("summary", summary_obj),
                ("verdict", Value::String(summary.verdict.as_str().into())),
            ])
        }
        Err(err) => obj(vec![
            ("error_code", Value::String(err.code().into())),
            ("message", Value::String(err.code().into())),
            ("ok", Value::Bool(false)),
        ]),
    }
}

/// Verify a qortrio.sidecar.v1 JSON document against caller-pinned parent hash and Ed25519 pubkey.
#[wasm_bindgen]
pub fn verify_sidecar_v1(
    sidecar_json: &str,
    expected_parent_sha256: &str,
    pinned_pubkey_hex: &str,
) -> String {
    emit(&verify_sidecar_impl(
        sidecar_json,
        expected_parent_sha256,
        pinned_pubkey_hex,
    ))
}

struct ReceiptPins {
    referee: Option<[u8; 32]>,
    players: Vec<(String, [u8; 32])>,
}

fn decode_pubkey_hex_32(hex: &str) -> Result<[u8; 32], VerifyError> {
    decode_hex(hex, 32)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(VerifyError::PinnedPubkeyInvalid)
}

fn parse_receipt_pins(pins_json: &str) -> Result<ReceiptPins, VerifyError> {
    let value = parse_strict(pins_json.as_bytes())?;
    let Value::Object(rows) = &value else {
        return Err(VerifyError::SchemaError);
    };
    for (key, _) in rows {
        if key != "referee" && key != "players" {
            return Err(VerifyError::SchemaError);
        }
    }

    let referee = match value.get("referee") {
        None | Some(Value::Null) => None,
        Some(Value::String(hex)) => Some(decode_pubkey_hex_32(hex)?),
        Some(_) => return Err(VerifyError::SchemaError),
    };

    let mut players: Vec<(String, [u8; 32])> = Vec::new();
    if let Some(players_val) = value.get("players") {
        let items = players_val.as_array().ok_or(VerifyError::SchemaError)?;
        for item in items {
            let Value::Object(entry_rows) = item else {
                return Err(VerifyError::SchemaError);
            };
            if entry_rows.len() != 2 {
                return Err(VerifyError::SchemaError);
            }
            let handle = item
                .get("handle")
                .and_then(Value::as_str)
                .ok_or(VerifyError::SchemaError)?;
            if handle.trim().is_empty() {
                return Err(VerifyError::SchemaError);
            }
            if players.iter().any(|(existing, _)| existing == handle) {
                return Err(VerifyError::SchemaError);
            }
            let pubkey_hex = item
                .get("pubkey")
                .and_then(Value::as_str)
                .ok_or(VerifyError::SchemaError)?;
            let pubkey = decode_pubkey_hex_32(pubkey_hex)?;
            players.push((String::from(handle), pubkey));
        }
    }

    if referee.is_none() && players.is_empty() {
        return Err(VerifyError::NoTrustRoot);
    }

    Ok(ReceiptPins { referee, players })
}

fn verify_receipt_v0_pinned_impl(receipt_json: &str, pins_json: &str) -> Value {
    let pins = match parse_receipt_pins(pins_json) {
        Ok(pins) => pins,
        Err(err) => return error_value(err.code()),
    };
    let player_refs: Vec<(&str, [u8; 32])> = pins
        .players
        .iter()
        .map(|(handle, key)| (handle.as_str(), *key))
        .collect();
    match verify_receipt_v0_core(receipt_json.as_bytes(), pins.referee.as_ref(), &player_refs) {
        Ok(summary) => {
            let verdict_str = match summary.verdict {
                ReceiptVerdict::Pass => "PASS",
                ReceiptVerdict::Fail => "FAIL",
            };
            let mut rows = vec![
                ("match_id", Value::String(summary.match_id)),
                ("ok", Value::Bool(summary.verdict == ReceiptVerdict::Pass)),
                (
                    "receipt_jcs_sha256",
                    Value::String(summary.receipt_jcs_sha256),
                ),
                ("schema", Value::String(summary.schema)),
                (
                    "scope",
                    Value::String(String::from("receipt-signatures-only")),
                ),
                ("trust", Value::String(String::from("caller-pinned"))),
                ("verdict", Value::String(String::from(verdict_str))),
                (
                    "verified_signers",
                    Value::Array(
                        summary
                            .verified_signers
                            .into_iter()
                            .map(Value::String)
                            .collect(),
                    ),
                ),
            ];
            if let Some(reason) = summary.reason {
                rows.push(("reason", Value::String(reason)));
            }
            obj(rows)
        }
        Err(err) => error_value(err.code()),
    }
}

/// Verify a `qor-receipt/v0` envelope against caller-pinned referee and/or player public keys.
///
/// `pins_json` must be a strict JSON object with optional `"referee"` (64-char lowercase hex
/// pubkey or `null`) and optional `"players"` (array of `{"handle":"...","pubkey":"<64-hex>"}`),
/// containing at least one trust root. Returns canonical JCS JSON; checks envelope signatures
/// only (`scope: "receipt-signatures-only"`).
#[wasm_bindgen]
pub fn verify_receipt_v0_pinned(receipt_json: &str, pins_json: &str) -> String {
    emit(&verify_receipt_v0_pinned_impl(receipt_json, pins_json))
}

fn verify_hash_stamp_v1_pinned_impl(stamp_json: &str, pinned_pubkey_hex: &str) -> Value {
    match verify_hash_stamp_v1_core(stamp_json, pinned_pubkey_hex) {
        Ok(summary) => {
            let mut rows = vec![
                ("claims", Value::String(summary.claims)),
                ("hand_timeline_head", Value::String(summary.hand_timeline_head)),
                (
                    "hand_timeline_sha256",
                    Value::String(summary.hand_timeline_sha256),
                ),
                ("issued_wall_ms", Value::Int(summary.issued_wall_ms)),
                ("key_id", Value::String(summary.key_id)),
                ("ledger_seq", Value::Int(summary.ledger_seq)),
                ("ok", Value::Bool(true)),
                ("public_key", Value::String(summary.public_key)),
                ("schema", Value::String(summary.schema)),
                ("scope", Value::String(String::from("hash-stamp-only"))),
                ("service", Value::String(summary.service)),
                ("stamp_id", Value::String(summary.stamp_id)),
                ("stamp_jcs_sha256", Value::String(summary.stamp_jcs_sha256)),
                ("trust", Value::String(String::from("caller-pinned"))),
                ("verdict", Value::String(String::from("PASS"))),
            ];
            if let Some(frame_head) = summary.frame_chain_head {
                rows.push(("frame_chain_head", Value::String(frame_head)));
            }
            if let Some(receipt_sha) = summary.receipt_sha256 {
                rows.push(("receipt_sha256", Value::String(receipt_sha)));
            }
            if let Some(chunks) = summary.chunks {
                rows.push(("chunks", Value::Int(chunks)));
            }
            obj(rows)
        }
        Err(err) => error_value(err.code()),
    }
}

/// Verify a `qortime.aux.hash_stamp.v1` auxiliary timestamp against a caller-pinned pubkey.
#[wasm_bindgen]
pub fn verify_hash_stamp_v1_pinned(stamp_json: &str, pinned_pubkey_hex: &str) -> String {
    emit(&verify_hash_stamp_v1_pinned_impl(
        stamp_json,
        pinned_pubkey_hex,
    ))
}

fn verify_bundle_v1_pinned_impl(bundle_json: &str, manifest_json: &str) -> Value {
    match verify_bundle_v1_core(bundle_json, manifest_json) {
        Ok(summary) => {
            let mut rows = vec![
                ("bundle_jcs_sha256", Value::String(summary.bundle_jcs_sha256)),
                ("kind", Value::String(summary.kind)),
                (
                    "manifest_jcs_sha256",
                    Value::String(summary.manifest_jcs_sha256),
                ),
                ("manifest_label", Value::String(summary.manifest_label)),
                ("ok", Value::Bool(true)),
                ("schema", Value::String(summary.schema)),
                ("scope", Value::String(summary.scope)),
                ("trust", Value::String(String::from("caller-pinned"))),
                ("verdict", Value::String(summary.verdict)),
            ];
            if let Some(bundle_id) = summary.bundle_id {
                rows.push(("bundle_id", Value::String(bundle_id)));
            }
            if let Some(created_ms) = summary.created_ms {
                rows.push(("created_ms", Value::Int(created_ms)));
            }
            if let Some(match_id) = summary.match_id {
                rows.push(("match_id", Value::String(match_id)));
            }
            if let Some(receipt_sha) = summary.receipt_jcs_sha256 {
                rows.push(("receipt_jcs_sha256", Value::String(receipt_sha)));
            }
            if let Some(signers) = summary.verified_signers {
                rows.push((
                    "verified_signers",
                    Value::Array(signers.into_iter().map(Value::String).collect()),
                ));
            }
            if let Some(sidecar_sha) = summary.sidecar_jcs_sha256 {
                rows.push(("sidecar_jcs_sha256", Value::String(sidecar_sha)));
            }
            if let Some(sidecar_verdict) = summary.sidecar_verdict {
                rows.push(("sidecar_verdict", Value::String(sidecar_verdict)));
            }
            if let Some(entries) = summary.entries {
                rows.push((
                    "entries",
                    Value::Int(i64::try_from(entries).unwrap_or(i64::MAX)),
                ));
            }
            if let Some(log_head) = summary.log_head_sha256 {
                rows.push(("log_head_sha256", Value::String(log_head)));
            }
            if let Some(commit_sha) = summary.commit_sha {
                rows.push(("commit_sha", Value::String(commit_sha)));
            }
            if let Some(stamp_id) = summary.stamp_id {
                rows.push(("stamp_id", Value::String(stamp_id)));
            }
            if let Some(stamp_sha) = summary.stamp_jcs_sha256 {
                rows.push(("stamp_jcs_sha256", Value::String(stamp_sha)));
            }
            obj(rows)
        }
        Err(err) => error_value(err.code()),
    }
}

/// Verify a coupled `qor.bundle.v1` proof bundle against a `qorhub.keys.v1` manifest.
#[wasm_bindgen]
pub fn verify_bundle_v1_pinned(bundle_json: &str, manifest_json: &str) -> String {
    emit(&verify_bundle_v1_pinned_impl(bundle_json, manifest_json))
}

fn blast_radius_counts_impl(diff_text: &str) -> Value {
    match blast_radius::scan_diff(diff_text) {
        Ok((counts, files)) => blast_radius::blast_radius_json_value(&counts, &files),
        Err(code) => error_value(code),
    }
}

/// Compute integer structural change counts from unified git diff text.
#[wasm_bindgen]
pub fn blast_radius_counts(diff_text: &str) -> String {
    emit(&blast_radius_counts_impl(diff_text))
}
