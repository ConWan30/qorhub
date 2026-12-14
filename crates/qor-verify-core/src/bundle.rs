use alloc::string::String;
use alloc::vec::Vec;

use crate::chain::verify_log_chain;
use crate::error::VerifyError;
use crate::hash_stamp::{verify_hash_stamp_v1_value, HashStampSummary};
use crate::jcs::{canonicalize, decode_hex, parse_strict, sha256_hex, Value};
use crate::keys::{parse_key_manifest_v1, scan_secrets};
use crate::receipt::verify_receipt_v0;
use crate::sidecar::{verify_sidecar_v1, SidecarSummary};

pub const BUNDLE_SCHEMA_V1: &str = "qor.bundle.v1";

const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;

const MATCH_ALLOWED_KEYS: &[&str] = &[
    "schema",
    "kind",
    "created_ms",
    "bundle_id",
    "receipt",
    "sidecar",
    "hash_stamp",
];

const AGENT_LOG_ALLOWED_KEYS: &[&str] = &[
    "schema",
    "kind",
    "created_ms",
    "bundle_id",
    "log_entries",
    "commit_sha",
    "hash_stamp",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundleSummary {
    pub schema: String,
    pub kind: String,
    pub verdict: String,
    pub scope: String,
    pub bundle_jcs_sha256: String,
    pub manifest_jcs_sha256: String,
    pub manifest_label: String,
    pub bundle_id: Option<String>,
    pub created_ms: Option<i64>,
    pub match_id: Option<String>,
    pub receipt_jcs_sha256: Option<String>,
    pub verified_signers: Option<Vec<String>>,
    pub sidecar_jcs_sha256: Option<String>,
    pub sidecar_verdict: Option<String>,
    pub entries: Option<usize>,
    pub log_head_sha256: Option<String>,
    pub commit_sha: Option<String>,
    pub stamp_id: Option<String>,
    pub stamp_jcs_sha256: Option<String>,
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn check_allowed_keys(rows: &[(String, Value)], allowed: &[&str]) -> Result<(), VerifyError> {
    if rows.iter().all(|(k, _)| allowed.contains(&k.as_str())) {
        Ok(())
    } else {
        Err(VerifyError::BundleSchemaInvalid)
    }
}

fn extract_entry_commit(entry: &Value) -> Result<Option<&str>, VerifyError> {
    let Some(body) = entry.get("body") else {
        return Ok(None);
    };
    let Value::Object(_) = body else {
        return Ok(None);
    };
    let candidates = [
        body.get("commit"),
        body.get("commit_head"),
        body.get("fields").and_then(|f| f.get("commit_head")),
    ];
    let mut found: Option<&str> = None;
    for candidate in candidates.into_iter().flatten() {
        if matches!(candidate, Value::Null) {
            continue;
        }
        let s = candidate.as_str().ok_or(VerifyError::CommitShaMismatch)?;
        match found {
            None => found = Some(s),
            Some(prev) if prev != s => return Err(VerifyError::CommitShaMismatch),
            Some(_) => {}
        }
    }
    Ok(found)
}

fn verify_optional_stamp(
    root: &Value,
    stamp_pubkey: Option<&str>,
    expected_digest: &str,
) -> Result<Option<HashStampSummary>, VerifyError> {
    let Some(stamp_val) = root.get("hash_stamp") else {
        return Ok(None);
    };
    if !matches!(stamp_val, Value::Object(_)) {
        return Err(VerifyError::BundleSchemaInvalid);
    }
    let pubkey = stamp_pubkey.ok_or(VerifyError::NoTrustRoot)?;
    let summary = verify_hash_stamp_v1_value(stamp_val, pubkey)?;
    if summary.receipt_sha256.as_deref() != Some(expected_digest) {
        return Err(VerifyError::StampDigestMismatch);
    }
    Ok(Some(summary))
}

pub fn verify_bundle_v1(
    bundle_json: &str,
    manifest_json: &str,
) -> Result<BundleSummary, VerifyError> {
    let keys = parse_key_manifest_v1(manifest_json)?;
    let root = parse_strict(bundle_json.as_bytes())?;
    scan_secrets(&root)?;
    let Value::Object(top_rows) = &root else {
        return Err(VerifyError::BundleSchemaInvalid);
    };

    let schema = root
        .get("schema")
        .and_then(Value::as_str)
        .ok_or(VerifyError::BundleSchemaInvalid)?;
    if schema != BUNDLE_SCHEMA_V1 {
        return Err(VerifyError::BundleSchemaInvalid);
    }

    let kind = root
        .get("kind")
        .and_then(Value::as_str)
        .ok_or(VerifyError::BundleSchemaInvalid)?;

    let created_ms = match root.get("created_ms") {
        None => None,
        Some(Value::Int(ms)) if (0..=SAFE_INT_MAX).contains(ms) => Some(*ms),
        Some(_) => return Err(VerifyError::BundleSchemaInvalid),
    };

    let bundle_id = match root.get("bundle_id") {
        None => None,
        Some(Value::String(id))
            if !id.trim().is_empty() && id.chars().count() <= 128 && !has_ascii_control(id) =>
        {
            Some(id.clone())
        }
        Some(_) => return Err(VerifyError::BundleSchemaInvalid),
    };

    let bundle_jcs_sha256 = sha256_hex(&canonicalize(&root));

    match kind {
        "match" => {
            check_allowed_keys(top_rows, MATCH_ALLOWED_KEYS)?;
            let receipt_val = root
                .get("receipt")
                .filter(|v| matches!(v, Value::Object(_)))
                .ok_or(VerifyError::BundleSchemaInvalid)?;
            if let Some(sidecar_val) = root.get("sidecar") {
                if !matches!(sidecar_val, Value::Object(_)) {
                    return Err(VerifyError::BundleSchemaInvalid);
                }
            }
            if let Some(stamp_val) = root.get("hash_stamp") {
                if !matches!(stamp_val, Value::Object(_)) {
                    return Err(VerifyError::BundleSchemaInvalid);
                }
            }

            let player_refs: Vec<(&str, [u8; 32])> = keys
                .players
                .iter()
                .map(|(h, k)| (h.as_str(), *k))
                .collect();
            let receipt_bytes = canonicalize(receipt_val);
            let receipt_summary =
                verify_receipt_v0(&receipt_bytes, keys.referee.as_ref(), &player_refs)?;

            let sidecar_summary: Option<SidecarSummary> = match root.get("sidecar") {
                None => None,
                Some(sidecar_val) => {
                    let sidecar_pubkey = keys
                        .sidecar_pubkey
                        .as_deref()
                        .ok_or(VerifyError::NoTrustRoot)?;
                    let sidecar_bytes = canonicalize(sidecar_val);
                    let sidecar_str = core::str::from_utf8(&sidecar_bytes)
                        .map_err(|_| VerifyError::JsonParseError)?;
                    Some(verify_sidecar_v1(
                        sidecar_str,
                        &receipt_summary.receipt_jcs_sha256,
                        sidecar_pubkey,
                    )?)
                }
            };

            let stamp_summary = verify_optional_stamp(
                &root,
                keys.stamp_pubkey.as_deref(),
                &receipt_summary.receipt_jcs_sha256,
            )?;

            let (verdict, scope) = match &sidecar_summary {
                Some(sc) => (
                    String::from(sc.verdict.as_str()),
                    String::from(if stamp_summary.is_some() {
                        "bundle-match-coupled-full"
                    } else {
                        "bundle-match-receipt-and-sidecar"
                    }),
                ),
                None => (
                    String::from("PASS"),
                    String::from(if stamp_summary.is_some() {
                        "bundle-match-receipt-and-stamp-only"
                    } else {
                        "bundle-match-receipt-signatures-only"
                    }),
                ),
            };

            Ok(BundleSummary {
                schema: String::from(BUNDLE_SCHEMA_V1),
                kind: String::from("match"),
                verdict,
                scope,
                bundle_jcs_sha256,
                manifest_jcs_sha256: keys.manifest_jcs_sha256,
                manifest_label: keys.label,
                bundle_id,
                created_ms,
                match_id: Some(receipt_summary.match_id),
                receipt_jcs_sha256: Some(receipt_summary.receipt_jcs_sha256),
                verified_signers: Some(receipt_summary.verified_signers),
                sidecar_jcs_sha256: sidecar_summary.as_ref().map(|s| s.sidecar_jcs_sha256.clone()),
                sidecar_verdict: sidecar_summary
                    .as_ref()
                    .map(|s| String::from(s.verdict.as_str())),
                entries: None,
                log_head_sha256: None,
                commit_sha: None,
                stamp_id: stamp_summary.as_ref().map(|s| s.stamp_id.clone()),
                stamp_jcs_sha256: stamp_summary.as_ref().map(|s| s.stamp_jcs_sha256.clone()),
            })
        }
        "agent_log" => {
            check_allowed_keys(top_rows, AGENT_LOG_ALLOWED_KEYS)?;
            let entries = root
                .get("log_entries")
                .and_then(Value::as_array)
                .ok_or(VerifyError::BundleSchemaInvalid)?;
            if entries.is_empty() || !entries.iter().all(|e| matches!(e, Value::Object(_))) {
                return Err(VerifyError::BundleSchemaInvalid);
            }
            let commit_sha = match root.get("commit_sha") {
                None => None,
                Some(Value::String(s)) if decode_hex(s, 20).is_some() => Some(s.clone()),
                Some(_) => return Err(VerifyError::BundleSchemaInvalid),
            };
            if let Some(stamp_val) = root.get("hash_stamp") {
                if !matches!(stamp_val, Value::Object(_)) {
                    return Err(VerifyError::BundleSchemaInvalid);
                }
            }

            if keys.roles.is_empty() {
                return Err(VerifyError::NoTrustRoot);
            }

            let mut log_bytes = Vec::new();
            for entry in entries {
                log_bytes.extend_from_slice(&canonicalize(entry));
                log_bytes.push(b'\n');
            }
            let hashes = verify_log_chain(&log_bytes, &keys.roles)?;
            let log_head_sha256 = hashes.last().cloned().ok_or(VerifyError::TruncatedLog)?;

            if let Some(expected_commit) = commit_sha.as_deref() {
                let mut last_commit: Option<&str> = None;
                for entry in entries {
                    if let Some(found) = extract_entry_commit(entry)? {
                        last_commit = Some(found);
                    }
                }
                if last_commit != Some(expected_commit) {
                    return Err(VerifyError::CommitShaMismatch);
                }
            }

            let stamp_summary = verify_optional_stamp(
                &root,
                keys.stamp_pubkey.as_deref(),
                &log_head_sha256,
            )?;

            let scope = String::from(if stamp_summary.is_some() {
                "bundle-agent-log-and-stamp"
            } else {
                "bundle-agent-log-chain-only"
            });

            Ok(BundleSummary {
                schema: String::from(BUNDLE_SCHEMA_V1),
                kind: String::from("agent_log"),
                verdict: String::from("PASS"),
                scope,
                bundle_jcs_sha256,
                manifest_jcs_sha256: keys.manifest_jcs_sha256,
                manifest_label: keys.label,
                bundle_id,
                created_ms,
                match_id: None,
                receipt_jcs_sha256: None,
                verified_signers: None,
                sidecar_jcs_sha256: None,
                sidecar_verdict: None,
                entries: Some(entries.len()),
                log_head_sha256: Some(log_head_sha256),
                commit_sha,
                stamp_id: stamp_summary.as_ref().map(|s| s.stamp_id.clone()),
                stamp_jcs_sha256: stamp_summary.as_ref().map(|s| s.stamp_jcs_sha256.clone()),
            })
        }
        _ => Err(VerifyError::BundleSchemaInvalid),
    }
}
