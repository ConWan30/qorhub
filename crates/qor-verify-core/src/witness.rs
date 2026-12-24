use alloc::string::{String, ToString};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::error::VerifyError;
use crate::jcs::{canonicalize, decode_hex, parse_strict, sha256_hex, Value};
use crate::keys::{parse_ed25519_pubkey_hex, scan_secrets};

pub const WITNESS_SCHEMA_V0: &str = "qor-witness/v0";
pub const WITNESS_REPORT_SCHEMA_V0: &str = "qor-witness-report/v0";

const RECEIPT_KEYS: &[&str] = &[
    "schema", "nonce", "repo", "command", "diff", "witness",
    "started_ms", "finished_ms", "witnessed_ms", "sig",
];
const REPORT_KEYS: &[&str] = &["schema", "status", "receipt_sha256", "reason"];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WitnessReportStatus {
    Recorded,
    Unconfirmed,
    Failed,
}

impl WitnessReportStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Recorded => "RECORDED",
            Self::Unconfirmed => "UNCONFIRMED",
            Self::Failed => "FAILED",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessSummary {
    pub schema: String,
    pub nonce: String,
    pub head: String,
    pub tree_algorithm: String,
    pub tree_digest: String,
    pub argv_len: usize,
    pub exit_code: i64,
    pub diff_sha256: String,
    pub diff_files: i64,
    pub diff_added: i64,
    pub diff_deleted: i64,
    pub key_id: String,
    pub started_ms: i64,
    pub finished_ms: i64,
    pub witnessed_ms: i64,
    pub public_key: String,
    pub receipt_jcs_sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessReportSummary {
    pub schema: String,
    pub status: WitnessReportStatus,
    pub receipt_sha256: Option<String>,
    pub reason: Option<String>,
    pub report_jcs_sha256: String,
}

fn schema_err() -> VerifyError {
    VerifyError::WitnessSchemaInvalid
}

fn report_err() -> VerifyError {
    VerifyError::WitnessReportSchemaInvalid
}

fn exact_keys(rows: &[(String, Value)], required: &[&str], err: &VerifyError) -> Result<(), VerifyError> {
    if rows.len() != required.len() {
        return Err(err.clone());
    }
    if rows.iter().all(|(k, _)| required.contains(&k.as_str())) {
        Ok(())
    } else {
        Err(err.clone())
    }
}

fn allowed_keys(rows: &[(String, Value)], allowed: &[&str], err: &VerifyError) -> Result<(), VerifyError> {
    if rows.iter().all(|(k, _)| allowed.contains(&k.as_str())) {
        Ok(())
    } else {
        Err(err.clone())
    }
}

fn req_object<'a>(v: &'a Value, key: &str, err: &VerifyError) -> Result<&'a [(String, Value)], VerifyError> {
    match v.get(key) {
        Some(Value::Object(rows)) => Ok(rows),
        _ => Err(err.clone()),
    }
}

fn req_str<'a>(v: &'a Value, key: &str, err: &VerifyError) -> Result<&'a str, VerifyError> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| err.clone())
}

fn req_int(v: &Value, key: &str, err: &VerifyError) -> Result<i64, VerifyError> {
    v.get(key).and_then(Value::as_int).ok_or_else(|| err.clone())
}

fn hex_bytes(v: &Value, key: &str, bytes: usize, err: &VerifyError) -> Result<String, VerifyError> {
    let text = req_str(v, key, err)?;
    if decode_hex(text, bytes).is_none() {
        return Err(err.clone());
    }
    Ok(text.to_string())
}

pub fn verify_witness_v0(receipt_json: &str, pinned_pubkey_hex: &str) -> Result<WitnessSummary, VerifyError> {
    let pub_arr = parse_ed25519_pubkey_hex(pinned_pubkey_hex)?;
    let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|_| VerifyError::PinnedPubkeyInvalid)?;
    if vk.is_weak() {
        return Err(VerifyError::PinnedPubkeyInvalid);
    }
    let root = parse_strict(receipt_json.as_bytes())?;
    scan_secrets(&root)?;
    let err = schema_err();
    let Value::Object(top_rows) = &root else {
        return Err(err);
    };
    exact_keys(top_rows, RECEIPT_KEYS, &err)?;
    if req_str(&root, "schema", &err)? != WITNESS_SCHEMA_V0 {
        return Err(err);
    }
    let nonce = hex_bytes(&root, "nonce", 16, &err)?;
    let sig_hex = hex_bytes(&root, "sig", 64, &err)?;

    let repo_rows = req_object(&root, "repo", &err)?;
    exact_keys(repo_rows, &["head", "tree"], &err)?;
    let repo = root.get("repo").ok_or_else(|| err.clone())?;
    let head_text = req_str(repo, "head", &err)?;
    if !(head_text.len() == 40 || head_text.len() == 64)
        || decode_hex(head_text, head_text.len() / 2).is_none()
    {
        return Err(err);
    }
    let head = head_text.to_string();
    let tree_rows = req_object(repo, "tree", &err)?;
    exact_keys(tree_rows, &["algorithm", "digest"], &err)?;
    let tree = repo.get("tree").ok_or_else(|| err.clone())?;
    let tree_algorithm = req_str(tree, "algorithm", &err)?.to_string();
    let digest_len = match tree_algorithm.as_str() {
        "git-tree-sha1" => 20usize,
        "git-tree-sha256" | "sha256-manifest" => 32usize,
        _ => return Err(err),
    };
    let tree_digest = hex_bytes(tree, "digest", digest_len, &err)?;

    let command_rows = req_object(&root, "command", &err)?;
    allowed_keys(command_rows, &["argv", "cwd", "exit_code"], &err)?;
    let command = root.get("command").ok_or_else(|| err.clone())?;
    let argv = match command.get("argv") {
        Some(Value::Array(items)) => items,
        _ => return Err(err),
    };
    if argv.is_empty() || argv.len() > 64 {
        return Err(err);
    }
    for item in argv {
        let text = item.as_str().ok_or_else(|| err.clone())?;
        let count = text.chars().count();
        if count == 0 || count > 4096 {
            return Err(err);
        }
    }
    let argv_len = argv.len();
    if let Some(cwd) = command.get("cwd") {
        let text = cwd.as_str().ok_or_else(|| err.clone())?;
        if text.chars().count() > 4096 {
            return Err(err);
        }
    }
    let exit_code = req_int(command, "exit_code", &err)?;

    let diff_rows = req_object(&root, "diff", &err)?;
    allowed_keys(diff_rows, &["sha256", "files", "added", "deleted", "summary"], &err)?;
    let diff = root.get("diff").ok_or_else(|| err.clone())?;
    let diff_sha256 = hex_bytes(diff, "sha256", 32, &err)?;
    let diff_files = req_int(diff, "files", &err)?;
    let diff_added = req_int(diff, "added", &err)?;
    let diff_deleted = req_int(diff, "deleted", &err)?;
    if diff_files < 0 || diff_added < 0 || diff_deleted < 0 {
        return Err(err);
    }
    if let Some(summary) = diff.get("summary") {
        let text = summary.as_str().ok_or_else(|| err.clone())?;
        if text.chars().count() > 4096 {
            return Err(err);
        }
    }

    let witness_rows = req_object(&root, "witness", &err)?;
    exact_keys(witness_rows, &["key_id"], &err)?;
    let witness = root.get("witness").ok_or_else(|| err.clone())?;
    let key_id = hex_bytes(witness, "key_id", 8, &err)?;

    let started_ms = req_int(&root, "started_ms", &err)?;
    let finished_ms = req_int(&root, "finished_ms", &err)?;
    let witnessed_ms = req_int(&root, "witnessed_ms", &err)?;
    if started_ms < 0 || finished_ms < 0 || witnessed_ms < 0 {
        return Err(err);
    }

    if sha256_hex(&pub_arr)[..16] != key_id {
        return Err(VerifyError::BadKeyId);
    }
    let sig_bytes = decode_hex(&sig_hex, 64).ok_or(VerifyError::BadSignature)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| VerifyError::BadSignature)?;
    let signature = Signature::from_bytes(&sig_arr);
    let unsigned = Value::Object(
        top_rows
            .iter()
            .filter(|(k, _)| k != "sig")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    );
    let unsigned_jcs = canonicalize(&unsigned);
    vk.verify_strict(&unsigned_jcs, &signature)
        .map_err(|_| VerifyError::BadSignature)?;

    Ok(WitnessSummary {
        schema: WITNESS_SCHEMA_V0.to_string(),
        nonce,
        head,
        tree_algorithm,
        tree_digest,
        argv_len,
        exit_code,
        diff_sha256,
        diff_files,
        diff_added,
        diff_deleted,
        key_id,
        started_ms,
        finished_ms,
        witnessed_ms,
        public_key: pinned_pubkey_hex.to_string(),
        receipt_jcs_sha256: sha256_hex(&canonicalize(&root)),
    })
}

pub fn verify_witness_report_v0(report_json: &str) -> Result<WitnessReportSummary, VerifyError> {
    let root = parse_strict(report_json.as_bytes())?;
    scan_secrets(&root)?;
    let err = report_err();
    let Value::Object(top_rows) = &root else {
        return Err(err);
    };
    allowed_keys(top_rows, REPORT_KEYS, &err)?;
    if req_str(&root, "schema", &err)? != WITNESS_REPORT_SCHEMA_V0 {
        return Err(err);
    }
    let status = match req_str(&root, "status", &err)? {
        "RECORDED" => WitnessReportStatus::Recorded,
        "UNCONFIRMED" => WitnessReportStatus::Unconfirmed,
        "FAILED" => WitnessReportStatus::Failed,
        _ => return Err(err),
    };
    let receipt_sha256 = match root.get("receipt_sha256") {
        None => None,
        Some(value) => {
            let text = value.as_str().ok_or_else(|| err.clone())?;
            if decode_hex(text, 32).is_none() {
                return Err(err);
            }
            Some(text.to_string())
        }
    };
    let reason = match root.get("reason") {
        None => None,
        Some(value) => {
            let text = value.as_str().ok_or_else(|| err.clone())?;
            if text.chars().count() > 512 {
                return Err(err);
            }
            Some(text.to_string())
        }
    };
    match status {
        WitnessReportStatus::Recorded if receipt_sha256.is_none() => return Err(err),
        WitnessReportStatus::Unconfirmed if receipt_sha256.is_some() => return Err(err),
        WitnessReportStatus::Failed if reason.is_none() => return Err(err),
        _ => {}
    }
    Ok(WitnessReportSummary {
        schema: WITNESS_REPORT_SCHEMA_V0.to_string(),
        status,
        receipt_sha256,
        reason,
        report_jcs_sha256: sha256_hex(&canonicalize(&root)),
    })
}
