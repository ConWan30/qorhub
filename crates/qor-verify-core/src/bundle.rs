use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::alg::AlgorithmId;
use crate::chain::verify_log_chain;
use crate::error::VerifyError;
use crate::hash_stamp::{verify_hash_stamp_v1_value, HashStampSummary};
use crate::jcs::{canonicalize, decode_hex, parse_strict, sha256_hex, Value};
use crate::dsse_v2::{b64url_decode, b64url_decoded_len, pae_len, pae_write, parse_envelope};
use crate::kel_v2::{validate_kel_event, verify_kel_chain, MAX_KEL_EVENT};
use crate::mandate::validate_canonical_rel_path;
use crate::pq;
use crate::keys::{parse_key_manifest_v1, scan_secrets};
use crate::pq::keyid_ascii;
use crate::receipt::verify_receipt_v0;
use crate::session_v2::SessionVerifierV2;
use crate::sidecar::{verify_sidecar_v1, SidecarSummary};
use crate::verdict_v2::VerdictCode;

pub const BUNDLE_SCHEMA_V1: &str = "qor.bundle.v1";
pub const BUNDLE_SCHEMA_V2: &str = "qor.bundle.v2";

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

const BUNDLE_V2_ROLES: [&str; 4] = ["BUILDER", "WITNESS", "REVIEWER", "MERGE_AUTHORITY"];
const BUNDLE_V2_REQUIRED_ROLES: [&str; 4] = ["BUILDER", "WITNESS", "REVIEWER", "MERGE_AUTHORITY"];
/// Bundle byte cap. The 128-hop sample stays well below this bound.
pub const MAX_BUNDLE_V2_BYTES: usize = 1_048_576;
/// Hop cap stays inside the JCS string budget (`hop_digests` is 64 hex chars per hop).
pub const MAX_BUNDLE_V2_HOPS: u64 = 1024;
/// Seal cap for one `qor.bundle.v2` session.
pub const MAX_BUNDLE_V2_SEALS: usize = 1024;
const HONEST_LIMITS_UNANCHORED: &str = "Cryptographic chain checked offline. No external anchor or timestamp was consulted - this does not establish when the session was recorded or the identity of the key holder.";
const HONEST_LIMITS_FAIL: &str = "A hard gate failed. The failure is the recorded finding; it cannot be overridden by other evidence shown here.";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BundleV2Summary {
    pub schema: String,
    pub verdict: VerdictCode,
    pub honest_limits: String,
    pub detail: String,
    pub head_sha: String,
    pub tree_sha256: String,
    pub bundle_sha256: String,
    pub session_keyid: Option<String>,
    pub kel_roots: Vec<(String, String)>,
}

impl BundleV2Summary {
    fn fail(verdict: VerdictCode, detail: &str, bundle_sha256: String) -> Self {
        Self {
            schema: String::from(BUNDLE_SCHEMA_V2),
            verdict,
            honest_limits: String::from(HONEST_LIMITS_FAIL),
            detail: String::from(detail),
            head_sha: String::new(),
            tree_sha256: String::new(),
            bundle_sha256,
            session_keyid: None,
            kel_roots: Vec::new(),
        }
    }
}

fn is_hex_len(s: &str, chars: usize) -> bool {
    s.len() == chars && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn skip_ws(raw: &[u8], mut i: usize) -> usize {
    while i < raw.len() && matches!(raw[i], b' ' | b'\t' | b'\n') {
        i += 1;
    }
    i
}

fn skip_string(raw: &[u8], mut i: usize) -> Result<usize, VerifyError> {
    if i >= raw.len() || raw[i] != b'"' {
        return Err(VerifyError::JsonParseError);
    }
    i += 1;
    while i < raw.len() {
        match raw[i] {
            b'"' => return Ok(i + 1),
            b'\\' => {
                i += 2;
                if i > raw.len() {
                    return Err(VerifyError::JsonParseError);
                }
            }
            b'\r' => return Err(VerifyError::CrForbidden),
            _ => i += 1,
        }
    }
    Err(VerifyError::JsonParseError)
}

fn skip_value(raw: &[u8], mut i: usize) -> Result<usize, VerifyError> {
    i = skip_ws(raw, i);
    if i >= raw.len() {
        return Err(VerifyError::JsonParseError);
    }
    match raw[i] {
        b'"' => skip_string(raw, i),
        b'{' | b'[' => {
            let mut stack = [0u8; 64];
            let mut depth = 1usize;
            stack[0] = if raw[i] == b'{' { b'}' } else { b']' };
            i += 1;
            while i < raw.len() && depth > 0 {
                match raw[i] {
                    b'"' => i = skip_string(raw, i)?,
                    b'{' => {
                        if depth >= stack.len() {
                            return Err(VerifyError::JsonParseError);
                        }
                        stack[depth] = b'}';
                        depth += 1;
                        i += 1;
                    }
                    b'[' => {
                        if depth >= stack.len() {
                            return Err(VerifyError::JsonParseError);
                        }
                        stack[depth] = b']';
                        depth += 1;
                        i += 1;
                    }
                    b'}' | b']' => {
                        if raw[i] != stack[depth - 1] {
                            return Err(VerifyError::JsonParseError);
                        }
                        depth -= 1;
                        i += 1;
                    }
                    b'\r' => return Err(VerifyError::CrForbidden),
                    _ => i += 1,
                }
            }
            if depth != 0 {
                return Err(VerifyError::JsonParseError);
            }
            Ok(i)
        }
        _ => {
            while i < raw.len() && !matches!(raw[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n') {
                if raw[i] == b'\r' {
                    return Err(VerifyError::CrForbidden);
                }
                i += 1;
            }
            Ok(i)
        }
    }
}

fn object_field<'a>(raw: &'a [u8], key: &str) -> Result<Option<&'a [u8]>, VerifyError> {
    let mut i = skip_ws(raw, 0);
    if i >= raw.len() || raw[i] != b'{' {
        return Err(VerifyError::JsonParseError);
    }
    i += 1;
    loop {
        i = skip_ws(raw, i);
        if i >= raw.len() {
            return Err(VerifyError::JsonParseError);
        }
        if raw[i] == b'}' {
            return Ok(None);
        }
        if raw[i] != b'"' {
            return Err(VerifyError::JsonParseError);
        }
        let key_start = i + 1;
        let key_end = skip_string(raw, i)? - 1;
        let found = &raw[key_start..key_end];
        i = skip_ws(raw, key_end + 1);
        if i >= raw.len() || raw[i] != b':' {
            return Err(VerifyError::JsonParseError);
        }
        i = skip_ws(raw, i + 1);
        let val_start = i;
        let val_end = skip_value(raw, i)?;
        if found == key.as_bytes() {
            return Ok(Some(&raw[val_start..val_end]));
        }
        i = skip_ws(raw, val_end);
        if i < raw.len() && raw[i] == b',' {
            i += 1;
            continue;
        }
        if i < raw.len() && raw[i] == b'}' {
            return Ok(None);
        }
        return Err(VerifyError::JsonParseError);
    }
}

fn json_string_body(raw: &[u8]) -> Result<&str, VerifyError> {
    if raw.len() < 2 || raw[0] != b'"' || raw[raw.len() - 1] != b'"' {
        return Err(VerifyError::BundleSchemaInvalid);
    }
    core::str::from_utf8(&raw[1..raw.len() - 1]).map_err(|_| VerifyError::JsonParseError)
}

fn json_string_unescaped(raw: &[u8]) -> Result<String, VerifyError> {
    let body = json_string_body(raw)?;
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return Err(VerifyError::JsonParseError);
        }
        match bytes[i] {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'n' => out.push('\n'),
            b't' => out.push('\t'),
            b'r' => out.push('\r'),
            _ => return Err(VerifyError::JsonParseError),
        }
        i += 1;
    }
    Ok(out)
}

fn json_u64_token(raw: &[u8]) -> Result<u64, VerifyError> {
    let s = core::str::from_utf8(raw).map_err(|_| VerifyError::JsonParseError)?;
    s.parse::<u64>().map_err(|_| VerifyError::BundleSchemaInvalid)
}

fn kel_scid_of(event_json: &[u8]) -> Result<String, VerifyError> {
    let mut canon = [0u8; MAX_KEL_EVENT + 64];
    let ev = validate_kel_event(event_json, &mut canon)?;
    let scid = core::str::from_utf8(&ev.scid[..ev.scid_len]).map_err(|_| VerifyError::SchemaError)?;
    Ok(String::from(scid))
}

fn pairwise_disjoint(roots: &[(String, String)]) -> bool {
    for i in 0..roots.len() {
        for j in (i + 1)..roots.len() {
            if roots[i].1 == roots[j].1 {
                return false;
            }
        }
    }
    true
}

fn verify_session_doc(session: &[u8], key_pin: Option<&str>) -> Result<String, VerdictCode> {
    let schema = object_field(session, "schema")
        .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
        .ok_or(VerdictCode::FailNonCanonicalJcs)?;
    if json_string_body(schema).ok() != Some("qor.session.v2") {
        return Err(VerdictCode::FailNonCanonicalJcs);
    }
    let alg_id = object_field(session, "alg_id")
        .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
        .ok_or(VerdictCode::FailNonCanonicalJcs)
        .and_then(|v| json_u64_token(v).map_err(|_| VerdictCode::FailNonCanonicalJcs))?;
    let alg = AlgorithmId::from_u16(alg_id as u16).ok_or(VerdictCode::FailSigInvalid)?;
    let pk_hex = object_field(session, "pk")
        .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
        .ok_or(VerdictCode::FailNonCanonicalJcs)
        .and_then(|v| json_string_body(v).map_err(|_| VerdictCode::FailNonCanonicalJcs))?;
    if pk_hex.len() % 2 != 0 || !pk_hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err(VerdictCode::FailSigInvalid);
    }
    let pk = decode_hex(pk_hex, pk_hex.len() / 2).ok_or(VerdictCode::FailSigInvalid)?;
    let mut keyid_buf = [0u8; 78];
    let n = keyid_ascii(alg, &pk, &mut keyid_buf).map_err(|_| VerdictCode::FailSigInvalid)?;
    let keyid = core::str::from_utf8(&keyid_buf[..n]).map_err(|_| VerdictCode::FailSigInvalid)?;
    let claimed = object_field(session, "keyid")
        .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
        .ok_or(VerdictCode::FailNonCanonicalJcs)
        .and_then(|v| json_string_body(v).map_err(|_| VerdictCode::FailNonCanonicalJcs))?;
    if claimed != keyid {
        return Err(VerdictCode::FailSigInvalid);
    }
    if let Some(pin) = key_pin {
        if !pin.is_empty() && pin != keyid {
            return Err(VerdictCode::FailSigInvalid);
        }
    }
    let hop_count = object_field(session, "hop_count")
        .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
        .ok_or(VerdictCode::FailNonCanonicalJcs)
        .and_then(|v| json_u64_token(v).map_err(|_| VerdictCode::FailNonCanonicalJcs))?;
    if hop_count == 0 || hop_count > MAX_BUNDLE_V2_HOPS {
        return Err(VerdictCode::FailNonCanonicalJcs);
    }
    let digests = object_field(session, "hop_digests")
        .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
        .ok_or(VerdictCode::FailNonCanonicalJcs)
        .and_then(|v| json_string_body(v).map_err(|_| VerdictCode::FailNonCanonicalJcs))?;
    if digests.len() as u64 != hop_count.saturating_mul(64) || !is_hex_len(digests, digests.len()) {
        return Err(VerdictCode::FailNonCanonicalJcs);
    }
    let seals = object_field(session, "seals")
        .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
        .ok_or(VerdictCode::FailNonCanonicalJcs)?;
    if seals.first() != Some(&b'[') {
        return Err(VerdictCode::FailNonCanonicalJcs);
    }

    let mut verifier = SessionVerifierV2::new();
    let mut sealed_upto = 0u64;
    let mut last_closed = false;
    let mut i = 1usize;
    let mut seal_count = 0usize;
    loop {
        i = skip_ws(seals, i);
        if i >= seals.len() {
            return Err(VerdictCode::FailNonCanonicalJcs);
        }
        if seals[i] == b']' {
            break;
        }
        let start = i;
        let end = skip_value(seals, i).map_err(|_| VerdictCode::FailNonCanonicalJcs)?;
        let seal = &seals[start..end];
        let seal_hop = object_field(seal, "hop")
            .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
            .ok_or(VerdictCode::FailNonCanonicalJcs)
            .and_then(|v| json_u64_token(v).map_err(|_| VerdictCode::FailNonCanonicalJcs))?;
        if seal_hop <= sealed_upto || seal_hop > hop_count {
            return Err(VerdictCode::FailSigInvalid);
        }
        let mut h = sealed_upto;
        while h < seal_hop {
            let off = (h as usize) * 64;
            let leaf = decode_hex(&digests[off..off + 64], 32).ok_or(VerdictCode::FailNonCanonicalJcs)?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&leaf);
            verifier
                .add_hop_digest(&arr)
                .map_err(|_| VerdictCode::FailSigInvalid)?;
            h += 1;
        }
        let payload = object_field(seal, "payload")
            .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
            .ok_or(VerdictCode::FailNonCanonicalJcs)
            .and_then(|v| json_string_unescaped(v).map_err(|_| VerdictCode::FailNonCanonicalJcs))?;
        let sig_hex = object_field(seal, "sig")
            .map_err(|_| VerdictCode::FailNonCanonicalJcs)?
            .ok_or(VerdictCode::FailNonCanonicalJcs)
            .and_then(|v| json_string_body(v).map_err(|_| VerdictCode::FailNonCanonicalJcs))?;
        if sig_hex.len() % 2 != 0 {
            return Err(VerdictCode::FailSigInvalid);
        }
        let sig = decode_hex(sig_hex, sig_hex.len() / 2).ok_or(VerdictCode::FailSigInvalid)?;
        verifier
            .verify_seal_record(payload.as_bytes(), alg, keyid, &pk, &sig)
            .map_err(|_| VerdictCode::FailSigInvalid)?;
        sealed_upto = seal_hop;
        seal_count += 1;
        if seal_count > MAX_BUNDLE_V2_SEALS {
            return Err(VerdictCode::FailNonCanonicalJcs);
        }
        last_closed = payload.contains("\"closed\":true");
        i = skip_ws(seals, end);
        if i < seals.len() && seals[i] == b',' {
            i += 1;
            continue;
        }
        if i < seals.len() && seals[i] == b']' {
            break;
        }
        return Err(VerdictCode::FailNonCanonicalJcs);
    }
    if seal_count == 0 || sealed_upto != hop_count || !last_closed {
        return Err(VerdictCode::FailSigInvalid);
    }
    Ok(String::from(keyid))
}

/// Offline `qor.bundle.v2` PR-DAG check. Empty dual pins or an empty
/// caller policy fail closed. Embedded `sod_policy` is never the trust root.
pub fn verify_bundle_v2(
    bundle_json: &str,
    expected_head_sha: &str,
    expected_tree_sha256: &str,
    key_pin: &str,
    policy_json: &str,
) -> BundleV2Summary {
    let raw = bundle_json.as_bytes();
    let bundle_sha256 = sha256_hex(raw);
    if raw.len() > MAX_BUNDLE_V2_BYTES {
        return BundleV2Summary::fail(VerdictCode::FailNonCanonicalJcs, "BUNDLE_CAP", bundle_sha256);
    }
    if raw.starts_with(&[0xef, 0xbb, 0xbf]) {
        return BundleV2Summary::fail(VerdictCode::FailNonCanonicalJcs, "BOM_FORBIDDEN", bundle_sha256);
    }
    if raw.contains(&b'\r') {
        return BundleV2Summary::fail(VerdictCode::FailNonCanonicalJcs, "CR_FORBIDDEN", bundle_sha256);
    }
    if expected_head_sha.is_empty() || !is_hex_len(expected_head_sha, 40) {
        return BundleV2Summary::fail(VerdictCode::FailSodViolation, "HEAD_SHA_PIN_REQUIRED", bundle_sha256);
    }
    if expected_tree_sha256.is_empty() || !is_hex_len(expected_tree_sha256, 64) {
        return BundleV2Summary::fail(VerdictCode::FailSodViolation, "TREE_SHA256_PIN_REQUIRED", bundle_sha256);
    }
    if policy_json.trim().is_empty() {
        return BundleV2Summary::fail(VerdictCode::FailSodViolation, "POLICY_PIN_REQUIRED", bundle_sha256);
    }

    let root = match parse_strict(raw) {
        Ok(v) => v,
        Err(_) => {
            return BundleV2Summary::fail(
                VerdictCode::FailNonCanonicalJcs,
                "BUNDLE_PARSE",
                bundle_sha256,
            )
        }
    };
    if root.get("schema").and_then(Value::as_str) != Some(BUNDLE_SCHEMA_V2) {
        return BundleV2Summary::fail(
            VerdictCode::FailNonCanonicalJcs,
            "BUNDLE_SCHEMA_INVALID",
            bundle_sha256,
        );
    }

    let head_sha = match root.get("head_sha").and_then(Value::as_str) {
        Some(s) if is_hex_len(s, 40) => String::from(s),
        _ => {
            return BundleV2Summary::fail(
                VerdictCode::FailSodViolation,
                "HEAD_SHA_INVALID",
                bundle_sha256,
            )
        }
    };
    let tree_sha256 = match root.get("tree_sha256").and_then(Value::as_str) {
        Some(s) if is_hex_len(s, 64) => String::from(s),
        _ => {
            return BundleV2Summary::fail(
                VerdictCode::FailSodViolation,
                "TREE_SHA256_INVALID",
                bundle_sha256,
            )
        }
    };
    if expected_head_sha != head_sha {
        return BundleV2Summary::fail(VerdictCode::FailSodViolation, "HEAD_SHA_MISMATCH", bundle_sha256);
    }
    if expected_tree_sha256 != tree_sha256 {
        return BundleV2Summary::fail(
            VerdictCode::FailSodViolation,
            "TREE_SHA256_MISMATCH",
            bundle_sha256,
        );
    }

    let policy = match parse_strict(policy_json.as_bytes()) {
        Ok(v) => v,
        Err(_) => {
            return BundleV2Summary::fail(
                VerdictCode::FailSodViolation,
                "SOD_POLICY_INVALID",
                bundle_sha256,
            )
        }
    };
    if policy.get("schema").and_then(Value::as_str) != Some("qor.sod_policy.v1") {
        return BundleV2Summary::fail(
            VerdictCode::FailSodViolation,
            "SOD_POLICY_INVALID",
            bundle_sha256,
        );
    }
    let policy_roots = match policy_kel_roots(&policy) {
        Ok(r) => r,
        Err(detail) => {
            return BundleV2Summary::fail(VerdictCode::FailSodViolation, detail, bundle_sha256)
        }
    };
    if !pairwise_disjoint(&policy_roots) {
        return BundleV2Summary::fail(
            VerdictCode::FailSodViolation,
            "POLICY_ROOT_COLLISION",
            bundle_sha256,
        );
    }
    if let Some(embedded) = root.get("sod_policy") {
        if sha256_hex(&canonicalize(embedded)) != sha256_hex(&canonicalize(&policy)) {
            return BundleV2Summary::fail(
                VerdictCode::FailSodViolation,
                "POLICY_PIN_MISMATCH",
                bundle_sha256,
            );
        }
    }

    let Some(kel_logs) = root.get("kel_logs") else {
        return BundleV2Summary::fail(VerdictCode::FailKelDuplicity, "KEL_LOGS_MISSING", bundle_sha256);
    };
    let mut roots: Vec<(String, String)> = Vec::new();
    for role in BUNDLE_V2_REQUIRED_ROLES {
        match kel_logs.get(role) {
            Some(v) => match collect_kel_chain_value(v) {
                Ok(scid) => roots.push((String::from(role), scid)),
                Err(KelCollectError::ScidInvalid) => {
                    return BundleV2Summary::fail(
                        VerdictCode::FailSodViolation,
                        "KEL_ROOT_INVALID",
                        bundle_sha256,
                    )
                }
                Err(KelCollectError::ChainInvalid) => {
                    return BundleV2Summary::fail(
                        VerdictCode::FailKelDuplicity,
                        "KEL_CHAIN_INVALID",
                        bundle_sha256,
                    )
                }
            },
            None => {
                return BundleV2Summary::fail(
                    VerdictCode::FailSodViolation,
                    "KEL_ROLE_MISSING",
                    bundle_sha256,
                )
            }
        }
    }
    if roots.len() != BUNDLE_V2_REQUIRED_ROLES.len() {
        return BundleV2Summary::fail(VerdictCode::FailSodViolation, "KEL_ROLE_MISSING", bundle_sha256);
    }
    if !pairwise_disjoint(&roots) {
        let mut fail = BundleV2Summary::fail(
            VerdictCode::FailSodViolation,
            "KEL_ROOT_COLLISION",
            bundle_sha256,
        );
        fail.head_sha = head_sha;
        fail.tree_sha256 = tree_sha256;
        fail.kel_roots = roots;
        return fail;
    }
    for (role, scid) in &roots {
        match policy_roots.iter().find(|(r, _)| r == role) {
            Some((_, pinned)) if pinned == scid => {}
            _ => {
                return BundleV2Summary::fail(
                    VerdictCode::FailSodViolation,
                    "KEL_ROOT_UNREGISTERED",
                    bundle_sha256,
                )
            }
        }
    }

    let Some(session_val) = root.get("session") else {
        return BundleV2Summary::fail(VerdictCode::AbstainUncertain, "SESSION_MISSING", bundle_sha256);
    };
    if !matches!(session_val, Value::Object(_)) {
        return BundleV2Summary::fail(VerdictCode::AbstainUncertain, "SESSION_MISSING", bundle_sha256);
    }
    let session_bytes = canonicalize(session_val);
    let pin = if key_pin.is_empty() { None } else { Some(key_pin) };
    let session_keyid = match verify_session_doc(&session_bytes, pin) {
        Ok(k) => k,
        Err(code) => {
            let mut fail = BundleV2Summary::fail(code, "SESSION_CHECK_FAILED", bundle_sha256);
            fail.head_sha = head_sha;
            fail.tree_sha256 = tree_sha256;
            fail.kel_roots = roots;
            return fail;
        }
    };

    if let Err(taint_detail) = verify_bundle_v2_taint_binding(&root, kel_logs) {
        let mut fail = BundleV2Summary::fail(
            VerdictCode::TaintedAutonomousAction,
            taint_detail,
            bundle_sha256,
        );
        fail.head_sha = head_sha;
        fail.tree_sha256 = tree_sha256;
        fail.session_keyid = Some(session_keyid);
        fail.kel_roots = roots;
        return fail;
    }

    if let Err(mcp_detail) = verify_bundle_v2_mcp_tools(&root) {
        let mut fail = BundleV2Summary::fail(
            VerdictCode::FailMcpToolRugpull,
            mcp_detail,
            bundle_sha256,
        );
        fail.head_sha = head_sha;
        fail.tree_sha256 = tree_sha256;
        fail.session_keyid = Some(session_keyid);
        fail.kel_roots = roots;
        return fail;
    }

    if let Err((code, outbox_detail)) = verify_bundle_v2_outbox_envelopes(&root) {
        let mut fail = BundleV2Summary::fail(code, outbox_detail, bundle_sha256);
        fail.head_sha = head_sha;
        fail.tree_sha256 = tree_sha256;
        fail.session_keyid = Some(session_keyid);
        fail.kel_roots = roots;
        return fail;
    }

    if let Err(mandate_detail) = verify_bundle_v2_mandate_chain(&root) {
        let mut fail = BundleV2Summary::fail(
            VerdictCode::MandateViolationAborted,
            mandate_detail,
            bundle_sha256,
        );
        fail.head_sha = head_sha;
        fail.tree_sha256 = tree_sha256;
        fail.session_keyid = Some(session_keyid);
        fail.kel_roots = roots;
        return fail;
    }

    BundleV2Summary {
        schema: String::from(BUNDLE_SCHEMA_V2),
        verdict: VerdictCode::CryptographicChainValidUnanchored,
        honest_limits: String::from(HONEST_LIMITS_UNANCHORED),
        detail: String::from("KEL roots, dual pin, decoded current keys, and session seals checked offline."),
        head_sha,
        tree_sha256,
        bundle_sha256,
        session_keyid: Some(session_keyid),
        kel_roots: roots,
    }
}

fn canonicalize_scid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

fn policy_kel_roots(policy: &Value) -> Result<Vec<(String, String)>, &'static str> {
    let Some(seats) = policy.get("seats").and_then(Value::as_array) else {
        return Err("SOD_POLICY_INVALID");
    };
    let mut roots: Vec<(String, String)> = Vec::new();
    for seat in seats {
        let Some(role) = seat.get("role").and_then(Value::as_str) else {
            return Err("SOD_POLICY_INVALID");
        };
        if !BUNDLE_V2_ROLES.contains(&role) {
            continue;
        }
        let Some(controllers) = seat.get("root_controllers").and_then(Value::as_array) else {
            return Err("SOD_POLICY_INVALID");
        };
        let mut found: Option<String> = None;
        for rc in controllers {
            if rc.get("kind").and_then(Value::as_str) == Some("KERI_KEL") {
                let Some(id) = rc.get("id").and_then(Value::as_str) else {
                    return Err("SOD_POLICY_INVALID");
                };
                let Some(canon) = canonicalize_scid(id) else {
                    return Err("KEL_ROOT_INVALID");
                };
                found = Some(canon);
                break;
            }
        }
        let Some(id) = found else {
            return Err("SOD_POLICY_INVALID");
        };
        roots.push((String::from(role), id));
    }
    if let Some(required) = policy.get("required_roles").and_then(Value::as_array) {
        for role_val in required {
            let Some(role) = role_val.as_str() else {
                return Err("SOD_POLICY_INVALID");
            };
            if !roots.iter().any(|(r, _)| r == role) {
                return Err("KEL_ROLE_MISSING");
            }
        }
    }
    for role in BUNDLE_V2_REQUIRED_ROLES {
        if !roots.iter().any(|(r, _)| r == role) {
            return Err("KEL_ROLE_MISSING");
        }
    }
    Ok(roots)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KelCollectError {
    ChainInvalid,
    ScidInvalid,
}

fn collect_kel_chain_value(role_val: &Value) -> Result<String, KelCollectError> {
    let Some(events) = role_val.as_array() else {
        return Err(KelCollectError::ChainInvalid);
    };
    if events.is_empty() || events.len() > crate::kel_v2::MAX_KEL_EVENTS {
        return Err(KelCollectError::ChainInvalid);
    }
    let mut owned: Vec<Vec<u8>> = Vec::new();
    for ev in events {
        if !matches!(ev, Value::Object(_)) {
            return Err(KelCollectError::ChainInvalid);
        }
        owned.push(canonicalize(ev));
    }
    if events[0].get("schema").and_then(Value::as_str) == Some(crate::kel_v2::KEL_SCHEMA) {
        match events[0].get("scid").and_then(Value::as_str) {
            Some(raw) if canonicalize_scid(raw).is_some() => {}
            _ => return Err(KelCollectError::ScidInvalid),
        }
    }
    let refs: Vec<&[u8]> = owned.iter().map(|e| e.as_slice()).collect();
    verify_kel_chain(&refs).map_err(|_| KelCollectError::ChainInvalid)?;
    let scid = kel_scid_of(&owned[0]).map_err(|_| KelCollectError::ChainInvalid)?;
    canonicalize_scid(&scid).ok_or(KelCollectError::ScidInvalid)
}

/// Canonical JSON emission for CLI / Wasm so both surfaces share one shape.
pub fn bundle_v2_summary_json(summary: &BundleV2Summary) -> String {
    let ok = matches!(
        summary.verdict,
        VerdictCode::CryptographicChainValidUnanchored
            | VerdictCode::VerifiedLocalHardwareOnly
            | VerdictCode::VerifiedAnchoredPq
    );
    let mut roots = Vec::new();
    for (role, scid) in &summary.kel_roots {
        roots.push(Value::Object(vec![
            (String::from("role"), Value::String(role.clone())),
            (String::from("scid"), Value::String(scid.clone())),
        ]));
    }
    let keyid = match &summary.session_keyid {
        Some(k) => Value::String(k.clone()),
        None => Value::Null,
    };
    let value = Value::Object(vec![
        (String::from("bundle_sha256"), Value::String(summary.bundle_sha256.clone())),
        (String::from("detail"), Value::String(summary.detail.clone())),
        (String::from("head_sha"), Value::String(summary.head_sha.clone())),
        (String::from("honest_limits"), Value::String(summary.honest_limits.clone())),
        (String::from("kel_roots"), Value::Array(roots)),
        (String::from("ok"), Value::Bool(ok)),
        (String::from("schema"), Value::String(summary.schema.clone())),
        (String::from("session_keyid"), keyid),
        (String::from("tree_sha256"), Value::String(summary.tree_sha256.clone())),
        (String::from("verdict"), Value::String(String::from(summary.verdict.name()))),
    ]);
    String::from_utf8(canonicalize(&value)).unwrap_or_else(|_| String::from("{}"))
}

const BUNDLE_V2_TAINT_TIERS: [&str; 5] = [
    "TRUSTED_OPERATOR",
    "USER_DIRECT",
    "ZKTLS_AUTHENTICATED_WEB",
    "UNTRUSTED_EXTERNAL",
    "QUARANTINED_CONFLICT",
];
const DECLASSIFICATION_PAYLOAD_TYPE_V1: &str =
    "application/vnd.qorhub.declassification.v1+json";

fn decode_b64url_vec(s: &str) -> Option<Vec<u8>> {
    let raw = s.as_bytes();
    let max_len = b64url_decoded_len(raw).ok()?;
    let mut out = alloc::vec![0u8; max_len];
    let n = b64url_decode(raw, &mut out).ok()?;
    out.truncate(n);
    Some(out)
}

fn extract_merge_authority_scid(kel_logs: &Value) -> Option<&str> {
    let chain = kel_logs.get("MERGE_AUTHORITY").and_then(Value::as_array)?;
    chain.last()?.get("scid").and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn extract_merge_authority_keys(kel_logs: &Value) -> Vec<(AlgorithmId, Vec<u8>, String)> {
    let mut out = Vec::new();
    let Some(chain) = kel_logs.get("MERGE_AUTHORITY").and_then(Value::as_array) else {
        return out;
    };
    let Some(latest) = chain.last() else {
        return out;
    };
    let Some(keys) = latest.get("current_keys").and_then(Value::as_array) else {
        return out;
    };
    for entry in keys {
        let Some(alg_name) = entry.get("alg").and_then(Value::as_str) else {
            continue;
        };
        let Some(alg) = AlgorithmId::from_name(alg_name) else {
            continue;
        };
        let Some(pub_b64) = entry.get("pub_b64u").and_then(Value::as_str) else {
            continue;
        };
        let Some(pk) = decode_b64url_vec(pub_b64) else {
            continue;
        };
        let mut kid_buf = [0u8; 78];
        if let Ok(n) = keyid_ascii(alg, &pk, &mut kid_buf) {
            if let Ok(kid) = core::str::from_utf8(&kid_buf[..n]) {
                out.push((alg, pk, String::from(kid)));
            }
        }
    }
    out
}

/// Checks a `qor.declassification.v1` DSSE envelope against `MERGE_AUTHORITY`
/// KEL keys and `scid`, binding `(approver_did, path, blob_sha256, products_root, from_tier)`.
///
/// Replay boundary: `qor.declassification.v1` is content-addressed to
/// `(path, blob_sha256, products_root)`; commit-level `head_sha` / `tree_sha256`
/// dual pinning is enforced by `verify_bundle_v2` prior to taint-binding checks.
fn verify_bundle_declassification_envelope(
    envelope_b64: &str,
    ma_keys: &[(AlgorithmId, Vec<u8>, String)],
    expected_approver_did: Option<&str>,
    expected_path: &str,
    expected_blob: &str,
    expected_products_root: Option<&str>,
    expected_from_tier: &str,
) -> bool {
    if ma_keys.is_empty() {
        return false;
    }
    let Some(env_bytes) = decode_b64url_vec(envelope_b64) else {
        return false;
    };
    let Ok(env) = parse_envelope(&env_bytes) else {
        return false;
    };
    if env.payload_type != DECLASSIFICATION_PAYLOAD_TYPE_V1 {
        return false;
    }
    let Ok(payload_cap) = b64url_decoded_len(env.payload_b64.as_bytes()) else {
        return false;
    };
    let mut payload = alloc::vec![0u8; payload_cap];
    let Ok(payload_len) = b64url_decode(env.payload_b64.as_bytes(), &mut payload) else {
        return false;
    };
    payload.truncate(payload_len);

    let pt_bytes = env.payload_type.as_bytes();
    let mut pae = alloc::vec![0u8; pae_len(pt_bytes, &payload)];
    let Ok(pae_n) = pae_write(pt_bytes, &payload, &mut pae) else {
        return false;
    };
    pae.truncate(pae_n);

    // Cryptographically verify every signature against MERGE_AUTHORITY current keys
    // BEFORE parsing payload JSON.
    let mut verified_any = false;
    for sig_res in env.signature_iter() {
        let Ok(sig_entry) = sig_res else {
            return false;
        };
        let Some((alg, pk, _)) = ma_keys.iter().find(|(_, _, k)| k == sig_entry.keyid) else {
            return false;
        };
        if AlgorithmId::from_name(sig_entry.alg) != Some(*alg) {
            return false;
        }
        let Ok(sig_cap) = b64url_decoded_len(sig_entry.sig_b64.as_bytes()) else {
            return false;
        };
        let mut sig_bytes = alloc::vec![0u8; sig_cap];
        let Ok(sig_len) = b64url_decode(sig_entry.sig_b64.as_bytes(), &mut sig_bytes) else {
            return false;
        };
        sig_bytes.truncate(sig_len);
        if pq::verify(*alg, pk, &pae, b"", &sig_bytes).is_err() {
            return false;
        }
        verified_any = true;
    }
    if !verified_any {
        return false;
    }

    let Ok(doc) = parse_strict(&payload) else {
        return false;
    };
    if doc.get("schema").and_then(Value::as_str) != Some("qor.declassification.v1") {
        return false;
    }
    if doc.get("role").and_then(Value::as_str) != Some("MERGE_AUTHORITY") {
        return false;
    }
    let Some(approver) = doc.get("approver_did").and_then(Value::as_str) else {
        return false;
    };
    if approver.is_empty() || expected_approver_did != Some(approver) {
        return false;
    }
    if doc.get("path").and_then(Value::as_str) != Some(expected_path) {
        return false;
    }
    if doc.get("blob_sha256").and_then(Value::as_str) != Some(expected_blob) {
        return false;
    }
    let Some(pr) = doc.get("products_root").and_then(Value::as_str) else {
        return false;
    };
    if !is_hex_len(pr, 64) {
        return false;
    }
    if let Some(exp_pr) = expected_products_root {
        if pr != exp_pr {
            return false;
        }
    }
    let Some(to_tier) = doc.get("to_tier").and_then(Value::as_str) else {
        return false;
    };
    let Some(from_tier) = doc.get("from_tier").and_then(Value::as_str) else {
        return false;
    };
    if !BUNDLE_V2_TAINT_TIERS.contains(&from_tier) || !BUNDLE_V2_TAINT_TIERS.contains(&to_tier) {
        return false;
    }
    if from_tier != expected_from_tier {
        return false;
    }
    if matches!(to_tier, "UNTRUSTED_EXTERNAL" | "QUARANTINED_CONFLICT") {
        return false;
    }
    true
}

/// Wave W4 taint-binding check for `qor.bundle.v2`.
///
/// Wave W4/W5 boundary: checks structural self-consistency of `taint_binding`
/// and cryptographic `MERGE_AUTHORITY` declassification signatures against the
/// bundle's `MERGE_AUTHORITY` KEL. Bundle-level signing of `taint_binding`
/// and live `git diff-tree` cross-checking against the commit graph are tracked
/// for Wave W5.
fn verify_bundle_v2_taint_binding(root: &Value, kel_logs: &Value) -> Result<(), &'static str> {
    let Some(tb) = root.get("taint_binding") else {
        return Ok(());
    };
    if !matches!(tb, Value::Object(_)) {
        return Err("TAINT_BINDING_INVALID");
    }
    let Some(modified) = tb.get("modified_files").and_then(Value::as_array) else {
        return Err("TAINT_BINDING_INVALID");
    };
    let Some(witnessed) = tb.get("witnessed_taints").and_then(Value::as_array) else {
        return Err("TAINT_BINDING_INVALID");
    };

    let mut wt_records: Vec<(&str, &str, &str, &str)> = Vec::new();
    for entry in witnessed {
        let Some(path) = entry.get("path").and_then(Value::as_str) else {
            return Err("TAINT_BINDING_INVALID");
        };
        if validate_canonical_rel_path(path).is_err() {
            return Err("TAINT_BINDING_INVALID");
        }
        let Some(blob) = entry.get("blob_sha256").and_then(Value::as_str) else {
            return Err("TAINT_BINDING_INVALID");
        };
        if !is_hex_len(blob, 64) {
            return Err("TAINT_BINDING_INVALID");
        }
        let Some(tier) = entry.get("taint_tier").and_then(Value::as_str) else {
            return Err("TAINT_BINDING_INVALID");
        };
        if !BUNDLE_V2_TAINT_TIERS.contains(&tier) {
            return Err("TAINT_BINDING_INVALID");
        }
        let Some(pr) = entry.get("products_root").and_then(Value::as_str) else {
            return Err("TAINT_BINDING_INVALID");
        };
        if !is_hex_len(pr, 64) {
            return Err("TAINT_BINDING_INVALID");
        }
        if wt_records.iter().any(|(p, _, _, _)| *p == path) {
            return Err("TAINT_BINDING_DUPLICATE_PATH");
        }
        wt_records.push((path, blob, tier, pr));
    }

    let declass_list: &[Value] = match tb.get("declassifications") {
        None => &[],
        Some(v) => {
            let Some(arr) = v.as_array() else {
                return Err("TAINT_BINDING_INVALID");
            };
            if arr.iter().any(|item| item.as_str().is_none()) {
                return Err("TAINT_BINDING_INVALID");
            }
            arr
        }
    };
    let ma_keys = extract_merge_authority_keys(kel_logs);
    let ma_scid = extract_merge_authority_scid(kel_logs);

    for mf in modified {
        let Some(path) = mf.get("path").and_then(Value::as_str) else {
            return Err("TAINT_BINDING_INVALID");
        };
        if validate_canonical_rel_path(path).is_err() {
            return Err("TAINT_BINDING_INVALID");
        }
        let Some(blob) = mf.get("blob_sha256").and_then(Value::as_str) else {
            return Err("TAINT_BINDING_INVALID");
        };
        if !is_hex_len(blob, 64) {
            return Err("TAINT_BINDING_INVALID");
        }
        match wt_records.iter().find(|(p, b, _, _)| *p == path && *b == blob) {
            None => {
                let ok = declass_list.iter().any(|d| {
                    d.as_str().is_some_and(|env_b64| {
                        verify_bundle_declassification_envelope(
                            env_b64,
                            &ma_keys,
                            ma_scid,
                            path,
                            blob,
                            None,
                            "UNTRUSTED_EXTERNAL",
                        )
                    })
                });
                if !ok {
                    return Err("UNWITNESSED_FILE_QUARANTINED");
                }
            }
            Some((_, _, tier, pr)) => {
                if matches!(*tier, "UNTRUSTED_EXTERNAL" | "QUARANTINED_CONFLICT") {
                    let ok = declass_list.iter().any(|d| {
                        d.as_str().is_some_and(|env_b64| {
                            verify_bundle_declassification_envelope(
                                env_b64,
                                &ma_keys,
                                ma_scid,
                                path,
                                blob,
                                Some(pr),
                                tier,
                            )
                        })
                    });
                    if !ok {
                        return Err("TAINTED_WRITE_REQUIRES_MERGE_AUTHORITY");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Optional Wave W5 MCP tool-schema pin check for `qor.bundle.v2`.
/// Absent field stays backward-compatible with v2.0.0-rc.1 bundles.
fn verify_bundle_v2_mcp_tools(root: &Value) -> Result<(), &'static str> {
    let Some(mcp) = root.get("mcp_tools") else {
        return Ok(());
    };
    if !matches!(mcp, Value::Object(_)) {
        return Err("MCP_TOOLS_INVALID");
    }
    let Some(pinned) = mcp.get("pinned").and_then(Value::as_array) else {
        return Err("MCP_TOOLS_INVALID");
    };
    let Some(observed) = mcp.get("observed").and_then(Value::as_array) else {
        return Err("MCP_TOOLS_INVALID");
    };
    let mut pins: Vec<(&str, &str)> = Vec::new();
    for entry in pinned {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            return Err("MCP_TOOLS_INVALID");
        };
        if name.is_empty() || pins.iter().any(|(n, _)| *n == name) {
            return Err("MCP_TOOLS_INVALID");
        }
        let Some(digest) = entry.get("tool_def_sha256").and_then(Value::as_str) else {
            return Err("MCP_TOOLS_INVALID");
        };
        if !is_hex_len(digest, 64) {
            return Err("MCP_TOOLS_INVALID");
        }
        pins.push((name, digest));
    }
    let mut seen_obs: Vec<&str> = Vec::new();
    for entry in observed {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            return Err("MCP_TOOLS_INVALID");
        };
        if name.is_empty() || seen_obs.contains(&name) {
            return Err("MCP_TOOLS_INVALID");
        }
        seen_obs.push(name);
        let Some(digest) = entry.get("tool_def_sha256").and_then(Value::as_str) else {
            return Err("MCP_TOOLS_INVALID");
        };
        if !is_hex_len(digest, 64) {
            return Err("MCP_TOOLS_INVALID");
        }
        match pins.iter().find(|(n, _)| *n == name) {
            None => return Err("MCP_TOOL_UNPINNED"),
            Some((_, expected)) if *expected != digest => return Err("MCP_TOOL_DEF_MUTATED"),
            Some(_) => {}
        }
    }
    Ok(())
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if !is_hex_len(s, 64) {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[i * 2] as char).to_digit(16)? as u8;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)? as u8;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn parse_canonical_u64_str(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    if !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn opt_u64_field(v: &Value, key: &str) -> Option<u64> {
    match v.get(key) {
        Some(Value::Int(n)) if *n >= 0 => Some(*n as u64),
        Some(Value::String(s)) => parse_canonical_u64_str(s),
        _ => None,
    }
}

/// Optional Wave W5 outbox split-view check for `qor.bundle.v2`.
fn verify_bundle_v2_outbox_envelopes(root: &Value) -> Result<(), (VerdictCode, &'static str)> {
    let Some(val) = root.get("outbox_envelopes") else {
        return Ok(());
    };
    let Some(arr) = val.as_array() else {
        return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
    };
    let mut summaries: Vec<crate::anchor_v2::OutboxEnvelopeSummary> = Vec::with_capacity(arr.len());
    for entry in arr {
        let Some(seat) = entry.get("seat").and_then(Value::as_str) else {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        };
        if seat.is_empty() {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        }
        let Some(host_epoch) = opt_u64_field(entry, "host_epoch") else {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        };
        let Some(epoch_hop_seq) = opt_u64_field(entry, "epoch_hop_seq") else {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        };
        let Some(kel_seq) = opt_u64_field(entry, "kel_seq") else {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        };
        let Some(kel_event_sha256) = entry
            .get("kel_event_sha256")
            .and_then(Value::as_str)
            .and_then(decode_hex_32)
        else {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        };
        let Some(prev_pae_sha256) = entry
            .get("prev_pae_sha256")
            .and_then(Value::as_str)
            .and_then(decode_hex_32)
        else {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        };
        let Some(tree_sha256) = entry
            .get("tree_sha256")
            .and_then(Value::as_str)
            .and_then(decode_hex_32)
        else {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        };
        let Some(pae_sha256) = entry
            .get("pae_sha256")
            .and_then(Value::as_str)
            .and_then(decode_hex_32)
        else {
            return Err((VerdictCode::FailRollbackDetected, "OUTBOX_ENVELOPES_INVALID"));
        };
        summaries.push(crate::anchor_v2::OutboxEnvelopeSummary {
            seat: String::from(seat),
            host_epoch,
            epoch_hop_seq,
            kel_seq,
            kel_event_sha256,
            prev_pae_sha256,
            tree_sha256,
            pae_sha256,
            envelope_bytes: Vec::new(),
        });
    }
    match crate::anchor_v2::check_outbox_split_view(&summaries) {
        Ok(()) => Ok(()),
        Err(crate::anchor_v2::OutboxSplitViewError::Conflict(c)) => match c.kind {
            crate::anchor_v2::SplitViewKind::KelSeqEquivocation => {
                Err((VerdictCode::FailKelDuplicity, "OUTBOX_KEL_DUPLICITY"))
            }
            crate::anchor_v2::SplitViewKind::EpochHopEquivocation
            | crate::anchor_v2::SplitViewKind::PrevPaeFork
            | crate::anchor_v2::SplitViewKind::CheckpointRootMismatch => {
                Err((VerdictCode::FailRollbackDetected, "OUTBOX_SPLIT_VIEW_DETECTED"))
            }
        },
        Err(crate::anchor_v2::OutboxSplitViewError::ScanCapExceeded { .. }) => {
            Err((VerdictCode::FailRollbackDetected, "OUTBOX_SCAN_CAP_EXCEEDED"))
        }
    }
}

/// Optional Wave W5 mandate-attenuation chain check for `qor.bundle.v2`.
fn verify_bundle_v2_mandate_chain(root: &Value) -> Result<(), &'static str> {
    let Some(val) = root.get("mandate_chain") else {
        return Ok(());
    };
    let Some(chain) = val.as_array() else {
        return Err("MANDATE_CHAIN_INVALID");
    };
    if chain.is_empty() {
        return Err("MANDATE_CHAIN_INVALID");
    }
    let mut diff_paths: Vec<&str> = Vec::new();
    if let Some(tb) = root.get("taint_binding") {
        if let Some(modified) = tb.get("modified_files").and_then(Value::as_array) {
            for mf in modified {
                if let Some(p) = mf.get("path").and_then(Value::as_str) {
                    diff_paths.push(p);
                }
            }
        }
    }
    crate::mandate::replay_mandate_chain_against_paths(chain, &diff_paths)
        .map(|_| ())
        .map_err(|_| "MANDATE_CHAIN_VIOLATION")
}
