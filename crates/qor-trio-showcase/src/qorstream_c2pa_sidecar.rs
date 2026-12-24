//! QorStream scrubbed clip → optional C2PA BMFF hash sidecar.
//!
//! A scrubbed `.qormoment.tar` / fMP4 asset can carry a detached
//! `c2pa.hash.bmff.v2`/`c2pa.hash.bmff.v3` style hash manifest: an
//! ordered list of hashed BMFF box paths plus the exclusion list that
//! covers the manifest box itself. `check_c2pa_sidecar` enforces the
//! structural contract (closed key sets, `sha256` digests, absolute
//! `/box[...]` paths, a declared `manifest_label`, and at least one
//! exclusion covering the manifest's own top-level `uuid` box) — it
//! does NOT evaluate media semantics; see the showcase README for the
//! honest limits (re-encoding strips embedded manifests, soft
//! bindings are probabilistic leads, pre-capture injection is out of
//! scope).

use qor_verify_core::error::VerifyError;
use qor_verify_core::jcs::{canonicalize, decode_hex, parse_strict, Value};
use qor_verify_core::jcs_v2::validate_v2;

/// Schema identifier for the sidecar document.
pub const C2PA_SIDECAR_SCHEMA: &str = "qorstream.c2pa_sidecar.v1";
/// C2PA BMFF hash manifest labels (v2 and v3 generations).
pub const C2PA_LABEL_V2: &str = "c2pa.hash.bmff.v2";
pub const C2PA_LABEL_V3: &str = "c2pa.hash.bmff.v3";
/// Only SHA-256 box hashing is emitted or accepted.
pub const C2PA_HASH_ALG: &str = "sha256";

const TOP_KEYS: &[&str] = &[
    "alg",
    "asset_sha256",
    "box_hashes",
    "created_ms",
    "exclusions",
    "manifest_label",
    "name",
    "schema",
];
const BOX_KEYS: &[&str] = &["path", "sha256"];
const EXCLUSION_KEYS: &[&str] = &["xpath"];
const MAX_BOXES: usize = 4096;
const MAX_NAME_LEN: usize = 128;

/// One hashed BMFF box entry: an absolute slash path plus its digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BmffBoxHash {
    pub path: String,
    pub sha256_hex: String,
}

/// Result of a structurally checked sidecar manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct C2paSidecarSummary {
    pub manifest_label: String,
    pub asset_sha256: String,
    pub box_count: usize,
    pub exclusion_count: usize,
}

fn closed_keys(rows: &[(String, Value)], allowed: &[&str]) -> bool {
    rows.iter().all(|(k, _)| allowed.contains(&k.as_str()))
}

fn req_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, VerifyError> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or(VerifyError::SidecarSchemaInvalid)
}

fn req_hex<'a>(v: &'a Value, key: &str, bytes: usize) -> Result<&'a str, VerifyError> {
    let s = req_str(v, key)?;
    if decode_hex(s, bytes).is_none() {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    Ok(s)
}

fn req_arr<'a>(v: &'a Value, key: &str) -> Result<&'a [Value], VerifyError> {
    v.get(key)
        .and_then(Value::as_array)
        .ok_or(VerifyError::SidecarSchemaInvalid)
}

fn check_path(s: &str) -> Result<(), VerifyError> {
    if s.len() > MAX_NAME_LEN || !s.starts_with('/') || s.len() < 2 {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    if !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    Ok(())
}

/// An exclusion xpath covers the manifest box itself only when it
/// names a top-level `uuid` box — `/uuid` or `/uuid[<digits>]`. The
/// C2PA manifest attaches as a top-level `uuid` BMFF box, so without
/// at least one such exclusion the hashed box set would include the
/// self-referential manifest and no digest set could be stable.
/// Nested `uuid` exclusions (e.g. `/moov/trak[0]/uuid[0]`) name other
/// boxes and do not satisfy this gate.
fn covers_manifest_box(xpath: &str) -> bool {
    let Some(rest) = xpath.strip_prefix("/uuid") else {
        return false;
    };
    rest.is_empty()
        || (rest.len() > 2
            && rest.starts_with('[')
            && rest.ends_with(']')
            && rest[1..rest.len() - 1].bytes().all(|b| b.is_ascii_digit()))
}

/// Emit a canonical `qorstream.c2pa_sidecar.v1` document. `boxes` are
/// `/`-rooted BMFF paths with hex digests; `exclusion_xpaths` must
/// cover the manifest box itself — at least one top-level `uuid` box
/// xpath (`/uuid` or `/uuid[<digits>]`, e.g. `/uuid[1]`), which
/// `check_c2pa_sidecar` enforces on read.
pub fn emit_c2pa_sidecar(
    manifest_label: &str,
    asset_sha256_hex: &str,
    boxes: &[BmffBoxHash],
    exclusion_xpaths: &[&str],
    name: Option<&str>,
    created_ms: Option<u64>,
) -> String {
    let box_rows: Vec<Value> = boxes
        .iter()
        .map(|b| {
            Value::Object(vec![
                ("path".to_string(), Value::String(b.path.clone())),
                (
                    "sha256".to_string(),
                    Value::String(b.sha256_hex.clone()),
                ),
            ])
        })
        .collect();
    let excl_rows: Vec<Value> = exclusion_xpaths
        .iter()
        .map(|x| {
            Value::Object(vec![(
                "xpath".to_string(),
                Value::String((*x).to_string()),
            )])
        })
        .collect();
    let mut rows = vec![
        ("alg".to_string(), Value::String(C2PA_HASH_ALG.to_string())),
        (
            "asset_sha256".to_string(),
            Value::String(asset_sha256_hex.to_string()),
        ),
        ("box_hashes".to_string(), Value::Array(box_rows)),
    ];
    if let Some(ms) = created_ms {
        rows.push((
            "created_ms".to_string(),
            Value::String(ms.to_string()),
        ));
    }
    rows.push(("exclusions".to_string(), Value::Array(excl_rows)));
    rows.push((
        "manifest_label".to_string(),
        Value::String(manifest_label.to_string()),
    ));
    if let Some(n) = name {
        rows.push(("name".to_string(), Value::String(n.to_string())));
    }
    rows.push((
        "schema".to_string(),
        Value::String(C2PA_SIDECAR_SCHEMA.to_string()),
    ));
    String::from_utf8(canonicalize(&Value::Object(rows))).expect("canonical JSON is UTF-8")
}

/// Structural check of a `qorstream.c2pa_sidecar.v1` document.
/// `expected_asset_sha256`, when pinned, must equal the manifest's
/// `asset_sha256` or the check fails with `ParentHashMismatch`.
pub fn check_c2pa_sidecar(
    sidecar_json: &[u8],
    expected_asset_sha256: Option<&str>,
) -> Result<C2paSidecarSummary, VerifyError> {
    validate_v2(sidecar_json)?;
    let root = parse_strict(sidecar_json)?;
    let Value::Object(top_rows) = &root else {
        return Err(VerifyError::SidecarSchemaInvalid);
    };
    if !closed_keys(top_rows, TOP_KEYS) {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    if req_str(&root, "schema")? != C2PA_SIDECAR_SCHEMA {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    if req_str(&root, "alg")? != C2PA_HASH_ALG {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    let label = req_str(&root, "manifest_label")?;
    if label != C2PA_LABEL_V2 && label != C2PA_LABEL_V3 {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    let asset_sha256 = req_hex(&root, "asset_sha256", 32)?;
    if let Some(want) = expected_asset_sha256 {
        if decode_hex(want, 32).is_none() {
            return Err(VerifyError::PinnedParentInvalid);
        }
        if asset_sha256 != want {
            return Err(VerifyError::ParentHashMismatch);
        }
    }
    if let Some(n) = root.get("name") {
        let n = n.as_str().ok_or(VerifyError::SidecarSchemaInvalid)?;
        if n.is_empty() || n.len() > MAX_NAME_LEN {
            return Err(VerifyError::SidecarSchemaInvalid);
        }
    }
    if let Some(ms) = root.get("created_ms") {
        let s = ms.as_str().ok_or(VerifyError::SidecarSchemaInvalid)?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(VerifyError::SidecarSchemaInvalid);
        }
        let _n: u64 = s.parse().map_err(|_| VerifyError::SidecarSchemaInvalid)?;
    }

    let boxes = req_arr(&root, "box_hashes")?;
    if boxes.is_empty() || boxes.len() > MAX_BOXES {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    let mut seen_paths: Vec<&str> = Vec::with_capacity(boxes.len());
    for b in boxes {
        let Value::Object(rows) = b else {
            return Err(VerifyError::SidecarSchemaInvalid);
        };
        if rows.len() != BOX_KEYS.len() || !closed_keys(rows, BOX_KEYS) {
            return Err(VerifyError::SidecarSchemaInvalid);
        }
        let path = req_str(b, "path")?;
        check_path(path)?;
        if seen_paths.contains(&path) {
            return Err(VerifyError::SidecarSchemaInvalid);
        }
        seen_paths.push(path);
        req_hex(b, "sha256", 32)?;
    }

    let exclusions = req_arr(&root, "exclusions")?;
    if exclusions.is_empty() || exclusions.len() > MAX_BOXES {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    let mut manifest_box_excluded = false;
    for e in exclusions {
        let Value::Object(rows) = e else {
            return Err(VerifyError::SidecarSchemaInvalid);
        };
        if rows.len() != EXCLUSION_KEYS.len() || !closed_keys(rows, EXCLUSION_KEYS) {
            return Err(VerifyError::SidecarSchemaInvalid);
        }
        let xpath = req_str(e, "xpath")?;
        check_path(xpath)?;
        manifest_box_excluded |= covers_manifest_box(xpath);
    }
    if !manifest_box_excluded {
        return Err(VerifyError::SidecarSchemaInvalid);
    }

    Ok(C2paSidecarSummary {
        manifest_label: label.to_string(),
        asset_sha256: asset_sha256.to_string(),
        box_count: boxes.len(),
        exclusion_count: exclusions.len(),
    })
}
