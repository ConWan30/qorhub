use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::VerifyingKey;

use crate::chain::RoleKey;
use crate::error::VerifyError;
use crate::jcs::{canonicalize, decode_hex, parse_strict, sha256_hex, validate_key_id, Value};

pub const KEYS_MANIFEST_SCHEMA_V1: &str = "qorhub.keys.v1";

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "priv",
    "priv_key",
    "private",
    "private_key",
    "private_hex",
    "seed",
    "secret",
    "secret_key",
    "signing_key",
    "sk",
    "pem",
    "pkcs8",
    "passphrase",
    "mnemonic",
];

const ALLOWED_TOP_KEYS: &[&str] = &[
    "schema",
    "label",
    "referee",
    "players",
    "sidecar_pubkey",
    "stamp_pubkey",
    "roles",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyManifest {
    pub schema: String,
    pub label: String,
    pub referee: Option<[u8; 32]>,
    pub players: Vec<(String, [u8; 32])>,
    pub sidecar_pubkey: Option<String>,
    pub stamp_pubkey: Option<String>,
    pub roles: Vec<RoleKey>,
    pub manifest_jcs_sha256: String,
}

fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_role_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn contains_private_key_ascii(s: &str) -> bool {
    s.as_bytes()
        .windows(11)
        .any(|w| w.eq_ignore_ascii_case(b"PRIVATE KEY"))
}

pub(crate) fn scan_secrets(value: &Value) -> Result<(), VerifyError> {
    match value {
        Value::Object(rows) => {
            for (k, v) in rows {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_SECRET_KEYS.contains(&lower.as_str()) || contains_private_key_ascii(k) {
                    return Err(VerifyError::PrivateKeyForbidden);
                }
                scan_secrets(v)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                scan_secrets(item)?;
            }
            Ok(())
        }
        Value::String(s) => {
            if contains_private_key_ascii(s) {
                return Err(VerifyError::PrivateKeyForbidden);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(crate) fn parse_ed25519_pubkey_hex(hex: &str) -> Result<[u8; 32], VerifyError> {
    let bytes = decode_hex(hex, 32).ok_or(VerifyError::PinnedPubkeyInvalid)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| VerifyError::PinnedPubkeyInvalid)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| VerifyError::PinnedPubkeyInvalid)?;
    Ok(arr)
}

fn parse_optional_pubkey(
    root: &Value,
    key: &str,
) -> Result<Option<([u8; 32], String)>, VerifyError> {
    match root.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(hex)) => {
            let arr = parse_ed25519_pubkey_hex(hex)?;
            Ok(Some((arr, hex.clone())))
        }
        Some(_) => Err(VerifyError::ManifestSchemaInvalid),
    }
}

pub fn parse_key_manifest_v1(manifest_json: &str) -> Result<KeyManifest, VerifyError> {
    let root = parse_strict(manifest_json.as_bytes())?;
    scan_secrets(&root)?;

    let Value::Object(top_rows) = &root else {
        return Err(VerifyError::ManifestSchemaInvalid);
    };
    for (k, _) in top_rows {
        if !ALLOWED_TOP_KEYS.contains(&k.as_str()) {
            return Err(VerifyError::ManifestSchemaInvalid);
        }
    }

    let schema = root
        .get("schema")
        .and_then(Value::as_str)
        .ok_or(VerifyError::ManifestSchemaInvalid)?;
    if schema != KEYS_MANIFEST_SCHEMA_V1 {
        return Err(VerifyError::ManifestSchemaInvalid);
    }

    let label = root
        .get("label")
        .and_then(Value::as_str)
        .ok_or(VerifyError::ManifestSchemaInvalid)?;
    if label.trim().is_empty() || label.len() > 128 || has_ascii_control(label) {
        return Err(VerifyError::ManifestSchemaInvalid);
    }

    let referee = parse_optional_pubkey(&root, "referee")?.map(|(arr, _)| arr);
    let sidecar_pubkey = parse_optional_pubkey(&root, "sidecar_pubkey")?.map(|(_, hex)| hex);
    let stamp_pubkey = parse_optional_pubkey(&root, "stamp_pubkey")?.map(|(_, hex)| hex);

    let mut players: Vec<(String, [u8; 32])> = Vec::new();
    if let Some(players_val) = root.get("players") {
        let items = players_val
            .as_array()
            .ok_or(VerifyError::ManifestSchemaInvalid)?;
        for item in items {
            let Value::Object(entry_rows) = item else {
                return Err(VerifyError::ManifestSchemaInvalid);
            };
            if entry_rows.len() != 2 {
                return Err(VerifyError::ManifestSchemaInvalid);
            }
            let handle = item
                .get("handle")
                .and_then(Value::as_str)
                .ok_or(VerifyError::ManifestSchemaInvalid)?;
            if handle.trim().is_empty()
                || handle.chars().count() > 64
                || has_ascii_control(handle)
            {
                return Err(VerifyError::ManifestSchemaInvalid);
            }
            if players.iter().any(|(existing, _)| existing == handle) {
                return Err(VerifyError::ManifestSchemaInvalid);
            }
            let pubkey_hex = item
                .get("pubkey")
                .and_then(Value::as_str)
                .ok_or(VerifyError::ManifestSchemaInvalid)?;
            let pubkey = parse_ed25519_pubkey_hex(pubkey_hex)?;
            players.push((String::from(handle), pubkey));
        }
    }

    let mut roles: Vec<RoleKey> = Vec::new();
    if let Some(roles_val) = root.get("roles") {
        let items = roles_val
            .as_array()
            .ok_or(VerifyError::ManifestSchemaInvalid)?;
        for item in items {
            let Value::Object(entry_rows) = item else {
                return Err(VerifyError::ManifestSchemaInvalid);
            };
            if entry_rows.len() != 2 {
                return Err(VerifyError::ManifestSchemaInvalid);
            }
            let role = item
                .get("role")
                .and_then(Value::as_str)
                .ok_or(VerifyError::ManifestSchemaInvalid)?;
            if !is_valid_role_name(role) {
                return Err(VerifyError::ManifestSchemaInvalid);
            }
            let key_id = item
                .get("key_id")
                .and_then(Value::as_str)
                .ok_or(VerifyError::ManifestSchemaInvalid)?;
            validate_key_id(key_id)?;
            let key_bytes = decode_hex(&key_id[8..], 32).ok_or(VerifyError::BadKeyId)?;
            let key_arr: [u8; 32] = key_bytes.try_into().map_err(|_| VerifyError::BadKeyId)?;
            VerifyingKey::from_bytes(&key_arr).map_err(|_| VerifyError::BadKeyId)?;
            if !roles
                .iter()
                .any(|old| old.role == role && old.key_id == key_id)
            {
                roles.push(RoleKey {
                    role: String::from(role),
                    key_id: String::from(key_id),
                });
            }
        }
    }

    if referee.is_none()
        && players.is_empty()
        && sidecar_pubkey.is_none()
        && stamp_pubkey.is_none()
        && roles.is_empty()
    {
        return Err(VerifyError::NoTrustRoot);
    }

    let manifest_jcs_sha256 = sha256_hex(&canonicalize(&root));

    Ok(KeyManifest {
        schema: String::from(KEYS_MANIFEST_SCHEMA_V1),
        label: String::from(label),
        referee,
        players,
        sidecar_pubkey,
        stamp_pubkey,
        roles,
        manifest_jcs_sha256,
    })
}
