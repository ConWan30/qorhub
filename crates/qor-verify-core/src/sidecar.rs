use alloc::string::String;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::error::VerifyError;
use crate::jcs::{canonicalize, decode_hex, parse_strict, sha256_hex, validate_key_id, Value};

pub const SIDECAR_SCHEMA_V1: &str = "qortrio.sidecar.v1";
pub const SIDECAR_SIGNING_DOMAIN: &[u8] = b"qortrio.sidecar.v1\n";

const FORBIDDEN_BIOMETRIC_KEYS: &[&str] = &[
    "raw_imu_samples",
    "imu_samples",
    "gyro_samples",
    "accel_samples",
];

const REQUIRED_CORRELATION_KEYS: &[&str] = &[
    "hid_inputs",
    "imu_volatile",
    "hdmi_audio_onset",
    "haptics_rumble",
    "optical_flow",
    "hud_events",
];

const ALLOWED_TOP_LEVEL_KEYS: &[&str] = &[
    "schema",
    "parent_receipt_jcs_sha256",
    "clock_sync",
    "imu_privacy",
    "correlations",
    "key_id",
    "sig",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SidecarVerdict {
    Pass,
    Partial,
    AbstainUncertain,
    Fail,
}

impl SidecarVerdict {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Partial => "PARTIAL",
            Self::AbstainUncertain => "ABSTAIN_UNCERTAIN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SidecarSummary {
    pub sidecar_jcs_sha256: String,
    pub parent_receipt_jcs_sha256: String,
    pub key_id: String,
    pub pass_count: u8,
    pub fail_count: u8,
    pub abstain_count: u8,
    pub not_scorable_count: u8,
    pub verdict: SidecarVerdict,
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn scan_forbidden_biometrics(value: &Value) -> Result<(), VerifyError> {
    match value {
        Value::Object(rows) => {
            for (k, v) in rows {
                if FORBIDDEN_BIOMETRIC_KEYS.contains(&k.as_str()) {
                    return Err(VerifyError::RawBiometricForbidden);
                }
                scan_forbidden_biometrics(v)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                scan_forbidden_biometrics(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_clock_sync(val: &Value) -> Result<(), VerifyError> {
    let Value::Object(rows) = val else {
        return Err(VerifyError::ClockSyncInvalid);
    };
    if rows.len() != 3 {
        return Err(VerifyError::ClockSyncInvalid);
    }
    let warmup = val
        .get("warmup_frames_dropped")
        .and_then(Value::as_int)
        .ok_or(VerifyError::ClockSyncInvalid)?;
    if warmup < 10 {
        return Err(VerifyError::ClockSyncInvalid);
    }
    let drift = val
        .get("drift_ppm")
        .and_then(Value::as_int)
        .ok_or(VerifyError::ClockSyncInvalid)?;
    if !(-5000..=5000).contains(&drift) {
        return Err(VerifyError::ClockSyncInvalid);
    }
    let transport = val
        .get("hid_transport")
        .and_then(Value::as_str)
        .ok_or(VerifyError::ClockSyncInvalid)?;
    if transport != "usb_0x01" && transport != "bt_0x31" {
        return Err(VerifyError::ClockSyncInvalid);
    }
    Ok(())
}

fn validate_imu_privacy(val: &Value) -> Result<(), VerifyError> {
    let Value::Object(rows) = val else {
        return Err(VerifyError::ImuPrivacyInvalid);
    };
    if rows.len() != 2 {
        return Err(VerifyError::ImuPrivacyInvalid);
    }
    let ring_ms = val
        .get("ring_buffer_ms")
        .and_then(Value::as_int)
        .ok_or(VerifyError::ImuPrivacyInvalid)?;
    if !(1..=3000).contains(&ring_ms) {
        return Err(VerifyError::ImuPrivacyInvalid);
    }
    let Some(Value::Bool(zeroized)) = val.get("zeroized") else {
        return Err(VerifyError::ImuPrivacyInvalid);
    };
    if !*zeroized {
        return Err(VerifyError::ImuPrivacyInvalid);
    }
    Ok(())
}

fn validate_correlations(val: &Value) -> Result<(u8, u8, u8, u8), VerifyError> {
    let Value::Object(rows) = val else {
        return Err(VerifyError::CorrelationInvalid);
    };
    if rows.len() != REQUIRED_CORRELATION_KEYS.len() {
        return Err(VerifyError::CorrelationInvalid);
    }
    for (k, _) in rows {
        if !REQUIRED_CORRELATION_KEYS.contains(&k.as_str()) {
            return Err(VerifyError::CorrelationInvalid);
        }
    }

    let mut pass_count: u8 = 0;
    let mut fail_count: u8 = 0;
    let mut abstain_count: u8 = 0;
    let mut not_scorable_count: u8 = 0;

    for req_key in REQUIRED_CORRELATION_KEYS {
        let entry = val.get(req_key).ok_or(VerifyError::CorrelationInvalid)?;
        let Value::Object(fields) = entry else {
            return Err(VerifyError::CorrelationInvalid);
        };
        for (fk, _) in fields {
            if fk != "status"
                && fk != "confidence_bps"
                && fk != "sample_count"
                && fk != "offset_us"
                && fk != "reason"
            {
                return Err(VerifyError::CorrelationInvalid);
            }
        }
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .ok_or(VerifyError::CorrelationInvalid)?;
        let bps = entry
            .get("confidence_bps")
            .and_then(Value::as_int)
            .ok_or(VerifyError::CorrelationInvalid)?;
        if !(0..=10_000).contains(&bps) {
            return Err(VerifyError::CorrelationInvalid);
        }
        let samples = entry
            .get("sample_count")
            .and_then(Value::as_int)
            .ok_or(VerifyError::CorrelationInvalid)?;
        if samples < 0 {
            return Err(VerifyError::CorrelationInvalid);
        }
        let _offset_us = entry
            .get("offset_us")
            .and_then(Value::as_int)
            .ok_or(VerifyError::CorrelationInvalid)?;

        let reason_opt = match entry.get("reason") {
            None => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(VerifyError::CorrelationInvalid),
        };

        match status {
            "PASS" => {
                pass_count += 1;
            }
            "FAIL" => {
                if reason_opt.is_none_or(|r| r.trim().is_empty()) {
                    return Err(VerifyError::CorrelationInvalid);
                }
                fail_count += 1;
            }
            "ABSTAIN_UNCERTAIN" => {
                if reason_opt.is_none_or(|r| r.trim().is_empty()) {
                    return Err(VerifyError::CorrelationInvalid);
                }
                abstain_count += 1;
            }
            "NOT_SCORABLE" => {
                if reason_opt.is_none_or(|r| r.trim().is_empty()) {
                    return Err(VerifyError::CorrelationInvalid);
                }
                not_scorable_count += 1;
            }
            _ => return Err(VerifyError::CorrelationInvalid),
        }
    }

    Ok((pass_count, fail_count, abstain_count, not_scorable_count))
}

pub fn verify_sidecar_v1(
    sidecar_json: &str,
    expected_parent_sha256: &str,
    pinned_pubkey_hex: &str,
) -> Result<SidecarSummary, VerifyError> {
    if !is_lower_hex_64(expected_parent_sha256) {
        return Err(VerifyError::PinnedParentInvalid);
    }
    let pub_bytes = decode_hex(pinned_pubkey_hex, 32).ok_or(VerifyError::PinnedPubkeyInvalid)?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| VerifyError::PinnedPubkeyInvalid)?;
    let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|_| VerifyError::PinnedPubkeyInvalid)?;

    let root = parse_strict(sidecar_json.as_bytes())?;
    scan_forbidden_biometrics(&root)?;

    let Value::Object(ref top_rows) = root else {
        return Err(VerifyError::SidecarSchemaInvalid);
    };
    if top_rows.len() != ALLOWED_TOP_LEVEL_KEYS.len() {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    for (k, _) in top_rows {
        if !ALLOWED_TOP_LEVEL_KEYS.contains(&k.as_str()) {
            return Err(VerifyError::SidecarSchemaInvalid);
        }
    }

    let schema = root
        .get("schema")
        .and_then(Value::as_str)
        .ok_or(VerifyError::SidecarSchemaInvalid)?;
    if schema != SIDECAR_SCHEMA_V1 {
        return Err(VerifyError::SidecarSchemaInvalid);
    }

    let parent_sha = root
        .get("parent_receipt_jcs_sha256")
        .and_then(Value::as_str)
        .ok_or(VerifyError::SidecarSchemaInvalid)?;
    if !is_lower_hex_64(parent_sha) {
        return Err(VerifyError::SidecarSchemaInvalid);
    }
    if parent_sha != expected_parent_sha256 {
        return Err(VerifyError::ParentHashMismatch);
    }

    let clock_sync = root
        .get("clock_sync")
        .ok_or(VerifyError::ClockSyncInvalid)?;
    validate_clock_sync(clock_sync)?;

    let imu_privacy = root
        .get("imu_privacy")
        .ok_or(VerifyError::ImuPrivacyInvalid)?;
    validate_imu_privacy(imu_privacy)?;

    let correlations = root
        .get("correlations")
        .ok_or(VerifyError::CorrelationInvalid)?;
    let (pass_count, fail_count, abstain_count, not_scorable_count) =
        validate_correlations(correlations)?;

    let key_id = root
        .get("key_id")
        .and_then(Value::as_str)
        .ok_or(VerifyError::BadKeyId)?;
    validate_key_id(key_id)?;
    let key_hex = key_id
        .strip_prefix("ed25519:")
        .ok_or(VerifyError::BadKeyId)?;
    if key_hex != pinned_pubkey_hex {
        return Err(VerifyError::RoleKeyMismatch);
    }

    let sig_hex = root
        .get("sig")
        .and_then(Value::as_str)
        .ok_or(VerifyError::BadSignature)?;
    let sig_bytes = decode_hex(sig_hex, 64).ok_or(VerifyError::BadSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| VerifyError::BadSignature)?;
    let signature = Signature::from_bytes(&sig_arr);

    let unsigned_rows: Vec<(String, Value)> = top_rows
        .iter()
        .filter(|(k, _)| k != "sig")
        .cloned()
        .collect();
    let unsigned_jcs = canonicalize(&Value::Object(unsigned_rows));
    let mut signed_msg = Vec::with_capacity(SIDECAR_SIGNING_DOMAIN.len() + unsigned_jcs.len());
    signed_msg.extend_from_slice(SIDECAR_SIGNING_DOMAIN);
    signed_msg.extend_from_slice(&unsigned_jcs);
    vk.verify_strict(&signed_msg, &signature)
        .map_err(|_| VerifyError::BadSignature)?;

    let verdict = if fail_count > 0 {
        SidecarVerdict::Fail
    } else if abstain_count > 0 || pass_count == 0 {
        SidecarVerdict::AbstainUncertain
    } else if not_scorable_count > 0 {
        SidecarVerdict::Partial
    } else {
        SidecarVerdict::Pass
    };

    let full_jcs = canonicalize(&root);
    let sidecar_jcs_sha256 = sha256_hex(&full_jcs);

    Ok(SidecarSummary {
        sidecar_jcs_sha256,
        parent_receipt_jcs_sha256: String::from(parent_sha),
        key_id: String::from(key_id),
        pass_count,
        fail_count,
        abstain_count,
        not_scorable_count,
        verdict,
    })
}
