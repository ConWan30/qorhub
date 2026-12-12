use ed25519_dalek::{Signer, SigningKey};
use qor_verify_core::sidecar::SIDECAR_SIGNING_DOMAIN;
use qor_verify_core::{canonicalize, parse_strict, verify_sidecar_v1, SidecarVerdict, VerifyError};

const PARENT_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
    out
}

fn test_signing_key(seed_byte: u8) -> (SigningKey, String, String) {
    let sk = SigningKey::from_bytes(&[seed_byte; 32]);
    let pub_hex = hex_encode(&sk.verifying_key().to_bytes());
    let key_id = format!("ed25519:{pub_hex}");
    (sk, pub_hex, key_id)
}

fn sign_sidecar_object(sk: &SigningKey, unsigned_json: &str) -> String {
    let val = parse_strict(unsigned_json.as_bytes()).expect("valid unsigned JSON");
    let canon = canonicalize(&val);
    let mut msg = Vec::with_capacity(SIDECAR_SIGNING_DOMAIN.len() + canon.len());
    msg.extend_from_slice(SIDECAR_SIGNING_DOMAIN);
    msg.extend_from_slice(&canon);
    let sig_hex = hex_encode(&sk.sign(&msg).to_bytes());
    let mut trimmed = unsigned_json.trim_end().to_string();
    assert!(trimmed.ends_with('}'));
    trimmed.pop();
    format!("{trimmed},\"sig\":\"{sig_hex}\"}}")
}

fn build_sidecar_unsigned(
    key_id: &str,
    parent_sha: &str,
    warmup: i64,
    zeroized: bool,
    corr_statuses: [(&str, Option<&str>); 6],
) -> String {
    let names = [
        "hid_inputs",
        "imu_volatile",
        "hdmi_audio_onset",
        "haptics_rumble",
        "optical_flow",
        "hud_events",
    ];
    let mut corr_entries = Vec::new();
    for (name, (st, reason)) in names.iter().zip(corr_statuses.iter()) {
        let reason_part = match reason {
            Some(r) => format!(",\"reason\":\"{r}\""),
            None => String::new(),
        };
        corr_entries.push(format!(
            "\"{name}\":{{\"confidence_bps\":9500,\"offset_us\":120,\"sample_count\":42,\"status\":\"{st}\"{reason_part}}}"
        ));
    }
    format!(
        "{{\"clock_sync\":{{\"drift_ppm\":12,\"hid_transport\":\"usb_0x01\",\"warmup_frames_dropped\":{warmup}}},\"correlations\":{{{}}},\"imu_privacy\":{{\"ring_buffer_ms\":1500,\"zeroized\":{zeroized}}},\"key_id\":\"{key_id}\",\"parent_receipt_jcs_sha256\":\"{parent_sha}\",\"schema\":\"qortrio.sidecar.v1\"}}",
        corr_entries.join(",")
    )
}

#[test]
fn happy_paths_cover_all_four_verdicts() {
    let (sk, pub_hex, key_id) = test_signing_key(7);

    // 1. PASS: all 6 PASS
    let pass_json = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 12, true, [("PASS", None); 6]),
    );
    let s_pass = verify_sidecar_v1(&pass_json, PARENT_SHA, &pub_hex).expect("PASS");
    assert_eq!(s_pass.verdict, SidecarVerdict::Pass);
    assert_eq!(s_pass.pass_count, 6);
    assert_eq!(s_pass.fail_count, 0);

    // 2. PARTIAL: 5 PASS + 1 NOT_SCORABLE
    let mut partial_st = [("PASS", None); 6];
    partial_st[5] = ("NOT_SCORABLE", Some("hud occluded"));
    let partial_json = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, partial_st),
    );
    let s_partial = verify_sidecar_v1(&partial_json, PARENT_SHA, &pub_hex).expect("PARTIAL");
    assert_eq!(s_partial.verdict, SidecarVerdict::Partial);
    assert_eq!(s_partial.pass_count, 5);
    assert_eq!(s_partial.not_scorable_count, 1);

    // 3. ABSTAIN_UNCERTAIN: 5 PASS + 1 ABSTAIN_UNCERTAIN
    let mut abstain_st = [("PASS", None); 6];
    abstain_st[2] = ("ABSTAIN_UNCERTAIN", Some("low audio snr"));
    let abstain_json = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, abstain_st),
    );
    let s_abstain = verify_sidecar_v1(&abstain_json, PARENT_SHA, &pub_hex).expect("ABSTAIN");
    assert_eq!(s_abstain.verdict, SidecarVerdict::AbstainUncertain);
    assert_eq!(s_abstain.abstain_count, 1);

    // 4. FAIL: 5 PASS + 1 FAIL
    let mut fail_st = [("PASS", None); 6];
    fail_st[0] = ("FAIL", Some("hid timing mismatch"));
    let fail_json = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, fail_st),
    );
    let s_fail = verify_sidecar_v1(&fail_json, PARENT_SHA, &pub_hex).expect("FAIL");
    assert_eq!(s_fail.verdict, SidecarVerdict::Fail);
    assert_eq!(s_fail.fail_count, 1);
}

#[test]
fn negative_sig_parent_pubkey_and_key_id() {
    let (sk, pub_hex, key_id) = test_signing_key(9);
    let (_, other_pub_hex, _) = test_signing_key(10);
    let valid_json = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, [("PASS", None); 6]),
    );

    // Tampered signature
    let mut tampered = valid_json.clone();
    let idx = tampered.rfind("\"sig\":\"").unwrap() + 7;
    let repl = if &tampered[idx..idx + 1] == "0" { "1" } else { "0" };
    tampered.replace_range(idx..idx + 1, repl);
    assert_eq!(
        verify_sidecar_v1(&tampered, PARENT_SHA, &pub_hex),
        Err(VerifyError::BadSignature)
    );

    // Wrong expected parent hash
    let wrong_parent = "f".repeat(64);
    assert_eq!(
        verify_sidecar_v1(&valid_json, &wrong_parent, &pub_hex),
        Err(VerifyError::ParentHashMismatch)
    );

    // Wrong pinned pubkey
    assert_eq!(
        verify_sidecar_v1(&valid_json, PARENT_SHA, &other_pub_hex),
        Err(VerifyError::RoleKeyMismatch)
    );

    // Invalid key_id format
    let bad_kid = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned("not-a-key-id", PARENT_SHA, 10, true, [("PASS", None); 6]),
    );
    assert_eq!(
        verify_sidecar_v1(&bad_kid, PARENT_SHA, &pub_hex),
        Err(VerifyError::BadKeyId)
    );
}

#[test]
fn negative_schema_privacy_correlations_and_jcs_hygiene() {
    let (sk, pub_hex, key_id) = test_signing_key(11);

    // Float in field -> FLOAT_FORBIDDEN
    let with_float = build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, [("PASS", None); 6])
        .replace("\"drift_ppm\":12", "\"drift_ppm\":12.5");
    assert_eq!(
        verify_sidecar_v1(&with_float, PARENT_SHA, &pub_hex),
        Err(VerifyError::FloatForbidden)
    );

    // bps > 10000 -> CORRELATION_INVALID
    let high_bps = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, [("PASS", None); 6])
            .replacen("\"confidence_bps\":9500", "\"confidence_bps\":10001", 1),
    );
    assert_eq!(
        verify_sidecar_v1(&high_bps, PARENT_SHA, &pub_hex),
        Err(VerifyError::CorrelationInvalid)
    );

    // warmup_frames_dropped < 10 -> CLOCK_SYNC_INVALID
    let low_warmup = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 9, true, [("PASS", None); 6]),
    );
    assert_eq!(
        verify_sidecar_v1(&low_warmup, PARENT_SHA, &pub_hex),
        Err(VerifyError::ClockSyncInvalid)
    );

    // zeroized: false -> IMU_PRIVACY_INVALID
    let not_zeroized = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, false, [("PASS", None); 6]),
    );
    assert_eq!(
        verify_sidecar_v1(&not_zeroized, PARENT_SHA, &pub_hex),
        Err(VerifyError::ImuPrivacyInvalid)
    );

    // raw_imu_samples present -> RAW_BIOMETRIC_FORBIDDEN
    let with_raw_imu = build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, [("PASS", None); 6])
        .replace(
            "\"ring_buffer_ms\":1500",
            "\"raw_imu_samples\":[1,2,3],\"ring_buffer_ms\":1500",
        );
    assert_eq!(
        verify_sidecar_v1(&with_raw_imu, PARENT_SHA, &pub_hex),
        Err(VerifyError::RawBiometricForbidden)
    );

    // Missing reason on ABSTAIN_UNCERTAIN / NOT_SCORABLE / FAIL
    for st in ["ABSTAIN_UNCERTAIN", "NOT_SCORABLE", "FAIL"] {
        let mut arr = [("PASS", None); 6];
        arr[0] = (st, None);
        let missing_reason = sign_sidecar_object(
            &sk,
            &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, arr),
        );
        assert_eq!(
            verify_sidecar_v1(&missing_reason, PARENT_SHA, &pub_hex),
            Err(VerifyError::CorrelationInvalid)
        );
    }

    // Extra correlation key -> CORRELATION_INVALID
    let extra_corr = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, [("PASS", None); 6]).replace(
            "\"hud_events\":",
            "\"extra_metric\":{\"confidence_bps\":100,\"offset_us\":0,\"sample_count\":1,\"status\":\"PASS\"},\"hud_events\":",
        ),
    );
    assert_eq!(
        verify_sidecar_v1(&extra_corr, PARENT_SHA, &pub_hex),
        Err(VerifyError::CorrelationInvalid)
    );

    // BOM, CR, duplicate key
    let valid_json = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, [("PASS", None); 6]),
    );
    let with_bom = format!("\u{feff}{valid_json}");
    assert_eq!(
        verify_sidecar_v1(&with_bom, PARENT_SHA, &pub_hex),
        Err(VerifyError::BomForbidden)
    );
    let with_cr = format!("{valid_json}\r\n");
    assert_eq!(
        verify_sidecar_v1(&with_cr, PARENT_SHA, &pub_hex),
        Err(VerifyError::CrForbidden)
    );
    let dup_key = valid_json.replace(
        "\"schema\":\"qortrio.sidecar.v1\"",
        "\"schema\":\"qortrio.sidecar.v1\",\"schema\":\"qortrio.sidecar.v1\"",
    );
    assert_eq!(
        verify_sidecar_v1(&dup_key, PARENT_SHA, &pub_hex),
        Err(VerifyError::DuplicateKey)
    );
}

#[test]
fn table_driven_boundary_cases() {
    let (sk, pub_hex, key_id) = test_signing_key(23);
    let base_unsigned = build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, [("PASS", None); 6]);
    let base_signed = sign_sidecar_object(&sk, &base_unsigned);

    // (1) All-6 NOT_SCORABLE returns ABSTAIN_UNCERTAIN (not PARTIAL)
    let all_not_scorable = sign_sidecar_object(
        &sk,
        &build_sidecar_unsigned(
            &key_id,
            PARENT_SHA,
            10,
            true,
            [("NOT_SCORABLE", Some("signal unavailable")); 6],
        ),
    );
    let summary_ns = verify_sidecar_v1(&all_not_scorable, PARENT_SHA, &pub_hex)
        .expect("all-6 NOT_SCORABLE must verify as ABSTAIN_UNCERTAIN");
    assert_eq!(summary_ns.verdict, SidecarVerdict::AbstainUncertain);
    assert_eq!(summary_ns.pass_count, 0);
    assert_eq!(summary_ns.not_scorable_count, 6);

    // Accepted boundary values: ring_buffer_ms 1 & 3000, drift_ppm -5000 & 5000, hid_transport bt_0x31
    let accepted_cases: &[(&str, &str, &str)] = &[
        ("ring_buffer_ms=1", "\"ring_buffer_ms\":1500", "\"ring_buffer_ms\":1"),
        ("ring_buffer_ms=3000", "\"ring_buffer_ms\":1500", "\"ring_buffer_ms\":3000"),
        ("drift_ppm=-5000", "\"drift_ppm\":12", "\"drift_ppm\":-5000"),
        ("drift_ppm=5000", "\"drift_ppm\":12", "\"drift_ppm\":5000"),
        ("hid_transport=bt_0x31", "\"hid_transport\":\"usb_0x01\"", "\"hid_transport\":\"bt_0x31\""),
    ];
    for &(label, old, new) in accepted_cases {
        let doc = sign_sidecar_object(&sk, &base_unsigned.replace(old, new));
        let res = verify_sidecar_v1(&doc, PARENT_SHA, &pub_hex)
            .unwrap_or_else(|e| panic!("expected OK for {label}, got {e:?}"));
        assert_eq!(res.verdict, SidecarVerdict::Pass, "case {label}");
    }

    // (2)–(7) Rejected payload boundary table
    let rejected_cases: &[(&str, &str, &str, VerifyError)] = &[
        ("ring_buffer_ms=0", "\"ring_buffer_ms\":1500", "\"ring_buffer_ms\":0", VerifyError::ImuPrivacyInvalid),
        ("ring_buffer_ms=3001", "\"ring_buffer_ms\":1500", "\"ring_buffer_ms\":3001", VerifyError::ImuPrivacyInvalid),
        ("wrong_schema", "\"schema\":\"qortrio.sidecar.v1\"", "\"schema\":\"qortrio.sidecar.v2\"", VerifyError::SidecarSchemaInvalid),
        ("drift_ppm=-5001", "\"drift_ppm\":12", "\"drift_ppm\":-5001", VerifyError::ClockSyncInvalid),
        ("drift_ppm=5001", "\"drift_ppm\":12", "\"drift_ppm\":5001", VerifyError::ClockSyncInvalid),
        ("invalid_hid_transport", "\"hid_transport\":\"usb_0x01\"", "\"hid_transport\":\"ble_0x99\"", VerifyError::ClockSyncInvalid),
        ("negative_sample_count", "\"sample_count\":42", "\"sample_count\":-1", VerifyError::CorrelationInvalid),
        ("extra_key_clock_sync", "\"warmup_frames_dropped\":10", "\"extra_cs\":1,\"warmup_frames_dropped\":10", VerifyError::ClockSyncInvalid),
        ("extra_key_imu_privacy", "\"zeroized\":true", "\"extra_imu\":1,\"zeroized\":true", VerifyError::ImuPrivacyInvalid),
    ];
    for (label, old, new, expected_err) in rejected_cases {
        let doc = sign_sidecar_object(&sk, &base_unsigned.replacen(old, new, 1));
        assert_eq!(
            verify_sidecar_v1(&doc, PARENT_SHA, &pub_hex),
            Err(expected_err.clone()),
            "case {label}"
        );
    }

    // (8) Whitespace-only reason rejected for FAIL, ABSTAIN_UNCERTAIN, NOT_SCORABLE
    for status in ["FAIL", "ABSTAIN_UNCERTAIN", "NOT_SCORABLE"] {
        let mut statuses = [("PASS", None); 6];
        statuses[0] = (status, Some("   \\t\\n "));
        let doc = sign_sidecar_object(
            &sk,
            &build_sidecar_unsigned(&key_id, PARENT_SHA, 10, true, statuses),
        );
        assert_eq!(
            verify_sidecar_v1(&doc, PARENT_SHA, &pub_hex),
            Err(VerifyError::CorrelationInvalid),
            "whitespace-only reason for {status}"
        );
    }

    // (9) Malformed expected_parent_sha256 rejected
    let upper_parent = PARENT_SHA.to_uppercase();
    let short_parent = &PARENT_SHA[..62];
    let non_hex_parent = format!("{}zz", &PARENT_SHA[..62]);
    for bad_parent in [upper_parent.as_str(), short_parent, non_hex_parent.as_str(), ""] {
        assert_eq!(
            verify_sidecar_v1(&base_signed, bad_parent, &pub_hex),
            Err(VerifyError::PinnedParentInvalid),
            "malformed expected_parent_sha256={bad_parent:?}"
        );
    }
}
