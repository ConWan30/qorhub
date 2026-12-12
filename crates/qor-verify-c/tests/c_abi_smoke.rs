use std::ffi::{c_char, CStr, CString};
use std::ptr;

use ed25519_dalek::{Signer, SigningKey};
use qor_core::{
    qor_core_free_string, qor_core_version, qor_verify_receipt_v0_json,
    qor_verify_sidecar_v1_json, QorStatus, QOR_MAX_INPUT_BYTES,
};
use qor_verify_core::jcs::{canonicalize, parse_strict, sha256_hex};
use qor_verify_core::sidecar::SIDECAR_SIGNING_DOMAIN;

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

fn take_and_free(ptr: *mut c_char, len: usize) -> String {
    assert!(!ptr.is_null(), "expected non-null out_json");
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("out_json must be UTF-8")
        .to_owned();
    assert_eq!(s.len(), len);
    unsafe { qor_core_free_string(ptr) };
    s
}

fn make_signed_sidecar(sk: &SigningKey, statuses: [(&str, Option<&str>); 6]) -> (String, String) {
    let pub_hex = hex_encode(&sk.verifying_key().to_bytes());
    let key_id = format!("ed25519:{pub_hex}");
    let names = [
        "hid_inputs",
        "imu_volatile",
        "hdmi_audio_onset",
        "haptics_rumble",
        "optical_flow",
        "hud_events",
    ];
    let mut corr_entries = Vec::new();
    for (name, (st, reason)) in names.iter().zip(statuses.iter()) {
        let reason_part = match reason {
            Some(r) => format!(",\"reason\":\"{r}\""),
            None => String::new(),
        };
        corr_entries.push(format!(
            "\"{name}\":{{\"confidence_bps\":9500,\"offset_us\":100,\"sample_count\":12,\"status\":\"{st}\"{reason_part}}}"
        ));
    }
    let unsigned = format!(
        "{{\"clock_sync\":{{\"drift_ppm\":10,\"hid_transport\":\"usb_0x01\",\"warmup_frames_dropped\":12}},\"correlations\":{{{}}},\"imu_privacy\":{{\"ring_buffer_ms\":1500,\"zeroized\":true}},\"key_id\":\"{key_id}\",\"parent_receipt_jcs_sha256\":\"{PARENT_SHA}\",\"schema\":\"qortrio.sidecar.v1\"}}",
        corr_entries.join(",")
    );
    let canon = canonicalize(&parse_strict(unsigned.as_bytes()).unwrap());
    let mut msg = Vec::with_capacity(SIDECAR_SIGNING_DOMAIN.len() + canon.len());
    msg.extend_from_slice(SIDECAR_SIGNING_DOMAIN);
    msg.extend_from_slice(&canon);
    let sig_hex = hex_encode(&sk.sign(&msg).to_bytes());
    let mut signed = unsigned;
    signed.pop();
    signed.push_str(&format!(",\"sig\":\"{sig_hex}\"}}"));
    (signed, pub_hex)
}

#[test]
fn version_and_null_free_safe() {
    let v_ptr = qor_core_version();
    assert!(!v_ptr.is_null());
    let v_str = unsafe { CStr::from_ptr(v_ptr) }.to_str().unwrap();
    assert!(!v_str.is_empty());
    assert!(v_str.contains("qor_core"));

    unsafe { qor_core_free_string(ptr::null_mut()) };
}

fn make_signed_receipt_v0(player_seed: u8, ref_seed: u8, include_ref_sig: bool) -> (String, String) {
    let player_sk = SigningKey::from_bytes(&[player_seed; 32]);
    let ref_sk = SigningKey::from_bytes(&[ref_seed; 32]);
    let player_pub = player_sk.verifying_key().to_bytes();
    let ref_pub = ref_sk.verifying_key().to_bytes();
    let player_hex = hex_encode(&player_pub);
    let ref_hex = hex_encode(&ref_pub);
    let player_kid = &sha256_hex(&player_pub)[..16];
    let ref_kid = &sha256_hex(&ref_pub)[..16];

    let unsigned = format!(
        r#"{{"schema":"qor-receipt/v0","match":{{"match_id":"m1","game":"demo","platform":"pc","scorebug_profile":"test","mode":"single","started_ms":1,"ended_ms":2}},"result":{{"home_score":1,"away_score":0,"quarter":1,"final_t_ms":2,"winner":"home","method":"end_menu_read"}},"players":[{{"role":"home","player_id":"p","pubkey":"{player_hex}","key_kind":"software"}}],"referee":{{"pubkey":"{ref_hex}","key_id":"{ref_kid}","key_kind":"local"}},"challenges":[],"checkpoints":{{}},"agreement":{{"timelines_agree":null,"mismatches":[]}},"signals":{{}},"trust_tier":"single-\u0061ttested"}}"#
    );
    let msg = canonicalize(&parse_strict(unsigned.as_bytes()).unwrap());
    let p_sig = hex_encode(&player_sk.sign(&msg).to_bytes());
    let r_part = if include_ref_sig {
        let r_sig = hex_encode(&ref_sk.sign(&msg).to_bytes());
        format!(r#"{{"key_id":"{ref_kid}","sig":"{r_sig}"}}"#)
    } else {
        String::from("null")
    };
    let signed = format!(
        r#"{},"signatures":{{"players":{{"home":{{"key_id":"{player_kid}","sig":"{p_sig}"}}}},"referee":{r_part}}}}}"#,
        unsigned.strip_suffix('}').unwrap()
    );
    (signed, ref_hex)
}

#[test]
fn receipt_v0_pinned_verify_and_adversarial_rejections() {
    let (valid_receipt, ref_hex) = make_signed_receipt_v0(1, 2, true);
    let pin = CString::new(ref_hex).unwrap();
    let other_ref = SigningKey::from_bytes(&[99u8; 32]);
    let wrong_pin = CString::new(hex_encode(&other_ref.verifying_key().to_bytes())).unwrap();
    let empty_pin = CString::new("").unwrap();
    let bad_hex_pin = CString::new("not-valid-hex").unwrap();

    let mut out_ptr: *mut c_char = ptr::null_mut();
    let mut out_len: usize = 0;

    // 1. Valid signed qor-receipt/v0 with caller-pinned referee pubkey -> QOR_OK (0)
    let st = unsafe {
        qor_verify_receipt_v0_json(
            valid_receipt.as_ptr(),
            valid_receipt.len(),
            pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st, QorStatus::Ok);
    assert_eq!(st as i32, 0);
    let out_str = take_and_free(out_ptr, out_len);
    assert!(out_str.contains("\"ok\":true"));
    assert!(out_str.contains("\"scope\":\"envelope_signatures_only\""));
    assert!(out_str.contains("\"schema\":\"qor-receipt/v0\""));
    assert!(out_str.contains("\"match_id\":\"m1\""));
    assert!(out_str.contains("\"verified_signers\":[\"home\",\"referee\"]"));
    assert!(out_str.contains(
        "\"receipt_jcs_sha256\":\"75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad\""
    ));

    // 2. Unpinned (NULL / "") -> QOR_ERR_VERIFY_FAILED (4) + PINNED_PUBKEY_REQUIRED
    for bad in [ptr::null(), empty_pin.as_ptr()] {
        let st_u = unsafe {
            qor_verify_receipt_v0_json(
                valid_receipt.as_ptr(),
                valid_receipt.len(),
                bad,
                &mut out_ptr,
                &mut out_len,
            )
        };
        assert_eq!(st_u, QorStatus::ErrVerifyFailed);
        assert_eq!(st_u as i32, 4);
        assert!(take_and_free(out_ptr, out_len).contains("\"error_code\":\"PINNED_PUBKEY_REQUIRED\""));
    }

    // 3. Invalid pubkey hex -> QOR_ERR_VERIFY_FAILED (4) + INVALID_PUBKEY_HEX
    let st_hex = unsafe {
        qor_verify_receipt_v0_json(
            valid_receipt.as_ptr(),
            valid_receipt.len(),
            bad_hex_pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_hex, QorStatus::ErrVerifyFailed);
    assert_eq!(st_hex as i32, 4);
    assert!(take_and_free(out_ptr, out_len).contains("\"error_code\":\"INVALID_PUBKEY_HEX\""));

    // 4. Wrong referee pubkey -> QOR_ERR_VERIFY_FAILED (4)
    let st_wp = unsafe {
        qor_verify_receipt_v0_json(
            valid_receipt.as_ptr(),
            valid_receipt.len(),
            wrong_pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_wp, QorStatus::ErrVerifyFailed);
    assert_eq!(st_wp as i32, 4);
    let _ = take_and_free(out_ptr, out_len);

    // 5. Tampered payload -> QOR_ERR_VERIFY_FAILED (4)
    let tampered = valid_receipt.replace("\"home_score\":1", "\"home_score\":9");
    let st_tp = unsafe {
        qor_verify_receipt_v0_json(
            tampered.as_ptr(),
            tampered.len(),
            pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_tp, QorStatus::ErrVerifyFailed);
    assert_eq!(st_tp as i32, 4);
    let _ = take_and_free(out_ptr, out_len);

    // 6. Missing referee signature -> QOR_ERR_VERIFY_FAILED (4)
    let (no_ref, _) = make_signed_receipt_v0(1, 2, false);
    let st_nr = unsafe {
        qor_verify_receipt_v0_json(
            no_ref.as_ptr(),
            no_ref.len(),
            pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_nr, QorStatus::ErrVerifyFailed);
    assert_eq!(st_nr as i32, 4);
    let _ = take_and_free(out_ptr, out_len);

    // 7. Mutated key_id -> QOR_ERR_VERIFY_FAILED (4)
    let ref_pub = SigningKey::from_bytes(&[2u8; 32]).verifying_key().to_bytes();
    let ref_kid = &sha256_hex(&ref_pub)[..16];
    let bad_kid = valid_receipt.replacen(ref_kid, "0000000000000000", 1);
    let st_bk = unsafe {
        qor_verify_receipt_v0_json(
            bad_kid.as_ptr(),
            bad_kid.len(),
            pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_bk, QorStatus::ErrVerifyFailed);
    assert_eq!(st_bk as i32, 4);
    let _ = take_and_free(out_ptr, out_len);

    // 8. Malformed / float / duplicate-key JSON -> numeric status 3 (QOR_ERR_INVALID_JSON)
    for bad_json in [
        "{not json",
        "{\"schema\":\"qor-receipt/v0\",\"x\":1.5}",
        "{\"schema\":\"qor-receipt/v0\",\"schema\":\"qor-receipt/v0\"}",
    ] {
        let st_inv = unsafe {
            qor_verify_receipt_v0_json(
                bad_json.as_ptr(),
                bad_json.len(),
                pin.as_ptr(),
                &mut out_ptr,
                &mut out_len,
            )
        };
        assert_eq!(st_inv, QorStatus::ErrInvalidJson, "input {bad_json}");
        assert_eq!(st_inv as i32, 3, "input {bad_json}");
        let _ = take_and_free(out_ptr, out_len);
    }
}

#[test]
fn sidecar_v1_verdicts_unpinned_reject_and_tamper_wrong_pubkey() {
    let sk = SigningKey::from_bytes(&[29u8; 32]);
    let other_sk = SigningKey::from_bytes(&[30u8; 32]);
    let other_pub = CString::new(hex_encode(&other_sk.verifying_key().to_bytes())).unwrap();
    let empty_pin = CString::new("").unwrap();

    // 1. PASS
    let (pass_json, pub_hex) = make_signed_sidecar(&sk, [("PASS", None); 6]);
    let pin = CString::new(pub_hex).unwrap();
    let mut out_ptr: *mut c_char = ptr::null_mut();
    let mut out_len: usize = 0;
    let st = unsafe {
        qor_verify_sidecar_v1_json(
            pass_json.as_ptr(),
            pass_json.len(),
            pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st, QorStatus::Ok);
    assert_eq!(st as i32, 0);
    let out_pass = take_and_free(out_ptr, out_len);
    assert!(out_pass.contains("\"verdict\":\"PASS\""));

    // SHOULD-1: Unpinned (NULL or "") pubkey must fail closed with numeric status 4
    for bad_pin in [ptr::null(), empty_pin.as_ptr()] {
        let st_unpin = unsafe {
            qor_verify_sidecar_v1_json(
                pass_json.as_ptr(),
                pass_json.len(),
                bad_pin,
                &mut out_ptr,
                &mut out_len,
            )
        };
        assert_eq!(st_unpin, QorStatus::ErrVerifyFailed);
        assert_eq!(st_unpin as i32, 4);
        assert!(take_and_free(out_ptr, out_len).contains("\"error_code\":\"PINNED_PUBKEY_REQUIRED\""));
    }

    // 2. PARTIAL
    let mut partial_st = [("PASS", None); 6];
    partial_st[5] = ("NOT_SCORABLE", Some("hud_occluded"));
    let (partial_json, _) = make_signed_sidecar(&sk, partial_st);
    let st_p = unsafe {
        qor_verify_sidecar_v1_json(
            partial_json.as_ptr(),
            partial_json.len(),
            pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_p, QorStatus::Ok);
    assert!(take_and_free(out_ptr, out_len).contains("\"verdict\":\"PARTIAL\""));

    // 3. ABSTAIN_UNCERTAIN
    let mut abstain_st = [("PASS", None); 6];
    abstain_st[2] = ("ABSTAIN_UNCERTAIN", Some("low_snr"));
    let (abstain_json, _) = make_signed_sidecar(&sk, abstain_st);
    let st_a = unsafe {
        qor_verify_sidecar_v1_json(
            abstain_json.as_ptr(),
            abstain_json.len(),
            pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_a, QorStatus::Ok);
    assert!(take_and_free(out_ptr, out_len).contains("\"verdict\":\"ABSTAIN_UNCERTAIN\""));

    // Wrong pinned pubkey -> numeric status 4 (QOR_ERR_VERIFY_FAILED)
    let st_wrong = unsafe {
        qor_verify_sidecar_v1_json(
            pass_json.as_ptr(),
            pass_json.len(),
            other_pub.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_wrong, QorStatus::ErrVerifyFailed);
    assert_eq!(st_wrong as i32, 4);
    let _ = take_and_free(out_ptr, out_len);

    // Tampered signature -> numeric status 4 (QOR_ERR_VERIFY_FAILED)
    let mut tampered = pass_json.clone();
    let idx = tampered.rfind("\"sig\":\"").unwrap() + 7;
    let repl = if &tampered[idx..idx + 1] == "0" { "1" } else { "0" };
    tampered.replace_range(idx..idx + 1, repl);
    let st_tamp = unsafe {
        qor_verify_sidecar_v1_json(
            tampered.as_ptr(),
            tampered.len(),
            pin.as_ptr(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_tamp, QorStatus::ErrVerifyFailed);
    assert_eq!(st_tamp as i32, 4);
    let _ = take_and_free(out_ptr, out_len);
}

#[test]
fn fail_closed_null_zero_utf8_and_exact_16mib_boundary() {
    let sample = b"{}";
    let mut out_ptr: *mut c_char = ptr::dangling_mut();
    let mut out_len: usize = 999;

    assert_eq!(
        unsafe {
            qor_verify_sidecar_v1_json(
                sample.as_ptr(),
                sample.len(),
                ptr::null(),
                ptr::null_mut(),
                &mut out_len,
            )
        } as i32,
        1
    );
    assert_eq!(
        unsafe {
            qor_verify_receipt_v0_json(
                sample.as_ptr(),
                sample.len(),
                ptr::null(),
                &mut out_ptr,
                ptr::null_mut(),
            )
        } as i32,
        1
    );

    assert_eq!(
        unsafe {
            qor_verify_sidecar_v1_json(ptr::null(), 10, ptr::null(), &mut out_ptr, &mut out_len)
        } as i32,
        1
    );
    assert!(out_ptr.is_null());
    assert_eq!(out_len, 0);

    assert_eq!(
        unsafe {
            qor_verify_receipt_v0_json(sample.as_ptr(), 0, ptr::null(), &mut out_ptr, &mut out_len)
        } as i32,
        1
    );
    assert!(out_ptr.is_null());
    assert_eq!(out_len, 0);

    let bad_utf8: [u8; 3] = [0xff, 0xfe, 0xfd];
    assert_eq!(
        unsafe {
            qor_verify_sidecar_v1_json(
                bad_utf8.as_ptr(),
                bad_utf8.len(),
                ptr::null(),
                &mut out_ptr,
                &mut out_len,
            )
        } as i32,
        2
    );
    assert!(out_ptr.is_null());
    assert_eq!(out_len, 0);

    // SHOULD-2: Exact 16 MiB passes size-cap gate (reaches strict JSON parse -> status 3),
    // while 16 MiB + 1 is rejected before slicing with status 5 (QOR_ERR_INPUT_TOO_LARGE).
    let exact_16mib = vec![b' '; QOR_MAX_INPUT_BYTES];
    let st_exact = unsafe {
        qor_verify_sidecar_v1_json(
            exact_16mib.as_ptr(),
            exact_16mib.len(),
            ptr::null(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_exact, QorStatus::ErrInvalidJson);
    assert_eq!(st_exact as i32, 3);
    let _ = take_and_free(out_ptr, out_len);

    let st_over = unsafe {
        qor_verify_sidecar_v1_json(
            sample.as_ptr(),
            QOR_MAX_INPUT_BYTES + 1,
            ptr::null(),
            &mut out_ptr,
            &mut out_len,
        )
    };
    assert_eq!(st_over, QorStatus::ErrInputTooLarge);
    assert_eq!(st_over as i32, 5);
    assert!(out_ptr.is_null());
    assert_eq!(out_len, 0);
}
