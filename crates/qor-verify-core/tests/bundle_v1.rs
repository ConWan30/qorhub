use ed25519_dalek::{Signer, SigningKey};
use qor_verify_core::chain::{LOG_DOMAIN, ZERO_HASH};
use qor_verify_core::jcs::{canonicalize, parse_strict, sha256_hex, Value};
use qor_verify_core::sidecar::SIDECAR_SIGNING_DOMAIN;
use qor_verify_core::{
    frame_domain_message, parse_key_manifest_v1, verify_bundle_v1, VerifyError, HASH_STAMP_CLAIMS,
    HASH_STAMP_ID_LABEL, HASH_STAMP_SCHEMA_V1, HASH_STAMP_SIG_LABEL,
};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn pub_hex(sk: &SigningKey) -> String {
    hex(&sk.verifying_key().to_bytes())
}

fn signed_receipt(home_sk: &SigningKey, ref_sk: &SigningKey) -> (String, String) {
    let home_pub = pub_hex(home_sk);
    let ref_pub = pub_hex(ref_sk);
    let home_kid = sha256_hex(&home_sk.verifying_key().to_bytes())[..16].to_owned();
    let ref_kid = sha256_hex(&ref_sk.verifying_key().to_bytes())[..16].to_owned();
    let unsigned = format!(
        "{{\"agreement\":{{\"mismatches\":[],\"timelines_agree\":null}},\"challenges\":[],\"checkpoints\":{{}},\"match\":{{\"ended_ms\":2,\"game\":\"demo\",\"match_id\":\"m1\",\"mode\":\"single\",\"platform\":\"pc\",\"scorebug_profile\":\"test\",\"started_ms\":1}},\"players\":[{{\"key_kind\":\"software\",\"player_id\":\"p\",\"pubkey\":\"{home_pub}\",\"role\":\"home\"}}],\"referee\":{{\"key_id\":\"{ref_kid}\",\"key_kind\":\"local\",\"pubkey\":\"{ref_pub}\"}},\"result\":{{\"away_score\":0,\"final_t_ms\":2,\"home_score\":1,\"method\":\"end_menu_read\",\"quarter\":1,\"winner\":\"home\"}},\"schema\":\"qor-receipt/v0\",\"signals\":{{}},\"trust_tier\":\"single-\\u0061ttested\"}}"
    );
    let payload = canonicalize(&parse_strict(unsigned.as_bytes()).unwrap());
    let home_sig = hex(&home_sk.sign(&payload).to_bytes());
    let ref_sig = hex(&ref_sk.sign(&payload).to_bytes());
    let mut signed = unsigned;
    signed.pop();
    signed.push_str(&format!(
        ",\"signatures\":{{\"players\":{{\"home\":{{\"key_id\":\"{home_kid}\",\"sig\":\"{home_sig}\"}}}},\"referee\":{{\"key_id\":\"{ref_kid}\",\"sig\":\"{ref_sig}\"}}}}}}"
    ));
    let receipt_sha = sha256_hex(&canonicalize(&parse_strict(signed.as_bytes()).unwrap()));
    (signed, receipt_sha)
}

fn signed_sidecar(sk: &SigningKey, parent_sha: &str, hud_status: &str) -> String {
    let pub_h = pub_hex(sk);
    let kid = format!("ed25519:{pub_h}");
    let hud_entry = if hud_status == "PASS" {
        "{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}".to_owned()
    } else {
        format!("{{\"confidence_bps\":2000,\"offset_us\":0,\"reason\":\"hud check\",\"sample_count\":2,\"status\":\"{hud_status}\"}}")
    };
    let unsigned = format!(
        "{{\"clock_sync\":{{\"drift_ppm\":0,\"hid_transport\":\"usb_0x01\",\"warmup_frames_dropped\":12}},\"correlations\":{{\"haptics_rumble\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"hdmi_audio_onset\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"hid_inputs\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"hud_events\":{hud_entry},\"imu_volatile\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"optical_flow\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}}}},\"imu_privacy\":{{\"ring_buffer_ms\":1000,\"zeroized\":true}},\"key_id\":\"{kid}\",\"parent_receipt_jcs_sha256\":\"{parent_sha}\",\"schema\":\"qortrio.sidecar.v1\"}}"
    );
    let canon = canonicalize(&parse_strict(unsigned.as_bytes()).unwrap());
    let mut msg = Vec::with_capacity(SIDECAR_SIGNING_DOMAIN.len() + canon.len());
    msg.extend_from_slice(SIDECAR_SIGNING_DOMAIN);
    msg.extend_from_slice(&canon);
    let sig_hex = hex(&sk.sign(&msg).to_bytes());
    let mut signed = unsigned;
    signed.pop();
    signed.push_str(&format!(",\"sig\":\"{sig_hex}\"}}"));
    signed
}

fn signed_stamp(sk: &SigningKey, receipt_sha: Option<&str>) -> String {
    let pub_bytes = sk.verifying_key().to_bytes();
    let pub_h = hex(&pub_bytes);
    let key_id = sha256_hex(&pub_bytes)[..16].to_owned();
    let digests = match receipt_sha {
        Some(r) => format!(
            "{{\"chunks\":12,\"hand_timeline_head\":\"{}\",\"hand_timeline_sha256\":\"{}\",\"receipt_sha256\":\"{r}\"}}",
            "11".repeat(32),
            "22".repeat(32)
        ),
        None => format!(
            "{{\"chunks\":12,\"hand_timeline_head\":\"{}\",\"hand_timeline_sha256\":\"{}\"}}",
            "11".repeat(32),
            "22".repeat(32)
        ),
    };
    let claims_json =
        String::from_utf8(canonicalize(&Value::String(HASH_STAMP_CLAIMS.into()))).unwrap();
    let u_raw = format!(
        "{{\"alg\":\"Ed25519\",\"claims\":{claims_json},\"client_nonce\":\"{}\",\"digests\":{digests},\"issued_wall_ms\":1796980000000,\"key_id\":\"{key_id}\",\"ledger_seq\":7,\"prev_ledger_sha256\":\"{}\",\"schema\":\"{HASH_STAMP_SCHEMA_V1}\",\"service\":\"qortime-aux-hash-stamp\"}}",
        "44".repeat(32),
        "00".repeat(32)
    );
    let u_bytes = canonicalize(&parse_strict(u_raw.as_bytes()).unwrap());
    let u_str = String::from_utf8(u_bytes.clone()).unwrap();
    let stamp_id = sha256_hex(&frame_domain_message(HASH_STAMP_ID_LABEL, &u_bytes).unwrap());
    let sig_msg = frame_domain_message(HASH_STAMP_SIG_LABEL, &u_bytes).unwrap();
    let sig_hex = hex(&sk.sign(&sig_msg).to_bytes());
    format!(
        "{{\"public_key\":\"{pub_h}\",\"schema\":\"{HASH_STAMP_SCHEMA_V1}\",\"sig\":\"{sig_hex}\",\"stamp_id\":\"{stamp_id}\",\"unsigned_payload\":{u_str}}}"
    )
}

fn signed_log_entry(seq: i64, prev: &str, sk: &SigningKey, body_json: &str) -> (String, String) {
    let kid = format!("ed25519:{}", pub_hex(sk));
    let unsigned = format!(
        "{{\"body\":{body_json},\"entry_type\":\"{}\",\"key_id\":\"{kid}\",\"prev_hash\":\"{prev}\",\"role\":\"RUNNER\",\"schema_version\":\"qorhub.log.v0.6\",\"seq\":{seq}}}",
        if seq == 0 { "trust_root" } else { "hop" }
    );
    let canon = canonicalize(&parse_strict(unsigned.as_bytes()).unwrap());
    let mut msg = LOG_DOMAIN.to_vec();
    msg.extend_from_slice(&canon);
    let sig_hex = hex(&sk.sign(&msg).to_bytes());
    let mut full = unsigned;
    full.pop();
    full.push_str(&format!(",\"sig\":\"{sig_hex}\"}}"));
    let hash = sha256_hex(&canonicalize(&parse_strict(full.as_bytes()).unwrap()));
    (full, hash)
}

fn full_manifest(
    home_pub: &str,
    ref_pub: &str,
    sidecar_pub: Option<&str>,
    stamp_pub: Option<&str>,
    runner_pub: Option<&str>,
) -> String {
    let sc = sidecar_pub
        .map(|s| format!("\"{s}\""))
        .unwrap_or_else(|| String::from("null"));
    let st = stamp_pub
        .map(|s| format!("\"{s}\""))
        .unwrap_or_else(|| String::from("null"));
    let roles = runner_pub
        .map(|s| format!("[{{\"key_id\":\"ed25519:{s}\",\"role\":\"RUNNER\"}}]"))
        .unwrap_or_else(|| String::from("[]"));
    format!(
        "{{\"label\":\"stage03-test\",\"players\":[{{\"handle\":\"home\",\"pubkey\":\"{home_pub}\"}}],\"referee\":\"{ref_pub}\",\"roles\":{roles},\"schema\":\"qorhub.keys.v1\",\"sidecar_pubkey\":{sc},\"stamp_pubkey\":{st}}}"
    )
}

#[test]
fn keys_manifest_rejects_secrets_extra_keys_and_empty_roots() {
    let ref_pub = pub_hex(&key(2));
    for bad_secret in [
        format!("{{\"label\":\"x\",\"priv\":\"deadbeef\",\"referee\":\"{ref_pub}\",\"schema\":\"qorhub.keys.v1\"}}"),
        format!("{{\"label\":\"x\",\"nested\":{{\"SEED\":\"00\"}},\"referee\":\"{ref_pub}\",\"schema\":\"qorhub.keys.v1\"}}"),
        format!("{{\"label\":\"-----BEGIN\x20PRIVATE KEY-----\",\"referee\":\"{ref_pub}\",\"schema\":\"qorhub.keys.v1\"}}"),
        format!("{{\"label\":\"-----begin\x20private key-----\",\"referee\":\"{ref_pub}\",\"schema\":\"qorhub.keys.v1\"}}"),
        "{\"mnemonic\":\"word\"}".to_owned(),
    ] {
        assert_eq!(
            parse_key_manifest_v1(&bad_secret),
            Err(VerifyError::PrivateKeyForbidden),
            "{bad_secret}"
        );
    }

    assert_eq!(
        parse_key_manifest_v1("{\"label\":\"x\",\"referee\":null,\"players\":[],\"roles\":[],\"schema\":\"qorhub.keys.v1\"}"),
        Err(VerifyError::NoTrustRoot)
    );
    assert_eq!(
        parse_key_manifest_v1(&format!("{{\"extra\":1,\"label\":\"x\",\"referee\":\"{ref_pub}\",\"schema\":\"qorhub.keys.v1\"}}")),
        Err(VerifyError::ManifestSchemaInvalid)
    );
    assert_eq!(
        parse_key_manifest_v1(&format!("{{\"label\":\"bad\\nlabel\",\"referee\":\"{ref_pub}\",\"schema\":\"qorhub.keys.v1\"}}")),
        Err(VerifyError::ManifestSchemaInvalid)
    );
    assert_eq!(
        parse_key_manifest_v1("{\"label\":\"x\",\"roles\":[{\"key_id\":\"bad\",\"role\":\"RUNNER\"}],\"schema\":\"qorhub.keys.v1\"}"),
        Err(VerifyError::BadKeyId)
    );
    assert_eq!(
        parse_key_manifest_v1(&format!("{{\"label\":\"x\",\"referee\":\"{}\",\"schema\":\"qorhub.keys.v1\"}}", ref_pub.to_uppercase())),
        Err(VerifyError::PinnedPubkeyInvalid)
    );
}

#[test]
fn match_bundle_coupled_verdicts_and_negative_gates() {
    let home_sk = key(1);
    let ref_sk = key(2);
    let sc_sk = key(3);
    let st_sk = key(4);
    let (receipt, receipt_sha) = signed_receipt(&home_sk, &ref_sk);
    let manifest = full_manifest(
        &pub_hex(&home_sk),
        &pub_hex(&ref_sk),
        Some(&pub_hex(&sc_sk)),
        Some(&pub_hex(&st_sk)),
        None,
    );

    // 1. Coupled full across all 4 sidecar verdicts (never upgrades uncertainty)
    for (status, expected_verdict) in [
        ("PASS", "PASS"),
        ("ABSTAIN_UNCERTAIN", "ABSTAIN_UNCERTAIN"),
        ("NOT_SCORABLE", "PARTIAL"),
        ("FAIL", "FAIL"),
    ] {
        let sidecar = signed_sidecar(&sc_sk, &receipt_sha, status);
        let stamp = signed_stamp(&st_sk, Some(&receipt_sha));
        let bundle = format!(
            "{{\"bundle_id\":\"b-{status}\",\"created_ms\":10,\"hash_stamp\":{stamp},\"kind\":\"match\",\"receipt\":{receipt},\"schema\":\"qor.bundle.v1\",\"sidecar\":{sidecar}}}"
        );
        let sum = verify_bundle_v1(&bundle, &manifest).unwrap();
        assert_eq!(sum.verdict, expected_verdict);
        assert_eq!(sum.scope, "bundle-match-coupled-full");
        assert_eq!(sum.match_id.as_deref(), Some("m1"));
        assert_eq!(sum.receipt_jcs_sha256.as_deref(), Some(receipt_sha.as_str()));
        assert!(sum.stamp_id.is_some());
    }

    // 2. Partial combinations: receipt+sidecar, receipt+stamp, receipt-only
    let sidecar = signed_sidecar(&sc_sk, &receipt_sha, "ABSTAIN_UNCERTAIN");
    let stamp = signed_stamp(&st_sk, Some(&receipt_sha));
    let b_rs = format!(
        "{{\"kind\":\"match\",\"receipt\":{receipt},\"schema\":\"qor.bundle.v1\",\"sidecar\":{sidecar}}}"
    );
    let s_rs = verify_bundle_v1(&b_rs, &manifest).unwrap();
    assert_eq!(s_rs.verdict, "ABSTAIN_UNCERTAIN");
    assert_eq!(s_rs.scope, "bundle-match-receipt-and-sidecar");

    let b_rst = format!(
        "{{\"hash_stamp\":{stamp},\"kind\":\"match\",\"receipt\":{receipt},\"schema\":\"qor.bundle.v1\"}}"
    );
    let s_rst = verify_bundle_v1(&b_rst, &manifest).unwrap();
    assert_eq!(s_rst.verdict, "PASS");
    assert_eq!(s_rst.scope, "bundle-match-receipt-and-stamp-only");

    let b_r = format!("{{\"kind\":\"match\",\"receipt\":{receipt},\"schema\":\"qor.bundle.v1\"}}");
    let s_r = verify_bundle_v1(&b_r, &manifest).unwrap();
    assert_eq!(s_r.verdict, "PASS");
    assert_eq!(s_r.scope, "bundle-match-receipt-signatures-only");

    // 3. Negative gates: missing stamp/sidecar pin -> NO_TRUST_ROOT; wrong stamp digest -> STAMP_DIGEST_MISMATCH
    let no_stamp_manifest = full_manifest(
        &pub_hex(&home_sk),
        &pub_hex(&ref_sk),
        Some(&pub_hex(&sc_sk)),
        None,
        None,
    );
    assert_eq!(
        verify_bundle_v1(&b_rst, &no_stamp_manifest),
        Err(VerifyError::NoTrustRoot)
    );

    let wrong_stamp = signed_stamp(&st_sk, Some(&"ff".repeat(32)));
    let b_wrong_st = format!(
        "{{\"hash_stamp\":{wrong_stamp},\"kind\":\"match\",\"receipt\":{receipt},\"schema\":\"qor.bundle.v1\"}}"
    );
    assert_eq!(
        verify_bundle_v1(&b_wrong_st, &manifest),
        Err(VerifyError::StampDigestMismatch)
    );

    let no_receipt_stamp = signed_stamp(&st_sk, None);
    let b_missing_rec_st = format!(
        "{{\"hash_stamp\":{no_receipt_stamp},\"kind\":\"match\",\"receipt\":{receipt},\"schema\":\"qor.bundle.v1\"}}"
    );
    assert_eq!(
        verify_bundle_v1(&b_missing_rec_st, &manifest),
        Err(VerifyError::StampDigestMismatch)
    );

    // Cross-kind forbidden key -> BUNDLE_SCHEMA_INVALID
    let b_cross = format!(
        "{{\"commit_sha\":\"{}\",\"kind\":\"match\",\"receipt\":{receipt},\"schema\":\"qor.bundle.v1\"}}",
        "aa".repeat(20)
    );
    assert_eq!(
        verify_bundle_v1(&b_cross, &manifest),
        Err(VerifyError::BundleSchemaInvalid)
    );

    // Secret keys inside open receipt.signals / lowercase PEM -> PRIVATE_KEY_FORBIDDEN
    let b_sig_secret = b_r.replace("\"signals\":{}", "\"signals\":{\"private_key\":\"00\"}");
    assert_eq!(
        verify_bundle_v1(&b_sig_secret, &manifest),
        Err(VerifyError::PrivateKeyForbidden)
    );
    let b_sig_pem = b_r.replace(
        "\"signals\":{}",
        "\"signals\":{\"note\":\"-----begin\x20private key-----\"}",
    );
    assert_eq!(
        verify_bundle_v1(&b_sig_pem, &manifest),
        Err(VerifyError::PrivateKeyForbidden)
    );
}

#[test]
fn agent_log_bundle_commit_sha_and_stamp_binding() {
    let run_sk = key(5);
    let st_sk = key(6);
    let c1 = "aa".repeat(20);
    let c2 = "bb".repeat(20);
    let (e0, h0) = signed_log_entry(0, ZERO_HASH, &run_sk, &format!("{{\"commit\":\"{c1}\"}}"));
    let (e1, h1) = signed_log_entry(
        1,
        &h0,
        &run_sk,
        &format!("{{\"commit_head\":\"{c2}\",\"fields\":{{\"commit_head\":\"{c2}\"}}}}"),
    );
    let stamp = signed_stamp(&st_sk, Some(&h1));
    let manifest = full_manifest(
        &pub_hex(&key(1)),
        &pub_hex(&key(2)),
        None,
        Some(&pub_hex(&st_sk)),
        Some(&pub_hex(&run_sk)),
    );

    // Happy log + commit_sha + stamp
    let bundle = format!(
        "{{\"commit_sha\":\"{c2}\",\"hash_stamp\":{stamp},\"kind\":\"agent_log\",\"log_entries\":[{e0},{e1}],\"schema\":\"qor.bundle.v1\"}}"
    );
    let sum = verify_bundle_v1(&bundle, &manifest).unwrap();
    assert_eq!(sum.verdict, "PASS");
    assert_eq!(sum.scope, "bundle-agent-log-and-stamp");
    assert_eq!(sum.entries, Some(2));
    assert_eq!(sum.log_head_sha256.as_deref(), Some(h1.as_str()));
    assert_eq!(sum.commit_sha.as_deref(), Some(c2.as_str()));

    // Log only (no stamp, no commit_sha)
    let log_only = format!(
        "{{\"kind\":\"agent_log\",\"log_entries\":[{e0},{e1}],\"schema\":\"qor.bundle.v1\"}}"
    );
    let sum_only = verify_bundle_v1(&log_only, &manifest).unwrap();
    assert_eq!(sum_only.scope, "bundle-agent-log-chain-only");

    // Wrong commit_sha -> COMMIT_SHA_MISMATCH
    let wrong_commit = bundle.replace(&format!("\"commit_sha\":\"{c2}\""), &format!("\"commit_sha\":\"{c1}\""));
    assert_eq!(
        verify_bundle_v1(&wrong_commit, &manifest),
        Err(VerifyError::CommitShaMismatch)
    );

    // Internal commit conflict on same entry -> COMMIT_SHA_MISMATCH
    let (e_conflict, _) = signed_log_entry(
        1,
        &h0,
        &run_sk,
        &format!("{{\"commit\":\"{c1}\",\"commit_head\":\"{c2}\"}}"),
    );
    let conflict_bundle = format!(
        "{{\"commit_sha\":\"{c2}\",\"kind\":\"agent_log\",\"log_entries\":[{e0},{e_conflict}],\"schema\":\"qor.bundle.v1\"}}"
    );
    assert_eq!(
        verify_bundle_v1(&conflict_bundle, &manifest),
        Err(VerifyError::CommitShaMismatch)
    );

    // No commit field in log when commit_sha is requested -> COMMIT_SHA_MISMATCH
    let (e_no_commit, _) = signed_log_entry(0, ZERO_HASH, &run_sk, "{\"payload\":1}");
    let missing_commit_bundle = format!(
        "{{\"commit_sha\":\"{c1}\",\"kind\":\"agent_log\",\"log_entries\":[{e_no_commit}],\"schema\":\"qor.bundle.v1\"}}"
    );
    assert_eq!(
        verify_bundle_v1(&missing_commit_bundle, &manifest),
        Err(VerifyError::CommitShaMismatch)
    );

    // Wrong stamp digest for log head -> STAMP_DIGEST_MISMATCH
    let bad_stamp = signed_stamp(&st_sk, Some(&h0));
    let bad_stamp_bundle = format!(
        "{{\"hash_stamp\":{bad_stamp},\"kind\":\"agent_log\",\"log_entries\":[{e0},{e1}],\"schema\":\"qor.bundle.v1\"}}"
    );
    assert_eq!(
        verify_bundle_v1(&bad_stamp_bundle, &manifest),
        Err(VerifyError::StampDigestMismatch)
    );

    // Missing roles in manifest -> NO_TRUST_ROOT
    let no_roles_manifest = full_manifest(
        &pub_hex(&key(1)),
        &pub_hex(&key(2)),
        None,
        Some(&pub_hex(&st_sk)),
        None,
    );
    assert_eq!(
        verify_bundle_v1(&log_only, &no_roles_manifest),
        Err(VerifyError::NoTrustRoot)
    );

    // Empty log_entries -> BUNDLE_SCHEMA_INVALID
    assert_eq!(
        verify_bundle_v1("{\"kind\":\"agent_log\",\"log_entries\":[],\"schema\":\"qor.bundle.v1\"}", &manifest),
        Err(VerifyError::BundleSchemaInvalid)
    );

    // Secret key / lowercase PEM inside log_entries[].body -> PRIVATE_KEY_FORBIDDEN
    let (e_secret, _) = signed_log_entry(0, ZERO_HASH, &run_sk, "{\"seed\":\"00\"}");
    let secret_log_bundle = format!(
        "{{\"kind\":\"agent_log\",\"log_entries\":[{e_secret}],\"schema\":\"qor.bundle.v1\"}}"
    );
    assert_eq!(
        verify_bundle_v1(&secret_log_bundle, &manifest),
        Err(VerifyError::PrivateKeyForbidden)
    );
    let (e_pem, _) = signed_log_entry(
        0,
        ZERO_HASH,
        &run_sk,
        "{\"note\":\"-----begin\x20private key-----\"}",
    );
    let pem_log_bundle = format!(
        "{{\"kind\":\"agent_log\",\"log_entries\":[{e_pem}],\"schema\":\"qor.bundle.v1\"}}"
    );
    assert_eq!(
        verify_bundle_v1(&pem_log_bundle, &manifest),
        Err(VerifyError::PrivateKeyForbidden)
    );
}
