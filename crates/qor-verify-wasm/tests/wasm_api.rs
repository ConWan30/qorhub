use ed25519_dalek::{Signer, SigningKey};
use qor_verify_core::chain::{LOG_DOMAIN, ZERO_HASH};
use qor_verify_core::jcs::{canonicalize, parse_strict, sha256_hex, Value};
use qor_verify_core::hash_stamp::{
    frame_domain_message, HASH_STAMP_CLAIMS, HASH_STAMP_ID_LABEL, HASH_STAMP_SCHEMA_V1,
    HASH_STAMP_SIG_LABEL,
};
use qor_verify_core::sidecar::SIDECAR_SIGNING_DOMAIN;
use qor_verify_wasm::{
    blast_radius_counts,
    canonicalize_jcs, run_conformance_vectors, verify_bundle_v1_pinned,
    verify_hash_stamp_v1_pinned, verify_log_chain, verify_log_chain_pinned,
    verify_receipt_v0_pinned, verify_sidecar_v1, verify_witness_report_v0,
    verify_witness_v0_pinned,
};

fn parse_out(text: &str) -> Value {
    parse_strict(text.as_bytes()).expect("wrapper output must be strict JSON")
}

fn get<'a>(value: &'a Value, key: &str) -> &'a Value {
    value.get(key).unwrap_or_else(|| panic!("missing {key}"))
}

#[test]
fn canonicalize_success_and_exact_error_object() {
    let out = parse_out(&canonicalize_jcs("{ \"b\":2, \"a\":[true,null] }"));
    assert_eq!(get(&out, "ok"), &Value::Bool(true));
    assert_eq!(
        get(&out, "canonical").as_str(),
        Some("{\"a\":[true,null],\"b\":2}")
    );

    let err = parse_out(&canonicalize_jcs("{\"a\":1,\"a\":2}"));
    assert_eq!(get(&err, "ok"), &Value::Bool(false));
    assert_eq!(get(&err, "code").as_str(), Some("DUPLICATE_KEY"));
}

#[test]
fn malformed_inputs_return_structured_errors() {
    for (input, code) in [
        ("", "JSON_PARSE_ERROR"),
        ("{\"a\":1.5}", "FLOAT_FORBIDDEN"),
        ("{\"a\":\"x\"}\r\n", "CR_FORBIDDEN"),
    ] {
        let out = parse_out(&canonicalize_jcs(input));
        assert_eq!(get(&out, "ok"), &Value::Bool(false));
        assert_eq!(get(&out, "code").as_str(), Some(code));
    }
    let bad_vectors = parse_out(&run_conformance_vectors("{\"schema\":false}"));
    assert_eq!(get(&bad_vectors, "ok"), &Value::Bool(false));
}

#[test]
fn conformance_vectors_match_pinned_digest_and_counts() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../ideas/agent-hub-contract/vectors/conformance.v0.json");
    let text = std::fs::read_to_string(path).unwrap();
    let out = parse_out(&run_conformance_vectors(&text));
    assert_eq!(get(&out, "ok"), &Value::Bool(true));
    assert_eq!(get(&out, "passed").as_int(), Some(34));
    assert_eq!(get(&out, "total").as_int(), Some(34));
    assert_eq!(get(&out, "failed").as_int(), Some(0));
    assert_eq!(
        get(&out, "digest").as_str(),
        Some("3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110")
    );
}

fn happy_fixture() -> String {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../ideas/agent-hub-checker/tests/fixtures/v06/happy-v06.jsonl");
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn happy_chain_verifies_with_documented_scope() {
    let out = parse_out(&verify_log_chain(&happy_fixture()));
    assert_eq!(get(&out, "ok"), &Value::Bool(true));
    assert_eq!(get(&out, "entries").as_int(), Some(4));
    assert_eq!(
        get(&out, "scope").as_str(),
        Some("cryptographic-chain-only")
    );
    let hashes = get(&out, "hashes").as_array().unwrap();
    assert_eq!(hashes.len(), 4);
    assert!(hashes.iter().all(|h| h.as_str().is_some_and(|s| s.len() == 64)));
}

#[test]
fn uppercase_signature_is_exact_bad_signature() {
    let text = happy_fixture();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let last = lines.last_mut().unwrap();
    let pos = last.rfind("\"sig\":\"").unwrap() + 7;
    let sig = last[pos..pos + 128].to_uppercase();
    last.replace_range(pos..pos + 128, &sig);
    let log = lines.join("\n") + "\n";
    let out = parse_out(&verify_log_chain(&log));
    assert_eq!(get(&out, "ok"), &Value::Bool(false));
    assert_eq!(get(&out, "code").as_str(), Some("BAD_SIGNATURE"));
}


fn conformance_text() -> String {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../ideas/agent-hub-contract/vectors/conformance.v0.json");
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn failing_or_empty_vector_documents_fail_closed() {
    let flipped = conformance_text().replacen("\"status\":\"ACCEPT\"", "\"status\":\"REFUSE\"", 1);
    let out = parse_out(&run_conformance_vectors(&flipped));
    assert_eq!(get(&out, "ok"), &Value::Bool(false));
    assert_eq!(get(&out, "code").as_str(), Some("VECTORS_MISMATCH"));
    assert_eq!(get(&out, "failed").as_int(), Some(1));
    assert_eq!(get(&out, "passed").as_int(), Some(33));
    assert_eq!(get(&out, "total").as_int(), Some(34));

    let empty = parse_out(&run_conformance_vectors(
        "{\"schema\":\"qorhub.vectors.v0\",\"vectors\":[]}",
    ));
    assert_eq!(get(&empty, "ok"), &Value::Bool(false));
    assert_eq!(
        get(&empty, "code").as_str(),
        Some("CONTRACT_SCHEMA_INVALID")
    );
    assert_eq!(get(&empty, "total").as_int(), Some(0));
}

fn hex(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for b in data {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 15) as usize] as char);
    }
    out
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn key_id(sk: &SigningKey) -> String {
    format!("ed25519:{}", hex(&sk.verifying_key().to_bytes()))
}

fn signed_entry(seq: i64, prev: &str, sk: &SigningKey, entry_type: &str, body: Value) -> Value {
    let mut rows = vec![
        ("schema_version".into(), Value::String("qorhub.log.v0.6".into())),
        ("seq".into(), Value::Int(seq)),
        ("prev_hash".into(), Value::String(prev.into())),
        ("role".into(), Value::String("RUNNER".into())),
        ("key_id".into(), Value::String(key_id(sk))),
        ("entry_type".into(), Value::String(entry_type.into())),
        ("body".into(), body),
    ];
    let unsigned = Value::Object(rows.clone());
    let mut msg = LOG_DOMAIN.to_vec();
    msg.extend_from_slice(&canonicalize(&unsigned));
    let sig = hex(&sk.sign(&msg).to_bytes());
    rows.push(("sig".into(), Value::String(sig)));
    Value::Object(rows)
}

fn canonical_text(value: &Value) -> String {
    String::from_utf8(canonicalize(value)).unwrap()
}

fn synthetic_chain(roles: Option<Value>, seed: u8) -> String {
    let sk = signing_key(seed);
    let mut body_rows = vec![("payload".into(), Value::Int(1))];
    if let Some(role_rows) = roles {
        body_rows.push(("roles".into(), role_rows));
    }
    let root = signed_entry(0, ZERO_HASH, &sk, "trust_root", Value::Object(body_rows));
    let root_hash = sha256_hex(&canonicalize(&root));
    let hop = signed_entry(
        1,
        &root_hash,
        &sk,
        "hop",
        Value::Object(vec![("payload".into(), Value::Int(2))]),
    );
    canonical_text(&root) + "\n" + &canonical_text(&hop) + "\n"
}

fn role_rows(key_ids: Vec<String>) -> Value {
    Value::Array(
        key_ids
            .into_iter()
            .map(|key_id| {
                Value::Object(vec![
                    ("role".into(), Value::String("RUNNER".into())),
                    ("key_id".into(), Value::String(key_id)),
                ])
            })
            .collect(),
    )
}

fn happy_pinned_json() -> String {
    let first = parse_strict(happy_fixture().lines().next().unwrap().as_bytes()).unwrap();
    let roles = first
        .get("body")
        .and_then(|b| b.get("roles"))
        .and_then(Value::as_array)
        .unwrap();
    canonical_text(&Value::Array(roles.to_vec()))
}

#[test]
fn pinned_entrypoint_passes_valid_fixture_and_rejects_attacker_key() {
    let pinned = happy_pinned_json();
    let good = parse_out(&verify_log_chain_pinned(&happy_fixture(), &pinned));
    assert_eq!(get(&good, "ok"), &Value::Bool(true));
    assert_eq!(get(&good, "entries").as_int(), Some(4));
    assert_eq!(get(&good, "trust").as_str(), Some("caller-pinned"));

    let attacker = synthetic_chain(None, 42);
    let self_described = parse_out(&verify_log_chain(&attacker));
    assert_eq!(get(&self_described, "ok"), &Value::Bool(true));
    assert_eq!(get(&self_described, "trust").as_str(), Some("self-described"));

    let pinned_out = parse_out(&verify_log_chain_pinned(&attacker, &pinned));
    assert_eq!(get(&pinned_out, "ok"), &Value::Bool(false));
    assert_eq!(
        get(&pinned_out, "code").as_str(),
        Some("INTERFACE_ROLE_KEY_MISMATCH")
    );
}

#[test]
fn invalid_or_mismatched_roles_table_fails_closed() {
    let sk = signing_key(42);
    let upper_key = key_id(&sk).to_uppercase();
    let invalid = synthetic_chain(Some(role_rows(vec![upper_key])), 42);
    let out = parse_out(&verify_log_chain(&invalid));
    assert_eq!(get(&out, "ok"), &Value::Bool(false));
    assert_eq!(get(&out, "code").as_str(), Some("SCHEMA_ERROR"));

    let other_key = key_id(&signing_key(43));
    let mismatched = synthetic_chain(Some(role_rows(vec![other_key])), 42);
    let out = parse_out(&verify_log_chain(&mismatched));
    assert_eq!(get(&out, "ok"), &Value::Bool(false));
    assert_eq!(
        get(&out, "code").as_str(),
        Some("INTERFACE_ROLE_KEY_MISMATCH")
    );
}

#[test]
fn pinned_entrypoint_rejects_uppercase_short_or_non_hex_pin() {
    // Closes QorProof PR #2 NOTE-1 (mutant P1: pinned path skips validate_key_id).
    // Each bad pin rides beside the valid pinned rows, so a skipped check would pass.
    let first = parse_strict(happy_fixture().lines().next().unwrap().as_bytes()).unwrap();
    let rows = first
        .get("body")
        .and_then(|b| b.get("roles"))
        .and_then(Value::as_array)
        .unwrap()
        .to_vec();
    let good_key = rows[0].get("key_id").and_then(Value::as_str).unwrap().to_owned();
    let hex_part = good_key.strip_prefix("ed25519:").unwrap();
    let bad_keys = [
        format!("ed25519:{}", hex_part.to_uppercase()),
        format!("ed25519:{}", &hex_part[..62]),
        format!("ed25519:{}zz", &hex_part[..62]),
    ];
    for bad in bad_keys {
        let mut pinned = rows.clone();
        pinned.push(Value::Object(vec![
            ("role".into(), Value::String("RUNNER".into())),
            ("key_id".into(), Value::String(bad.clone())),
        ]));
        let out = parse_out(&verify_log_chain_pinned(
            &happy_fixture(),
            &canonical_text(&Value::Array(pinned)),
        ));
        assert_eq!(get(&out, "ok"), &Value::Bool(false), "pin {bad}");
        assert_eq!(get(&out, "code").as_str(), Some("BAD_KEY_ID"), "pin {bad}");
    }
}

#[test]
fn verify_sidecar_v1_wasm_happy_and_negative() {
    let sk = signing_key(77);
    let pub_hex = sk
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let kid = format!("ed25519:{pub_hex}");
    let parent_sha = "ab".repeat(32);

    let unsigned = format!(
        "{{\"clock_sync\":{{\"drift_ppm\":0,\"hid_transport\":\"usb_0x01\",\"warmup_frames_dropped\":12}},\"correlations\":{{\"haptics_rumble\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"hdmi_audio_onset\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"hid_inputs\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"hud_events\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"imu_volatile\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}},\"optical_flow\":{{\"confidence_bps\":9000,\"offset_us\":0,\"sample_count\":10,\"status\":\"PASS\"}}}},\"imu_privacy\":{{\"ring_buffer_ms\":1000,\"zeroized\":true}},\"key_id\":\"{kid}\",\"parent_receipt_jcs_sha256\":\"{parent_sha}\",\"schema\":\"qortrio.sidecar.v1\"}}"
    );
    let val = parse_strict(unsigned.as_bytes()).unwrap();
    let canon = canonicalize(&val);
    let mut msg = Vec::with_capacity(SIDECAR_SIGNING_DOMAIN.len() + canon.len());
    msg.extend_from_slice(SIDECAR_SIGNING_DOMAIN);
    msg.extend_from_slice(&canon);
    let sig_hex = sk
        .sign(&msg)
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut signed = unsigned.clone();
    signed.pop();
    signed.push_str(&format!(",\"sig\":\"{sig_hex}\"}}"));

    let ok_out = parse_out(&verify_sidecar_v1(&signed, &parent_sha, &pub_hex));
    assert_eq!(get(&ok_out, "ok"), &Value::Bool(true));
    assert_eq!(get(&ok_out, "verdict").as_str(), Some("PASS"));

    let bad_parent = parse_out(&verify_sidecar_v1(&signed, &"cd".repeat(32), &pub_hex));
    assert_eq!(get(&bad_parent, "ok"), &Value::Bool(false));
    assert_eq!(
        get(&bad_parent, "error_code").as_str(),
        Some("PARENT_HASH_MISMATCH")
    );

    let raw_imu = unsigned.replace("\"ring_buffer_ms\":1000", "\"raw_imu_samples\":[1],\"ring_buffer_ms\":1000");
    let bad_bio = parse_out(&verify_sidecar_v1(&raw_imu, &parent_sha, &pub_hex));
    assert_eq!(get(&bad_bio, "ok"), &Value::Bool(false));
    assert_eq!(
        get(&bad_bio, "error_code").as_str(),
        Some("RAW_BIOMETRIC_FORBIDDEN")
    );
}

fn signed_receipt_v0(home_seed: u8, ref_seed: u8, match_id: &str) -> (String, String, String) {
    let home_sk = signing_key(home_seed);
    let ref_sk = signing_key(ref_seed);
    let home_pub = hex(&home_sk.verifying_key().to_bytes());
    let ref_pub = hex(&ref_sk.verifying_key().to_bytes());
    let home_kid = sha256_hex(&home_sk.verifying_key().to_bytes())[..16].to_owned();
    let ref_kid = sha256_hex(&ref_sk.verifying_key().to_bytes())[..16].to_owned();

    let unsigned = format!(
        "{{\"agreement\":{{\"mismatches\":[],\"timelines_agree\":null}},\"challenges\":[],\"checkpoints\":{{}},\"match\":{{\"ended_ms\":2,\"game\":\"demo\",\"match_id\":\"{match_id}\",\"mode\":\"single\",\"platform\":\"pc\",\"scorebug_profile\":\"test\",\"started_ms\":1}},\"players\":[{{\"key_kind\":\"software\",\"player_id\":\"p\",\"pubkey\":\"{home_pub}\",\"role\":\"home\"}}],\"referee\":{{\"key_id\":\"{ref_kid}\",\"key_kind\":\"local\",\"pubkey\":\"{ref_pub}\"}},\"result\":{{\"away_score\":0,\"final_t_ms\":2,\"home_score\":1,\"method\":\"end_menu_read\",\"quarter\":1,\"winner\":\"home\"}},\"schema\":\"qor-receipt/v0\",\"signals\":{{}},\"trust_tier\":\"single-\\u0061ttested\"}}"
    );
    let payload = canonicalize(&parse_strict(unsigned.as_bytes()).unwrap());
    let home_sig = hex(&home_sk.sign(&payload).to_bytes());
    let ref_sig = hex(&ref_sk.sign(&payload).to_bytes());
    let mut signed = unsigned;
    signed.pop();
    signed.push_str(&format!(
        ",\"signatures\":{{\"players\":{{\"home\":{{\"key_id\":\"{home_kid}\",\"sig\":\"{home_sig}\"}}}},\"referee\":{{\"key_id\":\"{ref_kid}\",\"sig\":\"{ref_sig}\"}}}}}}"
    ));
    (signed, home_pub, ref_pub)
}

#[test]
fn verify_receipt_v0_pinned_wasm_happy_and_negative() {
    let (receipt, home_pub, ref_pub) = signed_receipt_v0(1, 2, "m1");
    let ref_pins = format!("{{\"referee\":\"{ref_pub}\"}}");
    let raw_ok = verify_receipt_v0_pinned(&receipt, &ref_pins);
    let ok_out = parse_out(&raw_ok);
    assert_eq!(get(&ok_out, "ok"), &Value::Bool(true));
    assert_eq!(get(&ok_out, "verdict").as_str(), Some("PASS"));
    assert_eq!(get(&ok_out, "schema").as_str(), Some("qor-receipt/v0"));
    assert_eq!(get(&ok_out, "match_id").as_str(), Some("m1"));
    assert_eq!(
        get(&ok_out, "scope").as_str(),
        Some("receipt-signatures-only")
    );
    assert_eq!(get(&ok_out, "trust").as_str(), Some("caller-pinned"));
    assert_eq!(
        get(&ok_out, "receipt_jcs_sha256").as_str(),
        Some("75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad")
    );
    let signers = get(&ok_out, "verified_signers").as_array().unwrap();
    assert_eq!(
        signers,
        &[
            Value::String(String::from("home")),
            Value::String(String::from("referee"))
        ]
    );
    assert_eq!(raw_ok.as_bytes(), canonicalize(&ok_out));

    // Player-only pin and combined pin also pass.
    let player_only = format!(
        "{{\"players\":[{{\"handle\":\"home\",\"pubkey\":\"{home_pub}\"}}],\"referee\":null}}"
    );
    assert_eq!(
        get(&parse_out(&verify_receipt_v0_pinned(&receipt, &player_only)), "verdict").as_str(),
        Some("PASS")
    );
    let both_pins = format!(
        "{{\"players\":[{{\"handle\":\"home\",\"pubkey\":\"{home_pub}\"}}],\"referee\":\"{ref_pub}\"}}"
    );
    assert_eq!(
        get(&parse_out(&verify_receipt_v0_pinned(&receipt, &both_pins)), "verdict").as_str(),
        Some("PASS")
    );

    // Tampered receipt -> BAD_SIGNATURE
    let tampered = receipt.replace("\"home_score\":1", "\"home_score\":2");
    let bad_sig = parse_out(&verify_receipt_v0_pinned(&tampered, &ref_pins));
    assert_eq!(get(&bad_sig, "ok"), &Value::Bool(false));
    assert_eq!(get(&bad_sig, "code").as_str(), Some("BAD_SIGNATURE"));

    // Wrong pin (referee or player) -> INTERFACE_ROLE_KEY_MISMATCH
    let wrong_pub = hex(&signing_key(99).verifying_key().to_bytes());
    for wrong_pins in [
        format!("{{\"referee\":\"{wrong_pub}\"}}"),
        format!("{{\"players\":[{{\"handle\":\"home\",\"pubkey\":\"{wrong_pub}\"}}]}}"),
        format!("{{\"players\":[{{\"handle\":\"away\",\"pubkey\":\"{home_pub}\"}}]}}"),
    ] {
        let out = parse_out(&verify_receipt_v0_pinned(&receipt, &wrong_pins));
        assert_eq!(get(&out, "ok"), &Value::Bool(false), "{wrong_pins}");
        assert_eq!(
            get(&out, "code").as_str(),
            Some("INTERFACE_ROLE_KEY_MISMATCH"),
            "{wrong_pins}"
        );
    }

    // Empty / missing trust roots -> NO_TRUST_ROOT
    for empty_pins in [
        "{}",
        "{\"referee\":null}",
        "{\"players\":[]}",
        "{\"players\":[],\"referee\":null}",
    ] {
        let out = parse_out(&verify_receipt_v0_pinned(&receipt, empty_pins));
        assert_eq!(get(&out, "ok"), &Value::Bool(false), "{empty_pins}");
        assert_eq!(
            get(&out, "code").as_str(),
            Some("NO_TRUST_ROOT"),
            "{empty_pins}"
        );
    }

    // Extra keys, bad types, duplicate player handles -> SCHEMA_ERROR
    for bad_schema_pins in [
        "[]".to_owned(),
        format!("{{\"extra\":1,\"referee\":\"{ref_pub}\"}}"),
        "{\"referee\":123}".to_owned(),
        "{\"players\":null}".to_owned(),
        format!("{{\"players\":[{{\"extra\":1,\"handle\":\"home\",\"pubkey\":\"{home_pub}\"}}]}}"),
        format!("{{\"players\":[{{\"handle\":\"\",\"pubkey\":\"{home_pub}\"}}]}}"),
        format!("{{\"players\":[{{\"handle\":\"home\",\"pubkey\":\"{home_pub}\"}},{{\"handle\":\"home\",\"pubkey\":\"{home_pub}\"}}]}}"),
    ] {
        let out = parse_out(&verify_receipt_v0_pinned(&receipt, &bad_schema_pins));
        assert_eq!(get(&out, "ok"), &Value::Bool(false), "{bad_schema_pins}");
        assert_eq!(
            get(&out, "code").as_str(),
            Some("SCHEMA_ERROR"),
            "{bad_schema_pins}"
        );
    }

    // Malformed hex pubkey -> PINNED_PUBKEY_INVALID
    for bad_hex in [
        ref_pub.to_uppercase(),
        ref_pub[..62].to_owned(),
        format!("{}zz", &ref_pub[..62]),
        format!("ed25519:{ref_pub}"),
    ] {
        for pins in [
            format!("{{\"referee\":\"{bad_hex}\"}}"),
            format!("{{\"players\":[{{\"handle\":\"home\",\"pubkey\":\"{bad_hex}\"}}]}}"),
        ] {
            let out = parse_out(&verify_receipt_v0_pinned(&receipt, &pins));
            assert_eq!(get(&out, "ok"), &Value::Bool(false), "{pins}");
            assert_eq!(
                get(&out, "code").as_str(),
                Some("PINNED_PUBKEY_INVALID"),
                "{pins}"
            );
        }
    }
}

fn signed_hash_stamp_v1(sk: &SigningKey, receipt_sha: Option<&str>) -> String {
    let pub_bytes = sk.verifying_key().to_bytes();
    let pub_hex = hex(&pub_bytes);
    let key_id = sha256_hex(&pub_bytes)[..16].to_owned();
    let digests = match receipt_sha {
        Some(r) => format!(
            "{{\"chunks\":5,\"hand_timeline_head\":\"{}\",\"hand_timeline_sha256\":\"{}\",\"receipt_sha256\":\"{r}\"}}",
            "11".repeat(32),
            "22".repeat(32)
        ),
        None => format!(
            "{{\"chunks\":5,\"hand_timeline_head\":\"{}\",\"hand_timeline_sha256\":\"{}\"}}",
            "11".repeat(32),
            "22".repeat(32)
        ),
    };
    let claims_json =
        String::from_utf8(canonicalize(&Value::String(HASH_STAMP_CLAIMS.into()))).unwrap();
    let u_raw = format!(
        "{{\"alg\":\"Ed25519\",\"claims\":{claims_json},\"client_nonce\":\"{}\",\"digests\":{digests},\"issued_wall_ms\":1796980000000,\"key_id\":\"{key_id}\",\"ledger_seq\":9,\"prev_ledger_sha256\":\"{}\",\"schema\":\"{HASH_STAMP_SCHEMA_V1}\",\"service\":\"qortime-aux-hash-stamp\"}}",
        "44".repeat(32),
        "00".repeat(32)
    );
    let u_bytes = canonicalize(&parse_strict(u_raw.as_bytes()).unwrap());
    let u_str = String::from_utf8(u_bytes.clone()).unwrap();
    let stamp_id = sha256_hex(&frame_domain_message(HASH_STAMP_ID_LABEL, &u_bytes).unwrap());
    let sig_msg = frame_domain_message(HASH_STAMP_SIG_LABEL, &u_bytes).unwrap();
    let sig_hex = hex(&sk.sign(&sig_msg).to_bytes());
    format!(
        "{{\"public_key\":\"{pub_hex}\",\"schema\":\"{HASH_STAMP_SCHEMA_V1}\",\"sig\":\"{sig_hex}\",\"stamp_id\":\"{stamp_id}\",\"unsigned_payload\":{u_str}}}"
    )
}

#[test]
fn verify_hash_stamp_and_bundle_v1_pinned_wasm() {
    let st_sk = signing_key(14);
    let st_pub = hex(&st_sk.verifying_key().to_bytes());
    let (receipt, home_pub, ref_pub) = signed_receipt_v0(1, 2, "m1");
    let receipt_sha = sha256_hex(&canonicalize(&parse_strict(receipt.as_bytes()).unwrap()));
    let stamp = signed_hash_stamp_v1(&st_sk, Some(&receipt_sha));

    let raw_st_ok = verify_hash_stamp_v1_pinned(&stamp, &st_pub);
    let st_ok = parse_out(&raw_st_ok);
    assert_eq!(get(&st_ok, "ok"), &Value::Bool(true));
    assert_eq!(get(&st_ok, "verdict").as_str(), Some("PASS"));
    assert_eq!(get(&st_ok, "scope").as_str(), Some("hash-stamp-only"));
    assert_eq!(get(&st_ok, "trust").as_str(), Some("caller-pinned"));
    assert_eq!(raw_st_ok.as_bytes(), canonicalize(&st_ok));

    let st_bad_id = parse_out(&verify_hash_stamp_v1_pinned(
        &stamp.replace("\"ledger_seq\":9", "\"ledger_seq\":10"),
        &st_pub,
    ));
    assert_eq!(get(&st_bad_id, "ok"), &Value::Bool(false));
    assert_eq!(get(&st_bad_id, "code").as_str(), Some("STAMP_ID_MISMATCH"));

    let manifest = format!(
        "{{\"label\":\"wasm-bundle\",\"players\":[{{\"handle\":\"home\",\"pubkey\":\"{home_pub}\"}}],\"referee\":\"{ref_pub}\",\"roles\":[],\"schema\":\"qorhub.keys.v1\",\"sidecar_pubkey\":null,\"stamp_pubkey\":\"{st_pub}\"}}"
    );
    let bundle = format!(
        "{{\"hash_stamp\":{stamp},\"kind\":\"match\",\"receipt\":{receipt},\"schema\":\"qor.bundle.v1\"}}"
    );
    let raw_b_ok = verify_bundle_v1_pinned(&bundle, &manifest);
    let b_ok = parse_out(&raw_b_ok);
    assert_eq!(get(&b_ok, "ok"), &Value::Bool(true));
    assert_eq!(get(&b_ok, "verdict").as_str(), Some("PASS"));
    assert_eq!(
        get(&b_ok, "scope").as_str(),
        Some("bundle-match-receipt-and-stamp-only")
    );
    assert_eq!(get(&b_ok, "trust").as_str(), Some("caller-pinned"));
    assert_eq!(raw_b_ok.as_bytes(), canonicalize(&b_ok));

    let bad_manifest = manifest.replace("\"label\":\"wasm-bundle\"", "\"label\":\"wasm-bundle\",\"seed\":\"00\"");
    let b_priv = parse_out(&verify_bundle_v1_pinned(&bundle, &bad_manifest));
    assert_eq!(get(&b_priv, "ok"), &Value::Bool(false));
    assert_eq!(
        get(&b_priv, "code").as_str(),
        Some("PRIVATE_KEY_FORBIDDEN")
    );
}

#[test]
fn blast_radius_counts_comprehensive_fixture() {
    let diff = r#"diff --git a/Cargo.toml b/Cargo.toml
index 1111111..2222222 100644
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -1,2 +1,3 @@
 [dependencies]
-serde = "1.0"
+serde = "1.0.200"
+reqwest = "0.12"
diff --git a/contracts/seal.rs b/contracts/seal.rs
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/contracts/seal.rs
@@ -0,0 +1,4 @@
+pub struct SealGuard {
+    pub token: u64,
+}
+pub fn verify_seal() {}
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
index 4444444..5555555 100644
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1,1 +1,2 @@
 name: CI
+run: echo "test"
diff --git a/tests/test_api.rs b/tests/test_api.rs
index 6666666..7777777 100644
--- a/tests/test_api.rs
+++ b/tests/test_api.rs
@@ -1,3 +1,2 @@
 fn test_old() {
-    assert_eq!(1, 1);
 }
diff --git a/src/server.rs b/src/server.rs
index 8888888..9999999 100644
--- a/src/server.rs
+++ b/src/server.rs
@@ -1,2 +1,4 @@
 fn init() {
+    app.get("/status", status_handler);
+    std::process::Command::new("whoami");
 }
diff --git a/old_script.py b/old_script.py
deleted file mode 100644
index aaaaaaa..0000000
--- a/old_script.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def unused():
-    pass
diff --git a/docs/old_name.md b/docs/new_name.md
similarity index 100%
rename from docs/old_name.md
rename to docs/new_name.md
diff --git a/assets/logo.png b/assets/logo.png
new file mode 100644
index 0000000..bbbbbbb
Binary files /dev/null and b/assets/logo.png differ
"#;

    let res1 = blast_radius_counts(diff);
    let res2 = blast_radius_counts(diff);
    // Determinism
    assert_eq!(res1, res2);

    let out = parse_out(&res1);
    assert_eq!(get(&out, "ok"), &Value::Bool(true));
    assert_eq!(get(&out, "scope").as_str(), Some("structural-diff-counts-only"));
    assert_eq!(get(&out, "scanner_version").as_str(), Some("blast-scan.v0.1"));

    let c = get(&out, "counts");
    assert_eq!(get(c, "files_touched"), &Value::Int(8));
    assert_eq!(get(c, "files_added"), &Value::Int(2));
    assert_eq!(get(c, "files_deleted"), &Value::Int(1));
    assert_eq!(get(c, "files_renamed"), &Value::Int(1));
    assert_eq!(get(c, "files_unparsed"), &Value::Int(1));
    assert_eq!(get(c, "frozen_surface_hit"), &Value::Int(1));
    assert_eq!(get(c, "ci_config_touched"), &Value::Int(1));
    assert_eq!(get(c, "protected_paths_hit"), &Value::Int(2));
    assert_eq!(get(c, "deps_added"), &Value::Int(2));
    assert_eq!(get(c, "deps_removed"), &Value::Int(1));
    assert_eq!(get(c, "network_sinks_added"), &Value::Int(1));
    assert_eq!(get(c, "exec_sinks_added"), &Value::Int(1));
    assert_eq!(get(c, "routes_added"), &Value::Int(1));
    assert_eq!(get(c, "test_assertions_removed"), &Value::Int(1));
    assert_eq!(get(c, "test_files_touched"), &Value::Int(1));
    assert_eq!(get(c, "prod_files_touched"), &Value::Int(7));
    assert_eq!(get(c, "types_added"), &Value::Int(1));
    assert_eq!(get(c, "functions_added"), &Value::Int(1));
    assert_eq!(get(c, "functions_removed"), &Value::Int(1));

    // Headers +++ and --- are NOT counted as lines added or removed
    assert_eq!(get(c, "lines_added"), &Value::Int(9));
    assert_eq!(get(c, "lines_removed"), &Value::Int(4));

    let files = get(&out, "files").as_array().expect("files array");
    assert_eq!(files.len(), 8);

    // Test CRLF normalization
    let crlf_diff = diff.replace("\n", "\r\n");
    let crlf_out = blast_radius_counts(&crlf_diff);
    assert_eq!(crlf_out, res1);
}

#[test]
fn blast_radius_fail_closed_error_codes() {
    // Empty diff
    let empty_out = parse_out(&blast_radius_counts(""));
    assert_eq!(get(&empty_out, "ok"), &Value::Bool(false));
    assert_eq!(get(&empty_out, "code").as_str(), Some("EMPTY_DIFF"));

    let ws_out = parse_out(&blast_radius_counts("   \n\t  \r\n  "));
    assert_eq!(get(&ws_out, "ok"), &Value::Bool(false));
    assert_eq!(get(&ws_out, "code").as_str(), Some("EMPTY_DIFF"));

    // Not a diff
    let not_diff = parse_out(&blast_radius_counts("Hello world\nJust some regular text"));
    assert_eq!(get(&not_diff, "ok"), &Value::Bool(false));
    assert_eq!(get(&not_diff, "code").as_str(), Some("NOT_A_DIFF"));

    // Malformed hunk (hunk header promises 3 lines added, but only provides 1)
    let malformed = r#"diff --git a/foo.txt b/foo.txt
index 1111111..2222222 100644
--- a/foo.txt
+++ b/foo.txt
@@ -1,1 +1,3 @@
-old line
+new line
"#;
    let malformed_out = parse_out(&blast_radius_counts(malformed));
    assert_eq!(get(&malformed_out, "ok"), &Value::Bool(false));
    assert_eq!(get(&malformed_out, "code").as_str(), Some("MALFORMED_HUNK"));

    // Input too large (over 4 MiB)
    let big = "diff --git a/big.txt b/big.txt\n".to_string() + &"+line\n".repeat(800_000);
    let big_out = parse_out(&blast_radius_counts(&big));
    assert_eq!(get(&big_out, "ok"), &Value::Bool(false));
    assert_eq!(get(&big_out, "code").as_str(), Some("INPUT_TOO_LARGE"));
}


fn witness_fixture(name: &str) -> String {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/witness/vectors/fixtures")
        .join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    String::from_utf8(bytes).unwrap().replace("\r\n", "\n")
}

fn witness_pin() -> String {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/witness/vectors/keys.json");
    let text = std::fs::read_to_string(path).unwrap();
    let doc = parse_strict(text.as_bytes()).unwrap();
    get(&doc, "pin_pubkey_raw").as_str().unwrap().to_string()
}

#[test]
fn witness_receipt_success_shape_is_exact() {
    let out = parse_out(&verify_witness_v0_pinned(&witness_fixture("receipt-valid.json"), &witness_pin()));
    let expected = [
        "argv_len", "diff_added", "diff_deleted", "diff_files", "diff_sha256", "exit_code",
        "finished_ms", "head", "key_id", "nonce", "ok", "public_key", "receipt_jcs_sha256",
        "schema", "scope", "started_ms", "status", "tree_algorithm", "tree_digest", "trust",
        "verdict", "witnessed_ms",
    ];
    let Value::Object(rows) = &out else { panic!("object output") };
    let keys: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, expected);
    assert_eq!(get(&out, "ok"), &Value::Bool(true));
    assert_eq!(get(&out, "verdict").as_str(), Some("PASS"));
    assert_eq!(get(&out, "status").as_str(), Some("RECORDED"));
    assert_eq!(get(&out, "trust").as_str(), Some("caller-pinned"));
    assert_eq!(get(&out, "scope").as_str(), Some("witness-receipt-only"));
    assert_eq!(get(&out, "schema").as_str(), Some("qor-witness/v0"));
    assert_eq!(get(&out, "key_id").as_str(), Some("10ba682c8ad13513"));
}

#[test]
fn witness_exact_error_codes() {
    let pin = witness_pin();
    let altered = witness_fixture("receipt-altered-exit-code.json");
    let out = parse_out(&verify_witness_v0_pinned(&altered, &pin));
    assert_eq!(get(&out, "ok"), &Value::Bool(false));
    assert_eq!(get(&out, "code").as_str(), Some("BAD_SIGNATURE"));

    let swapped = witness_fixture("receipt-sha1-digest-64.json");
    let out = parse_out(&verify_witness_v0_pinned(&swapped, &pin));
    assert_eq!(get(&out, "code").as_str(), Some("WITNESS_SCHEMA_INVALID"));

    let out = parse_out(&verify_witness_v0_pinned(&witness_fixture("receipt-valid.json"), "zz"));
    assert_eq!(get(&out, "code").as_str(), Some("PINNED_PUBKEY_INVALID"));

    let other_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/witness/vectors/keys.json");
    let keys = parse_strict(std::fs::read_to_string(other_path).unwrap().as_bytes()).unwrap();
    let other = get(&keys, "other_pubkey_raw").as_str().unwrap().to_string();
    let out = parse_out(&verify_witness_v0_pinned(&witness_fixture("receipt-valid.json"), &other));
    assert_eq!(get(&out, "code").as_str(), Some("BAD_KEY_ID"));

    let bad_report = witness_fixture("report-recorded-missing-sha.json");
    let out = parse_out(&verify_witness_report_v0(&bad_report));
    assert_eq!(get(&out, "ok"), &Value::Bool(false));
    assert_eq!(get(&out, "code").as_str(), Some("WITNESS_REPORT_SCHEMA_INVALID"));
}

#[test]
fn witness_example_and_report_shapes() {
    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let pub_hex: String = sk.verifying_key().as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/witness/examples/receipt.example.json");
    let example = String::from_utf8(std::fs::read(path).unwrap()).unwrap().replace("\r\n", "\n");
    let out = parse_out(&verify_witness_v0_pinned(&example, &pub_hex));
    assert_eq!(get(&out, "ok"), &Value::Bool(true));
    assert_eq!(get(&out, "key_id").as_str(), Some("d2f381d7b0b5f1d3"));

    let report_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/witness/examples/report-unconfirmed.example.json");
    let report = std::fs::read_to_string(report_path).unwrap();
    let out = parse_out(&verify_witness_report_v0(&report));
    let Value::Object(rows) = &out else { panic!("object output") };
    let keys: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["ok", "reason", "report_jcs_sha256", "schema", "scope", "status"]);
    assert_eq!(get(&out, "ok"), &Value::Bool(true));
    assert_eq!(get(&out, "status").as_str(), Some("UNCONFIRMED"));
    assert_eq!(get(&out, "scope").as_str(), Some("witness-report-schema-only"));
    assert_eq!(get(&out, "reason").as_str(), Some("WITNESS_TIMEOUT"));
}

#[test]
fn witness_malformed_inputs_never_panic() {
    for bad in ["", "not json", "{\"schema\":1}", "[]", "null"] {
        let out = parse_out(&verify_witness_v0_pinned(bad, &witness_pin()));
        assert_eq!(get(&out, "ok"), &Value::Bool(false), "input {bad:?}");
        let out = parse_out(&verify_witness_report_v0(bad));
        assert_eq!(get(&out, "ok"), &Value::Bool(false), "report {bad:?}");
    }
}
