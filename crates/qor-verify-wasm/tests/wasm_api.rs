use ed25519_dalek::{Signer, SigningKey};
use qor_verify_core::chain::{LOG_DOMAIN, ZERO_HASH};
use qor_verify_core::jcs::{canonicalize, parse_strict, sha256_hex, Value};
use qor_verify_core::sidecar::SIDECAR_SIGNING_DOMAIN;
use qor_verify_wasm::{
    canonicalize_jcs, run_conformance_vectors, verify_log_chain, verify_log_chain_pinned,
    verify_sidecar_v1,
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
