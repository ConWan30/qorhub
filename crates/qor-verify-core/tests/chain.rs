use ed25519_dalek::{Signer, SigningKey};
use qor_verify_core::chain::{verify_log_chain, RoleKey, LOG_DOMAIN, ZERO_HASH};
use qor_verify_core::jcs::{canonicalize, parse_strict, sha256_hex, Value};
use qor_verify_core::VerifyError;

fn hex(data: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for b in data { out.push(H[(b >> 4) as usize] as char); out.push(H[(b & 15) as usize] as char); }
    out
}

fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
fn key_id(sk: &SigningKey) -> String { format!("ed25519:{}", hex(&sk.verifying_key().to_bytes())) }

fn entry_impl(seq: i64, prev: &str, stored_payload: i64, signed_payload: i64, sk: &SigningKey, forced_sig: Option<String>) -> Value {
    let mut rows = vec![
        ("schema_version".into(), Value::String("qorhub.log.v0.6".into())),
        ("seq".into(), Value::Int(seq)),
        ("prev_hash".into(), Value::String(prev.into())),
        ("role".into(), Value::String("RUNNER".into())),
        ("key_id".into(), Value::String(key_id(sk))),
        ("entry_type".into(), Value::String(if seq == 0 { "trust_root" } else { "hop" }.into())),
        ("body".into(), Value::Object(vec![("payload".into(), Value::Int(signed_payload))])),
    ];
    let unsigned = Value::Object(rows.clone());
    let mut msg = LOG_DOMAIN.to_vec();
    msg.extend_from_slice(&canonicalize(&unsigned));
    let sig = forced_sig.unwrap_or_else(|| hex(&sk.sign(&msg).to_bytes()));
    if let Value::Object(body_rows) = &mut rows[6].1 {
        body_rows[0].1 = Value::Int(stored_payload);
    }
    rows.push(("sig".into(), Value::String(sig)));
    Value::Object(rows)
}

fn entry(seq: i64, prev: &str, payload: i64, sk: &SigningKey) -> Value {
    entry_impl(seq, prev, payload, payload, sk, None)
}

fn line(value: &Value) -> Vec<u8> { canonicalize(value) }

fn valid_log() -> (Vec<u8>, RoleKey) {
    let sk = key(7);
    let e0 = entry(0, ZERO_HASH, 10, &sk);
    let h0 = sha256_hex(&line(&e0));
    let e1 = entry(1, &h0, 20, &sk);
    let mut log = line(&e0);
    log.push(b'\n');
    log.extend_from_slice(&line(&e1));
    log.push(b'\n');
    (log, RoleKey { role: "RUNNER".into(), key_id: key_id(&sk) })
}

#[test]
fn valid_two_entry_chain_verifies() {
    let (log, rk) = valid_log();
    let hashes = verify_log_chain(&log, std::slice::from_ref(&rk)).unwrap();
    assert_eq!(hashes.len(), 2);
}

#[test]
fn malformed_or_wrong_signature_is_exact() {
    let sk = key(7);
    let e0 = entry(0, ZERO_HASH, 10, &sk);
    let h0 = sha256_hex(&line(&e0));
    let bad = entry_impl(1, &h0, 20, 20, &sk, Some("0".repeat(128)));
    let mut log = line(&e0); log.push(10); log.extend_from_slice(&line(&bad)); log.push(10);
    let rk = RoleKey { role: "RUNNER".into(), key_id: key_id(&sk) };
    assert_eq!(verify_log_chain(&log, &[rk]).unwrap_err(), VerifyError::BadSignature);
}

#[test]
fn tampered_payload_is_exact_signature_failure() {
    let sk = key(7);
    let e0 = entry(0, ZERO_HASH, 10, &sk);
    let h0 = sha256_hex(&line(&e0));
    let e1 = entry_impl(1, &h0, 99, 20, &sk, None);
    let mut log = line(&e0); log.push(b'\n'); log.extend_from_slice(&line(&e1)); log.push(b'\n');
    let rk = RoleKey { role: "RUNNER".into(), key_id: key_id(&sk) };
    assert_eq!(verify_log_chain(&log, std::slice::from_ref(&rk)).unwrap_err(), VerifyError::BadSignature);
}

#[test]
fn broken_prev_hash_is_exact_even_when_signed() {
    let sk = key(7);
    let e0 = entry(0, ZERO_HASH, 10, &sk);
    let wrong = "1".repeat(64);
    let e1 = entry(1, &wrong, 20, &sk);
    let mut log = line(&e0); log.push(b'\n'); log.extend_from_slice(&line(&e1)); log.push(b'\n');
    let rk = RoleKey { role: "RUNNER".into(), key_id: key_id(&sk) };
    assert_eq!(verify_log_chain(&log, std::slice::from_ref(&rk)).unwrap_err(), VerifyError::PrevHashMismatch);
}

#[test]
fn truncated_and_reordered_logs_are_exact() {
    let (log, rk) = valid_log();
    assert_eq!(verify_log_chain(&log[..log.len() - 1], std::slice::from_ref(&rk)).unwrap_err(), VerifyError::TruncatedLog);
    let split = log.iter().position(|b| *b == b'\n').unwrap() + 1;
    let mut reordered = log[split..].to_vec();
    reordered.extend_from_slice(&log[..split]);
    assert_eq!(verify_log_chain(&reordered, std::slice::from_ref(&rk)).unwrap_err(), VerifyError::SeqGap);
}

#[test]
fn python_reference_vector_verifies() {
    let line = br#"{"body":{"payload":10},"entry_type":"trust_root","key_id":"ed25519:ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","role":"RUNNER","schema_version":"qorhub.log.v0.6","seq":0,"sig":"a6dc0137a8de7ef6120ef13482667039583c0954c30eac4786df713c6fe4984158eea80be743227d47f79c409b166575c6db1e4a93da2c49daf01a13f06a0a09"}"#;
    let mut log = line.to_vec();
    log.push(10);
    let rk = RoleKey { role: "RUNNER".into(), key_id: "ed25519:ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c".into() };
    let hashes = verify_log_chain(&log, std::slice::from_ref(&rk)).unwrap();
    assert_eq!(hashes.len(), 1);
}

#[test]
fn role_and_key_binding_mismatch_are_exact() {
    let (log, rk) = valid_log();
    let wrong_role = RoleKey { role: "REVIEWER".into(), key_id: rk.key_id.clone() };
    assert_eq!(verify_log_chain(&log, &[wrong_role]).unwrap_err(), VerifyError::RoleKeyMismatch);
    let wrong_key = RoleKey { role: rk.role.clone(), key_id: String::from("ed25519:") + &"0".repeat(64) };
    assert_eq!(verify_log_chain(&log, &[wrong_key]).unwrap_err(), VerifyError::RoleKeyMismatch);
}

#[test]
fn uppercase_signature_hex_is_rejected_in_happy_fixture() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../ideas/agent-hub-checker/tests/fixtures/v06/happy-v06.jsonl");
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let last = lines.last_mut().unwrap();
    let pos = last.rfind("\"sig\":\"").unwrap() + 7;
    let sig = last[pos..pos + 128].to_uppercase();
    last.replace_range(pos..pos + 128, &sig);
    let log = lines.join("\n") + "\n";
    let role_keys = fixture_role_keys(&text);
    assert_eq!(verify_log_chain(log.as_bytes(), &role_keys).unwrap_err(), VerifyError::BadSignature);
}

fn fixture_role_keys(text: &str) -> Vec<RoleKey> {
    let first = parse_strict(text.lines().next().unwrap().as_bytes()).unwrap();
    let roles = first.get("body").and_then(|b| b.get("roles")).and_then(Value::as_array).unwrap();
    roles.iter().map(|r| RoleKey {
        role: r.get("role").and_then(Value::as_str).unwrap().into(),
        key_id: r.get("key_id").and_then(Value::as_str).unwrap().into(),
    }).collect()
}

#[test]
fn small_order_identity_key_is_rejected_by_strict_verify() {
    let sk = key(7);
    let mut e0 = entry(0, ZERO_HASH, 10, &sk);
    let identity = "ed25519:01".to_string() + &"0".repeat(62);
    let r_base = "5866666666666666666666666666666666666666666666666666666666666666";
    let sig = r_base.to_string() + "01" + &"0".repeat(62);
    if let Value::Object(rows) = &mut e0 {
        rows[4].1 = Value::String(identity.clone());
        let n = rows.len() - 1;
        rows[n].1 = Value::String(sig);
    }
    let mut log = line(&e0);
    log.push(10);
    let rk = RoleKey { role: "RUNNER".into(), key_id: identity };
    assert_eq!(verify_log_chain(&log, std::slice::from_ref(&rk)).unwrap_err(), VerifyError::BadSignature);
}

#[test]
fn chain_line_parse_error_codes_align_with_checker() {
    let (log, rk) = valid_log();
    let mut noncanonical = log.clone();
    let pos = noncanonical.iter().position(|b| *b == b':').unwrap();
    noncanonical.insert(pos + 1, b' ');
    assert_eq!(verify_log_chain(&noncanonical, std::slice::from_ref(&rk)).unwrap_err(), VerifyError::NonCanonicalLine);
    assert_eq!(verify_log_chain(b"\n", std::slice::from_ref(&rk)).unwrap_err(), VerifyError::ParseError);
    let mut cr = log.clone();
    cr[0] = b'\r';
    assert_eq!(verify_log_chain(&cr, std::slice::from_ref(&rk)).unwrap_err(), VerifyError::CrInLog);
}
