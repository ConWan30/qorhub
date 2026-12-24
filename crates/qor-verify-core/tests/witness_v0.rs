use ed25519_dalek::{Signer, SigningKey};
use qor_verify_core::jcs::{canonicalize, parse_strict, sha256_hex, Value};
use qor_verify_core::{
    verify_witness_report_v0, verify_witness_v0, VerifyError, WitnessReportStatus,
};

fn repo_file(rel: &str) -> String {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    String::from_utf8(bytes).unwrap().replace("\r\n", "\n")
}

fn parse(text: &str) -> Value {
    parse_strict(text.as_bytes()).expect("fixture must parse")
}

fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    v.get(key).unwrap_or_else(|| panic!("missing {key}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sign_receipt(mut obj: Value, seed: u8) -> String {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    if let Value::Object(rows) = &mut obj {
        rows.retain(|(k, _)| k != "sig");
    }
    let sig = sk.sign(&canonicalize(&obj));
    if let Value::Object(rows) = &mut obj {
        rows.push(("sig".into(), Value::String(hex(&sig.to_bytes()))));
    }
    String::from_utf8(canonicalize(&obj)).unwrap()
}

fn valid_value() -> Value {
    parse(&repo_file("docs/witness/vectors/fixtures/receipt-valid.json"))
}

fn expected_cases() -> Vec<(String, String, String, String)> {
    // (file, outcome, reason, kind) from the committed expected manifest.
    let doc = parse(&repo_file("docs/witness/vectors/expected.json"));
    let Value::Array(cases) = get(&doc, "cases") else { panic!("cases array") };
    cases.iter().map(|c| {
        let detail = c.get("signature").and_then(Value::as_str)
            .or_else(|| c.get("reason").and_then(Value::as_str))
            .unwrap_or("ok");
        (
            get(c, "file").as_str().unwrap().to_string(),
            get(c, "expect").as_str().unwrap().to_string(),
            detail.to_string(),
            get(c, "kind").as_str().unwrap().to_string(),
        )
    }).collect()
}

fn pin_pub() -> String {
    let keys = parse(&repo_file("docs/witness/vectors/keys.json"));
    get(&keys, "pin_pubkey_raw").as_str().unwrap().to_string()
}

#[test]
fn manifest_outcomes_reproduced_exactly() {
    let pin = pin_pub();
    let mut checked = 0usize;
    for (file, outcome, reason, kind) in expected_cases() {
        let text = repo_file(&format!("docs/witness/vectors/fixtures/{file}"));
        let got = match kind.as_str() {
            "receipt" => verify_witness_v0(&text, &pin).map(|_| ()),
            "report" => verify_witness_report_v0(&text).map(|_| ()),
            other => panic!("unknown kind {other}"),
        };
        match (outcome.as_str(), reason.as_str()) {
            ("accept", "ok") => {
                assert!(got.is_ok(), "{file} must be accepted, got {got:?}");
            }
            ("accept", "bad") => {
                assert_eq!(got, Err(VerifyError::BadSignature), "{file}");
            }
            ("reject", code) => {
                let want = if kind == "receipt" {
                    VerifyError::WitnessSchemaInvalid
                } else {
                    VerifyError::WitnessReportSchemaInvalid
                };
                assert_eq!(got, Err(want), "{file} must fail closed with {code}");
            }
            other => panic!("unknown expectation {other:?} for {file}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 28);
}

#[test]
fn summary_fields_come_from_receipt_and_pin() {
    let text = repo_file("docs/witness/vectors/fixtures/receipt-valid.json");
    let s = verify_witness_v0(&text, &pin_pub()).expect("valid receipt");
    assert_eq!(s.schema, "qor-witness/v0");
    assert_eq!(s.nonce, "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1");
    assert_eq!(s.head, "abababababababababababababababababababab");
    assert_eq!(s.tree_algorithm, "git-tree-sha1");
    assert_eq!(s.argv_len, 5);
    assert_eq!(s.exit_code, 0);
    assert_eq!(s.key_id, "10ba682c8ad13513");
    assert_eq!(s.public_key, pin_pub());
    assert_eq!(s.receipt_jcs_sha256, sha256_hex(&canonicalize(&parse(&text))));
}

#[test]
fn example_accepted_and_cwd_mutation_rejected() {
    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let pub_hex = hex(sk.verifying_key().as_bytes());
    let text = repo_file("docs/witness/examples/receipt.example.json");
    let s = verify_witness_v0(&text, &pub_hex).expect("example must check");
    assert_eq!(s.key_id, "d2f381d7b0b5f1d3");
    let mut mutated = parse(&text);
    if let Value::Object(rows) = &mut mutated {
        for (k, v) in rows.iter_mut() {
            if k == "command" {
                if let Value::Object(crows) = v {
                    for (ck, cv) in crows.iter_mut() {
                        if ck == "cwd" {
                            *cv = Value::String("/elsewhere".into());
                        }
                    }
                }
            }
        }
    }
    let mutated_text = String::from_utf8(canonicalize(&mutated)).unwrap();
    assert_eq!(verify_witness_v0(&mutated_text, &pub_hex), Err(VerifyError::BadSignature));
}

#[test]
fn signed_exit_codes_and_unicode_boundaries() {
    let pin = pin_pub();
    for exit in [3i64, -2] {
        let mut obj = valid_value();
        if let Value::Object(rows) = &mut obj {
            for (k, v) in rows.iter_mut() {
                if k == "command" {
                    if let Value::Object(crows) = v {
                        for (ck, cv) in crows.iter_mut() {
                            if ck == "exit_code" {
                                *cv = Value::Int(exit);
                            }
                        }
                    }
                }
            }
        }
        let text = sign_receipt(obj, 0x11);
        let s = verify_witness_v0(&text, &pin).expect("signed nonzero exit must pass");
        assert_eq!(s.exit_code, exit);
    }
    // 4096-char values pass the schema gate (signature then decides); 4097 fail schema.
    for (field, parent) in [("argv0", "command"), ("cwd", "command"), ("summary", "diff")] {
        for (len, want_ok) in [(4096usize, true), (4097, false)] {
            let mut obj = valid_value();
            if let Value::Object(rows) = &mut obj {
                for (k, v) in rows.iter_mut() {
                    if k == parent {
                        if let Value::Object(prows) = v {
                            for (pk, pv) in prows.iter_mut() {
                                if field == "argv0" && pk == "argv" {
                                    if let Value::Array(items) = pv {
                                        items[0] = Value::String("a".repeat(len));
                                    }
                                }
                                if field != "argv0" && pk == field {
                                    *pv = Value::String("b".repeat(len));
                                }
                            }
                        }
                    }
                }
            }
            let text = String::from_utf8(canonicalize(&obj)).unwrap();
            let got = verify_witness_v0(&text, &pin);
            if want_ok {
                assert_eq!(got, Err(VerifyError::BadSignature), "{field} at 4096 must reach the signature gate");
            } else {
                assert_eq!(got, Err(VerifyError::WitnessSchemaInvalid), "{field} at 4097 must fail schema");
            }
        }
    }
    // Multibyte characters count once each.
    let mut obj = valid_value();
    if let Value::Object(rows) = &mut obj {
        for (k, v) in rows.iter_mut() {
            if k == "command" {
                if let Value::Object(crows) = v {
                    for (ck, cv) in crows.iter_mut() {
                        if ck == "cwd" {
                            *cv = Value::String("\u{00e9}".repeat(4096));
                        }
                    }
                }
            }
        }
    }
    let text = String::from_utf8(canonicalize(&obj)).unwrap();
    assert_eq!(verify_witness_v0(&text, &pin), Err(VerifyError::BadSignature));
}

#[test]
fn report_reason_boundary_and_statuses() {
    for (status, extra, want_ok) in [
        ("RECORDED", "\"receipt_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"", true),
        ("FAILED", "\"reason\":\"x\"", true),
        ("UNCONFIRMED", "", true),
    ] {
        let sep = if extra.is_empty() { String::new() } else { format!(",{extra}") };
        let text = format!("{{\"schema\":\"qor-witness-report/v0\",\"status\":\"{status}\"{sep}}}");
        let s = verify_witness_report_v0(&text).expect("report must pass");
        assert_eq!(s.status.as_str(), status);
        let _ = want_ok;
    }
    let ok_reason = format!("{{\"schema\":\"qor-witness-report/v0\",\"status\":\"FAILED\",\"reason\":\"{}\"}}", "r".repeat(512));
    assert!(verify_witness_report_v0(&ok_reason).is_ok());
    let long_reason = format!("{{\"schema\":\"qor-witness-report/v0\",\"status\":\"FAILED\",\"reason\":\"{}\"}}", "r".repeat(513));
    assert_eq!(verify_witness_report_v0(&long_reason), Err(VerifyError::WitnessReportSchemaInvalid));
}

#[test]
fn strictness_and_exact_error_codes() {
    let pin = pin_pub();
    let base = repo_file("docs/witness/vectors/fixtures/receipt-valid.json");
    assert_eq!(verify_witness_v0(&format!("\u{feff}{base}"), &pin), Err(VerifyError::BomForbidden));
    assert_eq!(verify_witness_v0(&base.replace("\n", "\r\n"), &pin), Err(VerifyError::CrForbidden));
    let dup = base.replacen("\"schema\"", "\"schema\":\"qor-witness/v0\",\"schema\"", 1);
    assert_eq!(verify_witness_v0(&dup, &pin), Err(VerifyError::DuplicateKey));
    let float = base.replace("\"exit_code\": 0", "\"exit_code\": 0.5");
    assert_eq!(verify_witness_v0(&float, &pin), Err(VerifyError::FloatForbidden));
    let neg_zero = base.replace("\"exit_code\": 0", "\"exit_code\": -0");
    assert_eq!(verify_witness_v0(&neg_zero, &pin), Err(VerifyError::NegativeZeroForbidden));
    let huge = base.replace("1781909614310", "99999999999999999999");
    assert_eq!(verify_witness_v0(&huge, &pin), Err(VerifyError::IntOutOfRange));
    let deep = "[".repeat(40) + &"]".repeat(40);
    assert_eq!(verify_witness_v0(&deep, &pin), Err(VerifyError::JsonParseError));
    let secret = base.replace("/home/agent/repo", &format!("-----{} {}-----", "BEGIN", "PRIVATE KEY"));
    assert_eq!(verify_witness_v0(&secret, &pin), Err(VerifyError::PrivateKeyForbidden));
    let non_curve = format!("02{}", "ff".repeat(31));
    assert_eq!(verify_witness_v0(&base, &non_curve), Err(VerifyError::PinnedPubkeyInvalid));
    assert_eq!(verify_witness_v0(&base, "zz"), Err(VerifyError::PinnedPubkeyInvalid));
}

#[test]
fn pin_binding_and_report_summaries() {
    let text = repo_file("docs/witness/vectors/fixtures/receipt-valid.json");
    let other = SigningKey::from_bytes(&[0x22; 32]);
    let other_pub = hex(other.verifying_key().as_bytes());
    assert_eq!(verify_witness_v0(&text, &other_pub), Err(VerifyError::BadKeyId));

    let report = repo_file("docs/witness/vectors/fixtures/report-recorded-valid.json");
    let s = verify_witness_report_v0(&report).expect("recorded report");
    assert_eq!(s.status, WitnessReportStatus::Recorded);
    assert!(s.receipt_sha256.is_some());
    let unconfirmed = repo_file("docs/witness/examples/report-unconfirmed.example.json");
    let u = verify_witness_report_v0(&unconfirmed).expect("example report");
    assert_eq!(u.status, WitnessReportStatus::Unconfirmed);
    assert_eq!(u.reason.as_deref(), Some("WITNESS_TIMEOUT"));
}


#[test]
fn weak_pinned_keys_rejected_before_binding() {
    let base = repo_file("docs/witness/vectors/fixtures/receipt-valid.json");
    let weak = format!("01{}", "00".repeat(31));
    assert_eq!(verify_witness_v0(&base, &weak), Err(VerifyError::PinnedPubkeyInvalid));
    // Same weak key with its matching key_id must still fail at the pin gate.
    let mut obj = valid_value();
    if let Value::Object(rows) = &mut obj {
        for (k, v) in rows.iter_mut() {
            if k == "witness" {
                if let Value::Object(wrows) = v {
                    for (wk, wv) in wrows.iter_mut() {
                        if wk == "key_id" {
                            *wv = Value::String("01d0fabd251fcbbe".into());
                        }
                    }
                }
            }
        }
    }
    let text = String::from_utf8(canonicalize(&obj)).unwrap();
    assert_eq!(verify_witness_v0(&text, &weak), Err(VerifyError::PinnedPubkeyInvalid));
}

#[test]
fn nested_extra_keys_rejected() {
    let pin = pin_pub();
    for parent in ["repo", "tree", "command", "diff", "witness"] {
        let mut obj = valid_value();
        fn inject(v: &mut Value, parent: &str) -> bool {
            let Value::Object(rows) = v else { return false };
            if parent == "tree" {
                for (k, child) in rows.iter_mut() {
                    if k == "repo" {
                        return inject(child, "tree");
                    }
                    if k == "tree" {
                        if let Value::Object(trows) = child {
                            trows.push(("zz_extra".into(), Value::Int(1)));
                            return true;
                        }
                    }
                }
                return false;
            }
            for (k, child) in rows.iter_mut() {
                if k == parent {
                    if let Value::Object(prows) = child {
                        prows.push(("zz_extra".into(), Value::Int(1)));
                        return true;
                    }
                }
            }
            false
        }
        assert!(inject(&mut obj, parent), "inject into {parent}");
        let text = String::from_utf8(canonicalize(&obj)).unwrap();
        assert_eq!(verify_witness_v0(&text, &pin), Err(VerifyError::WitnessSchemaInvalid),
                   "extra key inside {parent} must fail closed");
    }
}
