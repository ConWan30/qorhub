//! Wave W5 (W5-SC-01): RV64IM `no_alloc` C ABI backend driver for
//! `qor.adversarial.v1` (36 negative conformance vectors), measuring
//! per-vector CPU and caller-buffer memory budgets.
//!
//! Calls the real exported `qor_rv64im_*` C ABI symbols directly without
//! modifying `qor-verify-rv64im/src/lib.rs` (preserving the <= 40,960 B
//! RV64IM kernel size budget).

use std::time::Instant;

use qor_verify_core::VerifyError;
use qor_verify_rv64im::{
    qor_rv64im_b64url_decode, qor_rv64im_jcs_v2_canonicalize, qor_rv64im_jcs_v2_validate,
    qor_rv64im_kel_chain, qor_rv64im_kel_duplicity, qor_rv64im_kel_event_validate,
    qor_rv64im_pae_write, qor_rv64im_verdict_derive, QorBytes,
};

const CORPUS: &str = include_str!("../../../docs/specs/v2/vectors/adversarial.v1.json");

const ALL_ERRORS: &[VerifyError] = &[
    VerifyError::BomForbidden,
    VerifyError::CrForbidden,
    VerifyError::DuplicateKey,
    VerifyError::FloatForbidden,
    VerifyError::IntOutOfRange,
    VerifyError::JsonParseError,
    VerifyError::NanOrInfinityForbidden,
    VerifyError::NegativeZeroForbidden,
    VerifyError::NonCanonicalBytes,
    VerifyError::BadKeyId,
    VerifyError::VerdictUnmappedExit,
    VerifyError::ContractSchemaInvalid,
    VerifyError::ContractBadVerdict,
    VerifyError::ContractBadExitCode,
    VerifyError::ContractPinExpired,
    VerifyError::ContractPinInvalid,
    VerifyError::RoleKeyMismatch,
    VerifyError::NoTrustRoot,
    VerifyError::PrevHashMismatch,
    VerifyError::BadSignature,
    VerifyError::SchemaError,
    VerifyError::TruncatedLog,
    VerifyError::SeqGap,
    VerifyError::CrInLog,
    VerifyError::NonCanonicalLine,
    VerifyError::ParseError,
    VerifyError::RawBiometricForbidden,
    VerifyError::ParentHashMismatch,
    VerifyError::SidecarSchemaInvalid,
    VerifyError::ClockSyncInvalid,
    VerifyError::ImuPrivacyInvalid,
    VerifyError::CorrelationInvalid,
    VerifyError::PinnedPubkeyInvalid,
    VerifyError::PinnedParentInvalid,
    VerifyError::ManifestSchemaInvalid,
    VerifyError::PrivateKeyForbidden,
    VerifyError::HashStampSchemaInvalid,
    VerifyError::StampIdMismatch,
    VerifyError::StampDigestMismatch,
    VerifyError::BundleSchemaInvalid,
    VerifyError::CommitShaMismatch,
    VerifyError::WitnessSchemaInvalid,
    VerifyError::WitnessReportSchemaInvalid,
    VerifyError::KeyOrderInvalid,
    VerifyError::EnvelopeFieldMissing,
    VerifyError::EnvelopeVersionInvalid,
    VerifyError::PayloadEncodingInvalid,
    VerifyError::Base64UrlInvalid,
    VerifyError::ObjectMemberOverflow,
    VerifyError::BufferTooSmall,
];

fn decode_rc(rc: i32) -> &'static str {
    for e in ALL_ERRORS {
        if -((*e).clone() as i32) - 2 == rc {
            return e.code();
        }
    }
    "UNKNOWN_RC"
}

/// Mirrors `vectors_v2::adv_verdict_for_op_err` so KEL JCS errors map to
/// `FAIL_NON_CANONICAL_JCS` while KEL chain/schema errors map to `FAIL_KEL_DUPLICITY`.
fn adv_verdict_for_op_err(op: &str, err_code: &str) -> &'static str {
    match op {
        "kel_validate" | "kel_chain" | "kel_duplicity" => match err_code {
            "BOM_FORBIDDEN"
            | "CR_FORBIDDEN"
            | "DUPLICATE_KEY"
            | "FLOAT_FORBIDDEN"
            | "INT_OUT_OF_RANGE"
            | "JSON_PARSE_ERROR"
            | "NAN_OR_INFINITY_FORBIDDEN"
            | "NEGATIVE_ZERO_FORBIDDEN"
            | "NON_CANONICAL_BYTES"
            | "KEY_ORDER_INVALID" => "FAIL_NON_CANONICAL_JCS",
            _ => "FAIL_KEL_DUPLICITY",
        },
        _ => "FAIL_NON_CANONICAL_JCS",
    }
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).unwrap() as u8;
        let lo = (b[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn extract_str<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!(r#""{key}":"#);
    let idx = obj.find(&pat)? + pat.len();
    let rest = obj[idx..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find('"')?;
    Some(&inner[..end])
}

fn extract_usize(obj: &str, key: &str) -> Option<usize> {
    let pat = format!(r#""{key}":"#);
    let idx = obj.find(&pat)? + pat.len();
    let rest = obj[idx..].trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn extract_hex_array(obj: &str, key: &str) -> Vec<Vec<u8>> {
    let pat = format!(r#""{key}":"#);
    let idx = obj.find(&pat).expect("array key") + pat.len();
    let rest = obj[idx..].trim_start();
    assert!(rest.starts_with('['));
    let close = rest.find(']').expect("closing ]");
    let inner = &rest[1..close];
    let mut out = Vec::new();
    let mut cur = inner;
    while let Some(q1) = cur.find('"') {
        let after = &cur[q1 + 1..];
        let q2 = after.find('"').expect("closing quote");
        out.push(hex_decode(&after[..q2]));
        cur = &after[q2 + 1..];
    }
    out
}

fn split_vector_objects(corpus: &str) -> Vec<&str> {
    let v_idx = corpus.find(r#""vectors""#).expect("vectors key");
    let arr_start = corpus[v_idx..].find('[').expect("vectors [") + v_idx + 1;
    let bytes = corpus.as_bytes();
    let mut out = Vec::new();
    let mut i = arr_start;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b']' {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        assert_eq!(bytes[i], b'{');
        let start = i;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else if b == b'"' {
                in_str = true;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    i += 1;
                    out.push(&corpus[start..i]);
                    break;
                }
            }
            i += 1;
        }
    }
    out
}

#[test]
fn w5_sc01_rv64im_no_alloc_adversarial_v1_corpus_passes() {
    let rows = split_vector_objects(CORPUS);
    assert!(rows.len() >= 30, "expected >=30 vectors, got {}", rows.len());

    let mut jsonl = String::new();
    let mut failures = Vec::new();

    for row in &rows {
        let id = extract_str(row, "id").expect("id");
        let name = extract_str(row, "name").expect("name");
        let op = extract_str(row, "op").expect("op");
        let exp_idx = row.find(r#""expect""#).expect("expect");
        let exp_slice = &row[exp_idx..];
        let exp_verdict = extract_str(exp_slice, "verdict").expect("exp verdict");
        let exp_error = extract_str(exp_slice, "error").expect("exp error");
        let max_cpu_us = extract_usize(exp_slice, "max_cpu_us").unwrap_or(50_000) as u64;
        let max_mem_bytes = extract_usize(exp_slice, "max_mem_bytes").unwrap_or(1_048_576) as u64;

        let ((got_verdict, got_error), cpu_us, mem_bytes): ((&str, &str), u64, u64) = match op {
            "jcs_validate" => {
                let raw = hex_decode(extract_str(row, "raw_hex").expect("raw_hex"));
                let t0 = Instant::now();
                let rc = unsafe { qor_rv64im_jcs_v2_validate(raw.as_ptr(), raw.len()) };
                let us = t0.elapsed().as_micros() as u64;
                let pair = if rc == 0 {
                    ("PASS", "NONE")
                } else {
                    let e = decode_rc(rc);
                    (adv_verdict_for_op_err(op, e), e)
                };
                (pair, us, raw.len() as u64)
            }
            "jcs_canonicalize" => {
                let raw = hex_decode(extract_str(row, "raw_hex").expect("raw_hex"));
                let cap = extract_usize(row, "out_cap").expect("out_cap");
                let mut buf = vec![0u8; cap];
                let t0 = Instant::now();
                let rc = unsafe {
                    qor_rv64im_jcs_v2_canonicalize(raw.as_ptr(), raw.len(), buf.as_mut_ptr(), buf.len())
                };
                let us = t0.elapsed().as_micros() as u64;
                let pair = if rc >= 0 {
                    ("PASS", "NONE")
                } else {
                    let e = decode_rc(rc as i32);
                    (adv_verdict_for_op_err(op, e), e)
                };
                (pair, us, (raw.len() + buf.len()) as u64)
            }
            "b64url_decode" => {
                let raw = hex_decode(extract_str(row, "raw_hex").expect("raw_hex"));
                let cap = extract_usize(row, "out_cap").expect("out_cap");
                let mut buf = vec![0u8; cap];
                let t0 = Instant::now();
                let rc = unsafe {
                    qor_rv64im_b64url_decode(raw.as_ptr(), raw.len(), buf.as_mut_ptr(), buf.len())
                };
                let us = t0.elapsed().as_micros() as u64;
                let pair = if rc >= 0 {
                    ("PASS", "NONE")
                } else {
                    let e = decode_rc(rc as i32);
                    (adv_verdict_for_op_err(op, e), e)
                };
                (pair, us, (raw.len() + buf.len()) as u64)
            }
            "pae_write" => {
                let ptype = hex_decode(extract_str(row, "ptype_hex").expect("ptype_hex"));
                let payload = hex_decode(extract_str(row, "payload_hex").expect("payload_hex"));
                let cap = extract_usize(row, "out_cap").expect("out_cap");
                let mut buf = vec![0u8; cap];
                let t0 = Instant::now();
                let rc = unsafe {
                    qor_rv64im_pae_write(
                        ptype.as_ptr(), ptype.len(),
                        payload.as_ptr(), payload.len(),
                        buf.as_mut_ptr(), buf.len(),
                    )
                };
                let us = t0.elapsed().as_micros() as u64;
                let pair = if rc >= 0 {
                    ("PASS", "NONE")
                } else {
                    let e = decode_rc(rc as i32);
                    (adv_verdict_for_op_err(op, e), e)
                };
                (pair, us, (ptype.len() + payload.len() + buf.len()) as u64)
            }
            "kel_validate" => {
                let ev = hex_decode(extract_str(row, "event_hex").expect("event_hex"));
                let mut canon = vec![0u8; 4096 + 64];
                let t0 = Instant::now();
                let rc = unsafe {
                    qor_rv64im_kel_event_validate(ev.as_ptr(), ev.len(), canon.as_mut_ptr(), canon.len())
                };
                let us = t0.elapsed().as_micros() as u64;
                let pair = if rc == 0 {
                    ("PASS", "NONE")
                } else {
                    let e = decode_rc(rc);
                    (adv_verdict_for_op_err(op, e), e)
                };
                (pair, us, (ev.len() + canon.len()) as u64)
            }
            "kel_chain" => {
                let evs = extract_hex_array(row, "events_hex");
                let qbs: Vec<QorBytes> = evs.iter().map(|e| QorBytes { ptr: e.as_ptr(), len: e.len() }).collect();
                let in_bytes: usize = evs.iter().map(Vec::len).sum();
                let t0 = Instant::now();
                let rc = unsafe { qor_rv64im_kel_chain(qbs.as_ptr(), qbs.len()) };
                let us = t0.elapsed().as_micros() as u64;
                let pair = if rc == 0 {
                    ("PASS", "NONE")
                } else {
                    let e = decode_rc(rc);
                    (adv_verdict_for_op_err(op, e), e)
                };
                (pair, us, in_bytes as u64)
            }
            "kel_duplicity" => {
                let evs = extract_hex_array(row, "events_hex");
                let qbs: Vec<QorBytes> = evs.iter().map(|e| QorBytes { ptr: e.as_ptr(), len: e.len() }).collect();
                let in_bytes: usize = evs.iter().map(Vec::len).sum();
                let t0 = Instant::now();
                let rc = unsafe { qor_rv64im_kel_duplicity(qbs.as_ptr(), qbs.len()) };
                let us = t0.elapsed().as_micros() as u64;
                let pair = if rc == 0 {
                    ("PASS", "NONE")
                } else if rc == 1 {
                    ("FAIL_KEL_DUPLICITY", "PREV_HASH_MISMATCH")
                } else {
                    let e = decode_rc(rc);
                    (adv_verdict_for_op_err(op, e), e)
                };
                (pair, us, in_bytes as u64)
            }
            "verdict_derive" => {
                let rec = hex_decode(extract_str(row, "record_hex").expect("record_hex"));
                let mut canon = vec![0u8; 4096 + 64];
                let mut out = [0u8; 64];
                let t0 = Instant::now();
                let jcs_rc = unsafe {
                    qor_rv64im_jcs_v2_canonicalize(rec.as_ptr(), rec.len(), canon.as_mut_ptr(), canon.len())
                };
                let pair = if jcs_rc < 0 {
                    let e = decode_rc(jcs_rc as i32);
                    (adv_verdict_for_op_err(op, e), e)
                } else {
                    let rc = unsafe {
                        qor_rv64im_verdict_derive(
                            rec.as_ptr(), rec.len(),
                            canon.as_mut_ptr(), canon.len(),
                            out.as_mut_ptr(), out.len(),
                        )
                    };
                    assert!(rc > 0, "verdict_derive returned {rc}");
                    let name_str = std::str::from_utf8(&out[..rc as usize]).unwrap();
                    if name_str == "FAIL_NON_CANONICAL_JCS" {
                        (adv_verdict_for_op_err(op, "SCHEMA_ERROR"), "SCHEMA_ERROR")
                    } else if name_str == "ABSTAIN_UNCERTAIN" {
                        ("ABSTAIN_UNCERTAIN", "NONE")
                    } else {
                        ("PASS", "NONE")
                    }
                };
                let us = t0.elapsed().as_micros() as u64;
                (pair, us, (rec.len() + canon.len() + out.len()) as u64)
            }
            other => panic!("unknown op {other}"),
        };

        if got_verdict != exp_verdict || got_error != exp_error {
            failures.push(format!(
                "{id} ({name}): got ({got_verdict}, {got_error}) want ({exp_verdict}, {exp_error})"
            ));
        }
        assert!(cpu_us <= max_cpu_us, "{id} cpu budget exceeded: {cpu_us}us > {max_cpu_us}us");
        assert!(mem_bytes <= max_mem_bytes, "{id} mem budget exceeded: {mem_bytes}B > {max_mem_bytes}B");
        jsonl.push_str(&format!(
            r#"{{"backend":"rv64im","id":"{id}","name":"{name}","verdict":"{got_verdict}","error":"{got_error}","cpu_us":{cpu_us},"mem_bytes":{mem_bytes}}}"#
        ));
        jsonl.push('\n');
    }

    if let Ok(out_path) = std::env::var("QOR_ADVERSARIAL_OUT") {
        std::fs::write(&out_path, jsonl).expect("write QOR_ADVERSARIAL_OUT");
    }

    assert!(
        failures.is_empty(),
        "RV64IM qor.adversarial.v1 failures ({}/{}):\n{}",
        failures.len(),
        rows.len(),
        failures.join("\n")
    );
}
