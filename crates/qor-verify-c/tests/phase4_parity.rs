//! T-0290 / T-0294 Gate 1 parity adapter (C99 FFI backend).
//!
//! Executes all 166 cases of the common corpus through the C ABI entrypoints
//! `qor_evaluate_vector_v2` (112 conformance.v2) and `qor_verify_sd_jwt_v2`
//! (54 signed-replay SD-JWT fixtures).

use std::ffi::{c_char, CStr};
use std::ptr;

use qor_core::{
    qor_core_free_string, qor_evaluate_vector_v2, qor_verify_sd_jwt_v2, QorStatus,
};
use qor_verify_core::jcs::{parse_strict, sha256_hex, Value};

const MANIFEST: &str =
    include_str!("../../../tests/phase4_parity/corpus_manifest.json");
const CONFORMANCE: &str =
    include_str!("../../../docs/specs/v2/vectors/conformance.v2.json");

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn eval_one(name: &str) -> String {
    let mut out_json: *mut c_char = ptr::null_mut();
    let mut out_len: usize = 0;
    let status = unsafe {
        qor_evaluate_vector_v2(
            name.as_ptr(),
            name.len(),
            CONFORMANCE.as_ptr(),
            CONFORMANCE.len(),
            &mut out_json,
            &mut out_len,
        )
    };
    assert_eq!(status, QorStatus::Ok, "FFI status for {name}");
    assert!(!out_json.is_null());
    let text = unsafe { CStr::from_ptr(out_json) }
        .to_str()
        .expect("out_json UTF-8")
        .to_owned();
    assert_eq!(text.len(), out_len);
    unsafe { qor_core_free_string(out_json) };
    let parsed = parse_strict(text.as_bytes()).expect("FFI JSON parses");
    field(&parsed, "actual").to_string()
}

fn eval_sdjwt_one(
    presentation: &str,
    issuer_alg_id: u16,
    issuer_pk_hex: &str,
    kb_json: &str,
) -> String {
    let mut out_json: *mut c_char = ptr::null_mut();
    let mut out_len: usize = 0;
    let status = unsafe {
        qor_verify_sd_jwt_v2(
            presentation.as_ptr(),
            presentation.len(),
            issuer_alg_id,
            issuer_pk_hex.as_ptr(),
            issuer_pk_hex.len(),
            kb_json.as_ptr(),
            kb_json.len(),
            &mut out_json,
            &mut out_len,
        )
    };
    assert!(
        matches!(status, QorStatus::Ok | QorStatus::ErrVerifyFailed),
        "unexpected FFI status {status:?}"
    );
    assert!(!out_json.is_null());
    let text = unsafe { CStr::from_ptr(out_json) }
        .to_str()
        .expect("out_json UTF-8")
        .to_owned();
    assert_eq!(text.len(), out_len);
    unsafe { qor_core_free_string(out_json) };
    let parsed = parse_strict(text.as_bytes()).expect("FFI SD-JWT JSON parses");
    field(&parsed, "code").to_string()
}

fn load_signed_sdjwt() -> Value {
    if let Ok(path) = std::env::var("PHASE4_PARITY_SDJWT") {
        let text = std::fs::read_to_string(&path).expect("read PHASE4_PARITY_SDJWT");
        return parse_strict(text.as_bytes()).expect("parse PHASE4_PARITY_SDJWT");
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let out = std::process::Command::new("cargo")
        .args([
            "run",
            "--quiet",
            "--locked",
            "-p",
            "qor-verify-core",
            "--example",
            "sd_jwt_signed_replay",
        ])
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS")
        .current_dir(root)
        .output()
        .expect("run sd_jwt_signed_replay");
    assert!(
        out.status.success(),
        "sd_jwt_signed_replay failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    parse_strict(&out.stdout).expect("parse sd_jwt_signed_replay stdout")
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod json_escape_tests {
    #[test]
    fn escapes_quotes_backslashes_and_controls() {
        assert_eq!(
            super::json_escape("a\"b\\c\nd\te\u{1}f"),
            "a\\\"b\\\\c\\nd\\te\\u0001f"
        );
        assert_eq!(super::json_escape("plain rustc 1.0"), "plain rustc 1.0");
    }
}

#[test]
fn phase4_parity_c99_backend() {
    let manifest = parse_strict(MANIFEST.as_bytes()).expect("manifest parses");
    let corpus_sha = field(&manifest, "corpus_sha256").to_string();
    let cases = manifest
        .get("cases")
        .and_then(Value::as_array)
        .expect("manifest cases");
    assert!(cases.len() >= 150);
    let sd_doc = load_signed_sdjwt();
    let sd_vectors = sd_doc
        .get("vectors")
        .and_then(Value::as_array)
        .expect("sd_jwt_signed_replay vectors");

    let mut rows: Vec<String> = Vec::new();
    for case in cases {
        let case_id = field(case, "case_id");
        let input = field(case, "input_sha256");
        let expected = field(case, "expected_verdict");
        let source_name = field(case, "source_name");
        let verdict = if case_id.starts_with("conf:") {
            eval_one(source_name)
        } else if case_id.starts_with("sdjwt:") {
            let sv = sd_vectors
                .iter()
                .find(|v| field(v, "name") == source_name)
                .unwrap_or_else(|| panic!("no signed SD-JWT fixture for {source_name}"));
            let alg_id = u16::try_from(
                sv.get("issuer_alg_id")
                    .and_then(Value::as_int)
                    .expect("issuer_alg_id"),
            )
            .expect("alg_id u16");
            eval_sdjwt_one(
                field(sv, "presentation"),
                alg_id,
                field(sv, "issuer_pk_hex"),
                field(sv, "kb_json"),
            )
        } else {
            panic!("unknown case prefix: {case_id}");
        };
        assert_eq!(verdict, expected, "case {case_id}");
        rows.push(format!(
            "{{\"case_id\":\"{case_id}\",\"input_sha256\":\"{input}\",\
             \"output_sha256\":\"{}\",\"reason\":\"\",\
             \"status\":\"ok\",\"verdict\":\"{verdict}\"}}",
            sha256_hex(format!("{case_id}|{verdict}|{input}").as_bytes()),
        ));
    }
    if let Ok(out) = std::env::var("PHASE4_PARITY_OUT") {
        if let Some(parent) = std::path::Path::new(&out).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .expect("create parity result directory");
            }
        }
        let toolchain = std::env::var("PHASE4_PARITY_TOOLCHAIN")
            .unwrap_or_else(|_| "rustc (record at run time)".to_string());
        let header = format!(
            "{{\"backend\":\"c99\",\"corpus_sha256\":\"{corpus_sha}\",\
             \"execution\":\"C ABI libqor_core symbols\",\
             \"toolchain\":\"{}\",\"type\":\"header\"}}",
            json_escape(&toolchain),
        );
        std::fs::write(&out, format!("{header}\n{}\n", rows.join("\n")))
            .expect("write parity result");
    }
}
