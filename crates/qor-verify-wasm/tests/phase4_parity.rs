//! T-0290 / T-0294 Gate 1 parity adapter (wasm projection host unit test).
//!
//! Executes all 166 cases of the common corpus through
//! `evaluate_vector_v2_impl` (112 conformance.v2) and
//! `verify_sd_jwt_v2_impl` (54 signed-replay SD-JWT fixtures).
//! For executed-wasm32 CI evidence, `scripts/phase4_parity/wasm_adapter.mjs`
//! instantiates the compiled `wasm32-unknown-unknown` binary in Node.js.

#[path = "../../qor-verify-core/tests/common/sd_jwt_replay.rs"]
mod sd_jwt_replay;

use qor_verify_core::jcs::{parse_strict, sha256_hex, Value};
use qor_verify_wasm::{evaluate_vector_v2_impl, verify_sd_jwt_v2_impl};

const MANIFEST: &str =
    include_str!("../../../tests/phase4_parity/corpus_manifest.json");
const CONFORMANCE: &str =
    include_str!("../../../docs/specs/v2/vectors/conformance.v2.json");
const SD_JWT_CORPUS: &str =
    include_str!("../../../docs/specs/v2/vectors/sd_jwt_v1_vectors.json");

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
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
fn phase4_parity_wasm_backend() {
    let manifest = parse_strict(MANIFEST.as_bytes()).expect("manifest parses");
    let corpus_sha = field(&manifest, "corpus_sha256").to_string();
    let cases = manifest
        .get("cases")
        .and_then(Value::as_array)
        .expect("manifest cases");
    assert!(cases.len() >= 150);
    let (_hpk, sd_cases) = sd_jwt_replay::build_signed_replay_cases(SD_JWT_CORPUS);

    let mut rows: Vec<String> = Vec::new();
    for case in cases {
        let case_id = field(case, "case_id");
        let input = field(case, "input_sha256");
        let expected = field(case, "expected_verdict");
        let source_name = field(case, "source_name");
        let verdict = if case_id.starts_with("conf:") {
            let out = evaluate_vector_v2_impl(source_name, CONFORMANCE);
            field(&out, "actual").to_string()
        } else if case_id.starts_with("sdjwt:") {
            let sc = sd_cases
                .iter()
                .find(|c| c.name == source_name)
                .unwrap_or_else(|| panic!("no signed SD-JWT case for {source_name}"));
            let pk_hex = sd_jwt_replay::hex_encode(&sc.issuer_pk);
            let out = verify_sd_jwt_v2_impl(
                &sc.presentation,
                sc.issuer_alg.id(),
                &pk_hex,
                &sc.kb_json,
            );
            field(&out, "code").to_string()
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
        let execution = std::env::var("PHASE4_PARITY_EXECUTION")
            .unwrap_or_else(|_| "host projection (not executed wasm)".into());
        let toolchain = std::env::var("PHASE4_PARITY_TOOLCHAIN")
            .unwrap_or_else(|_| "rustc (record at run time)".into());
        let header = format!(
            "{{\"backend\":\"wasm32\",\"corpus_sha256\":\"{corpus_sha}\",\
             \"execution\":\"{}\",\"toolchain\":\"{}\",\"type\":\"header\"}}",
            json_escape(&execution),
            json_escape(&toolchain),
        );
        std::fs::write(&out, format!("{header}\n{}\n", rows.join("\n")))
            .expect("write parity result");
    }
}
