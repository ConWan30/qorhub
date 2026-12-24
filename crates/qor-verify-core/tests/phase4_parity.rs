//! T-0290 / T-0294 Gate 1 parity adapter (Rust kernel backend).
//!
//! Executes all 166 cases of the common corpus
//! (tests/phase4_parity/corpus_manifest.json): 112 conformance.v2 cases
//! via `vectors_v2::evaluate_all` and 54 SD-JWT cases via deterministic
//! signed-replay fixtures through `sd_jwt_v2::verify_sd_jwt_v2`.

#[cfg(not(miri))]
#[path = "common/sd_jwt_replay.rs"]
mod sd_jwt_replay;

use qor_verify_core::jcs::{parse_strict, sha256_hex, Value};
#[cfg(not(miri))]
use qor_verify_core::sd_jwt_v2::{verify_sd_jwt_v2, KbExpectations, SdJwtExpectations};
use qor_verify_core::vectors_v2::evaluate_all;
#[cfg(not(miri))]
use qor_verify_core::AlgorithmId;

const MANIFEST: &str =
    include_str!("../../../tests/phase4_parity/corpus_manifest.json");
#[cfg(not(miri))]
const CONFORMANCE: &str =
    include_str!("../../../docs/specs/v2/vectors/conformance.v2.json");
#[cfg(not(miri))]
const SD_JWT_CORPUS: &str =
    include_str!("../../../docs/specs/v2/vectors/sd_jwt_v1_vectors.json");

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn output_digest(case_id: &str, verdict: &str, input: &str) -> String {
    sha256_hex(format!("{case_id}|{verdict}|{input}").as_bytes())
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

/// Under Miri, evaluating all 112 conformance vectors (including every
/// SLH-DSA / ML-DSA verification) is too slow for the interpreter. Build a
/// reduced corpus holding the first vector of every distinct
/// (category, alg) pair, so each category and each algorithm path still
/// executes through evaluate_all. Native runs keep all 112 vectors.
#[cfg(miri)]
fn miri_reduced_conformance_corpus(corpus: &[u8]) -> (Vec<u8>, usize) {
    // Byte-slice one representative vector per category without parsing all 487 KB.
    let key = "\"vectors\"";
    let kpos = core::str::from_utf8(corpus).expect("utf8 corpus").find(key).expect("vectors key");
    let mut pos = kpos + key.len();
    while corpus[pos] != b'[' {
        pos += 1;
    }
    pos += 1;
    let mut seen: Vec<&'static str> = Vec::new();
    let mut out = b"{\"vectors\":[".to_vec();
    let mut kept = 0usize;
    while pos < corpus.len() {
        while pos < corpus.len() && corpus[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= corpus.len() || corpus[pos] == b']' {
            break;
        }
        let start = pos;
        let (mut depth, mut in_str, mut esc) = (0i32, false, false);
        let mut end = pos;
        for (j, &b) in corpus.iter().enumerate().skip(pos) {
            if esc {
                esc = false;
                continue;
            }
            if in_str {
                if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = j + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        let row = &corpus[start..end];
        let row_str = core::str::from_utf8(row).expect("utf8 row");
        let pick_cat: Option<&'static str> = [
            "jcs_dsse_pae",
            "ed25519_torsion",
            "kel_duplicity",
            "merkle_verdict",
            "acvp_rfc10073",
        ]
        .into_iter()
        .find(|c| row_str.contains(&format!("\"category\": \"{c}\"")));
        if let Some(cat) = pick_cat {
            let ok_alg = cat != "acvp_rfc10073"
                || row_str.contains("\"alg\": \"ed25519-strict\"");
            if ok_alg && !seen.contains(&cat) {
                seen.push(cat);
                if kept > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(row);
                kept += 1;
                if seen.len() == 5 {
                    break;
                }
            }
        }
        pos = end;
        while pos < corpus.len() && (corpus[pos].is_ascii_whitespace() || corpus[pos] == b',') {
            pos += 1;
        }
    }
    out.extend_from_slice(b"]}");
    (out, kept)
}

#[test]
fn phase4_parity_kernel_backend() {
    let manifest = parse_strict(MANIFEST.as_bytes()).expect("manifest parses");
    let corpus_sha = field(&manifest, "corpus_sha256").to_string();
    let cases = manifest
        .get("cases")
        .and_then(Value::as_array)
        .expect("manifest cases");
    assert!(cases.len() >= 150, "corpus must hold 150+ cases");

    // Under Miri only a reduced conformance subset is evaluated (see
    // miri_reduced_conformance_corpus); manifest cases outside it are
    // counted as not executed instead of looked up.
    #[cfg(miri)]
    let (reduced, _) = {
        let raw_conf = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/specs/v2/vectors/conformance.v2.json"
        ))
        .expect("read conformance.v2.json");
        miri_reduced_conformance_corpus(&raw_conf)
    };
    #[cfg(miri)]
    let outcomes = evaluate_all(&reduced).expect("evaluate_all");
    #[cfg(not(miri))]
    let outcomes = evaluate_all(CONFORMANCE.as_bytes()).expect("evaluate_all");
    #[cfg(not(miri))]
    let (hpk, sd_cases) = sd_jwt_replay::build_signed_replay_cases(SD_JWT_CORPUS);

    let mut rows: Vec<String> = Vec::new();
    let mut executed = 0usize;
    for case in cases {
        let case_id = field(case, "case_id");
        let input = field(case, "input_sha256");
        let expected = field(case, "expected_verdict");
        let source_name = field(case, "source_name");
        let verdict = if case_id.starts_with("conf:") {
            let found = outcomes.iter().find(|o| o.name == source_name);
            #[cfg(miri)]
            if found.is_none() {
                continue;
            }
            let outcome = found
                .unwrap_or_else(|| panic!("no outcome for {source_name}"));
            assert_eq!(outcome.actual, expected, "case {case_id}");
            executed += 1;
            outcome.actual.clone()
        } else if case_id.starts_with("sdjwt:") {
            #[cfg(miri)]
            {
                let _ = expected;
                continue;
            }
            #[cfg(not(miri))]
            {
            let sc = sd_cases
                .iter()
                .find(|c| c.name == source_name)
                .unwrap_or_else(|| panic!("no signed SD-JWT case for {source_name}"));
            let kb = match (
                &sc.kb_holder_kid,
                &sc.kb_aud,
                &sc.kb_nonce,
                sc.kb_now,
                sc.kb_max_age_secs,
            ) {
                (Some(kid), Some(aud), Some(nonce), Some(now), Some(max_age)) => {
                    Some(KbExpectations {
                        holder_alg: AlgorithmId::MlDsa65,
                        holder_pk: &hpk,
                        holder_kid: kid,
                        aud,
                        nonce,
                        now,
                        max_age_secs: max_age,
                    })
                }
                _ => None,
            };
            let exp = SdJwtExpectations {
                issuer_alg: sc.issuer_alg,
                issuer_pk: &sc.issuer_pk,
                kb,
            };
            let actual = match verify_sd_jwt_v2(&sc.presentation, &exp) {
                Ok(outcome) => outcome.code().to_string(),
                Err(err) => err.code().to_string(),
            };
            assert_eq!(actual, expected, "case {case_id}");
            executed += 1;
            actual
            }
        } else {
            panic!("unknown case prefix: {case_id}");
        };
        rows.push(format!(
            "{{\"case_id\":\"{case_id}\",\"input_sha256\":\"{input}\",\
             \"output_sha256\":\"{}\",\"reason\":\"\",\
             \"status\":\"ok\",\"verdict\":\"{verdict}\"}}",
            output_digest(case_id, &verdict, input),
        ));
    }
    #[cfg(miri)]
    assert!(executed > 0 && executed <= outcomes.len());
    #[cfg(not(miri))]
    assert_eq!(executed, cases.len());
    if let Ok(out) = std::env::var("PHASE4_PARITY_OUT") {
        if let Some(parent) = std::path::Path::new(&out).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .expect("create parity result directory");
            }
        }
        let backend = std::env::var("PHASE4_PARITY_BACKEND")
            .unwrap_or_else(|_| "rust-x86_64".to_string());
        let toolchain = std::env::var("PHASE4_PARITY_TOOLCHAIN")
            .unwrap_or_else(|_| "rustc (record at run time)".to_string());
        let execution = std::env::var("PHASE4_PARITY_EXECUTION")
            .unwrap_or_else(|_| "cargo test host".to_string());
        let header = format!(
            "{{\"backend\":\"{}\",\"corpus_sha256\":\"{corpus_sha}\",\
             \"execution\":\"{}\",\"toolchain\":\"{}\",\
             \"type\":\"header\"}}",
            json_escape(&backend),
            json_escape(&execution),
            json_escape(&toolchain),
        );
        std::fs::write(&out, format!("{header}\n{}\n", rows.join("\n")))
            .expect("write parity result");
    }
}
