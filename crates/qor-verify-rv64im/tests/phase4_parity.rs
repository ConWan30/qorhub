//! T-0290 Gate 1 parity adapter (executed RV64IM no_alloc backend).
//!
//! The RV64IM projection is a caller-buffer C ABI over the no_alloc
//! kernel subset: JCS-v2 validate/canonicalize, PAE, Merkle, KEL,
//! verdict derivation. It has NO signature verification (documented
//! in src/lib.rs: linking pq::verify exceeds the 40 KiB budget) and
//! no alloc modules (SD-JWT, anchor, STARK). Cases outside that
//! surface are reported unsupported with the exact reason; the
//! comparator fails the gate on unsupported rows until the per-suite
//! feature split lands.
//!
//! Executed evidence means this test (or the C harness over the same
//! symbols) running on riscv64im hardware or qemu-riscv64 with the
//! header execution field saying so. Host runs are adapter smoke
//! only and must be labeled as such.
//!
//! This crate links qor-verify-core with `default-features = false`,
//! so the alloc-gated `qor_verify_core::jcs` module is absent. The
//! manifest is read with a strict, fail-closed extractor for the
//! fixed manifest schema, and SHA-256 digests come from the exported
//! `qor_rv64im_sha256` symbol itself.

use qor_verify_rv64im::qor_rv64im_sha256;

const MANIFEST: &str =
    include_str!("../../../tests/phase4_parity/corpus_manifest.json");

/// SHA-256 hex digest through the exported RV64IM symbol.
fn rv_sha256_hex(data: &[u8]) -> String {
    let mut out = [0u8; 32];
    let rc = unsafe { qor_rv64im_sha256(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    assert_eq!(rc, 0, "qor_rv64im_sha256 status");
    out.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Every `"key": "value"` occurrence, in file order. Fails closed on
/// a non-string value or an unterminated string.
fn string_fields<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    let needle = format!("\"{key}\": ");
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        let body = after
            .strip_prefix('"')
            .unwrap_or_else(|| panic!("manifest field {key} is not a string"));
        let end = body
            .find('"')
            .unwrap_or_else(|| panic!("manifest field {key} unterminated"));
        let value = &body[..end];
        assert!(!value.contains('\\'), "manifest field {key} escaped");
        found.push(value);
        rest = &body[end + 1..];
    }
    found
}

fn one_field<'a>(text: &'a str, key: &str) -> &'a str {
    let found = string_fields(text, key);
    assert_eq!(found.len(), 1, "manifest must hold exactly one {key}");
    found[0]
}

struct Case<'a> {
    case_id: &'a str,
    category: &'a str,
    input_sha256: &'a str,
}

/// Split the `cases` array into per-case objects and read the fields
/// this adapter needs. Fails closed on any shape or count drift.
fn parse_manifest(text: &str) -> (String, Vec<Case<'_>>) {
    assert_eq!(
        one_field(text, "schema"),
        "qor.phase4_parity.corpus.v1",
        "manifest schema"
    );
    let corpus_sha = one_field(text, "corpus_sha256").to_string();
    assert!(is_lower_hex64(&corpus_sha), "corpus_sha256 format");
    let count_line = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("\"case_count\": "))
        .expect("manifest case_count");
    let declared: usize = count_line
        .trim_end_matches(',')
        .parse()
        .expect("manifest case_count integer");
    let start = text.find("\"cases\": [").expect("manifest cases array");
    let body = &text[start..];
    let chunks: Vec<&str> = body.split("\n  {\n").skip(1).collect();
    let ids = string_fields(body, "case_id");
    let cats = string_fields(body, "category");
    let inputs = string_fields(body, "input_sha256");
    assert_eq!(ids.len(), chunks.len(), "one case_id per case object");
    assert_eq!(cats.len(), chunks.len(), "one category per case object");
    assert_eq!(inputs.len(), chunks.len(), "one input_sha256 per case object");
    assert_eq!(chunks.len(), declared, "case_count matches cases");
    let cases = (0..chunks.len())
        .map(|i| {
            assert!(is_lower_hex64(inputs[i]), "input_sha256 format {}", ids[i]);
            Case {
                case_id: ids[i],
                category: cats[i],
                input_sha256: inputs[i],
            }
        })
        .collect();
    (corpus_sha, cases)
}

fn unsupported_reason(case_id: &str, category: &str) -> &'static str {
    if case_id.starts_with("sdjwt:") {
        "alloc module absent from no_alloc RV64IM projection"
    } else {
        match category {
            "acvp_rfc10073" | "ed25519_torsion" => {
                "signature verification absent from RV64IM image (40 KiB budget)"
            }
            _ => "case needs corpus-row evaluation harness over RV64IM primitives",
        }
    }
}

/// Escape a string for embedding inside a JSON string literal, so
/// quotes, backslashes, or control characters coming from env vars or
/// case data cannot corrupt the JSONL output.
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
fn phase4_parity_rv64im_backend() {
    let (corpus_sha, cases) = parse_manifest(MANIFEST);
    assert!(cases.len() >= 150);
    // Primitive smoke over the exported symbols, so the adapter fails
    // loudly if the projection surface drifts.
    assert_eq!(
        rv_sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let mut rows: Vec<String> = Vec::new();
    for case in &cases {
        let case_id = case.case_id;
        let input = case.input_sha256;
        let reason = unsupported_reason(case_id, case.category);
        rows.push(format!(
            "{{\"case_id\":\"{case_id}\",\"input_sha256\":\"{input}\",\
             \"output_sha256\":\"{}\",\"reason\":\"{}\",\
             \"status\":\"unsupported\",\"verdict\":\"UNSUPPORTED\"}}",
            rv_sha256_hex(format!("{case_id}|UNSUPPORTED|{input}").as_bytes()),
            json_escape(reason),
        ));
    }
    if let Ok(out_path) = std::env::var("PHASE4_PARITY_OUT") {
        if let Some(parent) = std::path::Path::new(&out_path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .expect("create parity result directory");
            }
        }
        let execution = std::env::var("PHASE4_PARITY_EXECUTION")
            .unwrap_or_else(|_| "host smoke (not executed RV64IM)".into());
        let toolchain = std::env::var("PHASE4_PARITY_TOOLCHAIN")
            .unwrap_or_else(|_| "rustc (record at run time)".into());
        let header = format!(
            "{{\"backend\":\"rv64im\",\"corpus_sha256\":\"{corpus_sha}\",\
             \"execution\":\"{}\",\"toolchain\":\"{}\",\"type\":\"header\"}}",
            json_escape(&execution),
            json_escape(&toolchain),
        );
        std::fs::write(&out_path, format!("{header}\n{}\n", rows.join("\n")))
            .expect("write parity result");
    }
}
