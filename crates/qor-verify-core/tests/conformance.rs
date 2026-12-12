use qor_verify_core::sha256_hex;
use qor_verify_core::vectors::run_vector_document;
use std::fs;
use std::path::PathBuf;

fn repo_file(parts: &[&str]) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop(); p.pop();
    for part in parts { p.push(part); }
    p
}

#[test]
fn all_34_conformance_vectors_match_and_pin_matches() {
    let vectors = fs::read(repo_file(&["ideas", "agent-hub-contract", "vectors", "conformance.v0.json"])).unwrap();
    let pin = fs::read_to_string(repo_file(&["ideas", "agent-hub-contract", "vectors", "conformance.v0.sha256"])).unwrap();
    let (result_bytes, passed, total) = run_vector_document(&vectors).unwrap();
    assert_eq!(total, 34);
    assert_eq!(passed, 34);
    assert_eq!(sha256_hex(&result_bytes), pin.trim());
}
