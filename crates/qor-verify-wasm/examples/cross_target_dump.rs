//! Cross-target differential leg: Rust native.
//! Usage: cross_target_dump <v2_corpus> <v0_corpus> <jobs_dir>
//! Prints `<id> <result-json>` lines consumed by cross_target_check.py.

use std::fs;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let v2 = fs::read_to_string(&args[1]).unwrap();
    let v0 = fs::read_to_string(&args[2]).unwrap();
    let jobs = std::path::Path::new(&args[3]);

    out(
        "canonicalize",
        qor_verify_wasm::canonicalize_jcs_v2(&fs::read_to_string(jobs.join("canon.txt")).unwrap()),
    );

    let sig = fs::read_to_string(jobs.join("sigvecs.txt")).unwrap();
    for (i, line) in sig.lines().filter(|l| !l.is_empty()).enumerate() {
        let f: Vec<&str> = line.split('|').collect();
        out(
            &format!("verify{i}"),
            qor_verify_wasm::verify_signature_v2(
                f[0].parse().unwrap(),
                f[1],
                f[2],
                f[3],
                f[4],
            ),
        );
    }

    out(
        "verdict",
        qor_verify_wasm::derive_verdict_v2(&fs::read_to_string(jobs.join("verdict.json")).unwrap()),
    );
    out(
        "merkle",
        qor_verify_wasm::merkle_root_v2(&fs::read_to_string(jobs.join("leaves.json")).unwrap()),
    );

    for name in fs::read_to_string(jobs.join("names.txt")).unwrap().lines() {
        if !name.is_empty() {
            out(
                &format!("eval:{name}"),
                qor_verify_wasm::evaluate_vector_v2(name, &v2),
            );
        }
    }

    out("run_v2", qor_verify_wasm::run_conformance_vectors_v2(&v2));
    out("run_v0", qor_verify_wasm::run_conformance_vectors(&v0));
}

fn out(id: &str, json: String) {
    println!("{id} {json}");
}
