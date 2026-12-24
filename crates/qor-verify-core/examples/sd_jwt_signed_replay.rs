//! Emit deterministic signed-replay SD-JWT fixtures from the frozen corpus
//! (`docs/specs/v2/vectors/sd_jwt_v1_vectors.json`) for non-Rust parity
//! adapters (executed wasm32, PyO3, C99, RV64IM).
//!
//! Usage:
//!   cargo run --locked -p qor-verify-core --example sd_jwt_signed_replay -- --out <path>

#[path = "../tests/common/sd_jwt_replay.rs"]
mod sd_jwt_replay;

use qor_verify_core::jcs::{canonicalize, Value};

const SD_JWT_CORPUS: &str =
    include_str!("../../../docs/specs/v2/vectors/sd_jwt_v1_vectors.json");

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out_path = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| w[1].clone());

    let (_hpk, cases) = sd_jwt_replay::build_signed_replay_cases(SD_JWT_CORPUS);
    let rows: Vec<Value> = cases
        .into_iter()
        .map(|c| {
            Value::Object(vec![
                ("issuer_alg_id".into(), Value::Int(i64::from(c.issuer_alg.id()))),
                (
                    "issuer_pk_hex".into(),
                    Value::String(sd_jwt_replay::hex_encode(&c.issuer_pk)),
                ),
                ("kb_json".into(), Value::String(c.kb_json)),
                ("name".into(), Value::String(c.name)),
                ("presentation".into(), Value::String(c.presentation)),
            ])
        })
        .collect();
    let doc = Value::Object(vec![
        ("schema".into(), Value::String("qor.phase4_parity.sdjwt_signed_replay.v1".into())),
        ("vectors".into(), Value::Array(rows)),
    ]);
    let json = String::from_utf8(canonicalize(&doc)).expect("utf8 json");
    if let Some(path) = out_path {
        if let Some(parent) = std::path::Path::new(&path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).expect("create parent dir");
            }
        }
        std::fs::write(&path, format!("{json}\n")).expect("write signed replay json");
    } else {
        println!("{json}");
    }
}
