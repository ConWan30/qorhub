//! 44-vector conformance for `qor.mandate.v1` / `qor.taint.v1` /
//! `qor.witness.v1` semantics, driven verbatim from
//! `docs/specs/v2/vectors/witness_mandate_taint.v1.json`.
//!
//! Kinds:
//!   chain    — UCAN attenuation: PASS or MANDATE_VIOLATION_ABORTED
//!   validity — issued/expires window + structural checks
//!   join     — CaMeL lattice join + allowed_readers intersection
//!   sink     — deterministic Datalog sink policy: DENY / ALLOW
//!   rugpull  — MCP tool_def_sha256 pin: PASS or FAIL_MCP_TOOL_RUGPULL
//!   witness  — qor.witness.v1 receipt validation: PASS or ERROR

use qor_verify_core::{parse_strict, Value};
use qor_witnessd::mandate::{
    canonical_sha256_hex, check_attenuation, check_tool_pin, eval_sink, join_taint,
    mandate_valid_at, validate_mandate, validate_receipt, SinkFacts,
};
use serde_json::Value as J;
use std::collections::BTreeSet;

fn vectors() -> J {
    let raw = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/specs/v2/vectors/witness_mandate_taint.v1.json"
    ));
    serde_json::from_str(raw).expect("vector file parses")
}

/// Convert serde_json (test-side) into the kernel `Value` the engine uses.
fn kv(j: &J) -> Value {
    parse_strict(serde_json::to_string(j).unwrap().as_bytes()).expect("vector value parses strict")
}

fn run_chain(v: &J) -> &'static str {
    let p = kv(&v["parent"]);
    let c = kv(&v["child"]);
    let parent = match validate_mandate(&p) {
        Ok(m) => m,
        Err(_) => return "MANDATE_VIOLATION_ABORTED",
    };
    let child = match validate_mandate(&c) {
        Ok(m) => m,
        Err(_) => return "MANDATE_VIOLATION_ABORTED",
    };
    match check_attenuation(&p, &parent, &child) {
        Ok(()) => "PASS",
        Err(_) => "MANDATE_VIOLATION_ABORTED",
    }
}

fn run_validity(v: &J) -> &'static str {
    let m = match validate_mandate(&kv(&v["mandate"])) {
        Ok(m) => m,
        Err(_) => return "MANDATE_VIOLATION_ABORTED",
    };
    let now = v["now"].as_u64().expect("now");
    if mandate_valid_at(&m, now) {
        "PASS"
    } else {
        "MANDATE_VIOLATION_ABORTED"
    }
}

fn run_join(v: &J) -> String {
    let records = match v["records"].as_array() {
        Some(a) => a.iter().map(kv).collect::<Vec<_>>(),
        None => Vec::new(),
    };
    match join_taint(&records) {
        Ok(r) => serde_json::to_string(&serde_json::json!({
            "level": r.level,
            "level_name": r.level_name,
            "allowed_readers": r.allowed_readers.iter().collect::<Vec<_>>(),
        }))
        .unwrap(),
        Err(_) => "\"TAINT_ERROR\"".to_string(),
    }
}

fn run_sink(v: &J) -> &'static str {
    let rules: Vec<String> = v["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect();
    let f = &v["facts"];
    let readers: Vec<String> = f["allowed_readers"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let facts = SinkFacts {
        mandate_valid: f["mandate_valid"].as_bool().unwrap_or(false),
        within_budget: f["within_budget"].as_bool().unwrap_or(false),
        allowed_readers: &readers,
        target_host: f["target_host"].as_str().unwrap_or(""),
        sink: f["sink"].as_str().unwrap_or(""),
        taint_level_name: f["taint_level_name"].as_str().unwrap_or(""),
    };
    match eval_sink(&rules, &facts) {
        Ok(true) => "ALLOW",
        Ok(false) | Err(_) => "DENY",
    }
}

fn run_rugpull(v: &J) -> &'static str {
    let pinned = v["pinned"]["tool_def_sha256"].as_str().unwrap();
    let entry = kv(&v["entry"]);
    if check_tool_pin(pinned, &entry) {
        "PASS"
    } else {
        "FAIL_MCP_TOOL_RUGPULL"
    }
}

fn run_witness(v: &J) -> &'static str {
    match validate_receipt(&kv(&v["receipt"])) {
        Ok(()) => "PASS",
        Err(_) => "ERROR",
    }
}

#[test]
fn all_44_witness_mandate_taint_vectors() {
    let doc = vectors();
    let mut ran = 0usize;
    for v in doc["vectors"].as_array().unwrap() {
        let kind = v["kind"].as_str().unwrap();
        let name = v["name"].as_str().unwrap();
        let expect = &v["expect"];
        match kind {
            "chain" | "validity" => {
                let exp = expect.as_str().unwrap();
                let got = match kind {
                    "chain" => run_chain(v),
                    _ => run_validity(v),
                };
                assert_eq!(got, exp, "{name}");
            }
            "join" => {
                let got = run_join(v);
                let exp = serde_json::to_string(expect).unwrap();
                assert_eq!(got, exp, "{name}");
            }
            "sink" | "rugpull" | "witness" => {
                let exp = expect.as_str().unwrap();
                let got = match kind {
                    "sink" => run_sink(v),
                    "rugpull" => run_rugpull(v),
                    _ => run_witness(v),
                };
                assert_eq!(got, exp, "{name}");
            }
            other => panic!("unknown vector kind {other}"),
        }
        ran += 1;
    }
    assert_eq!(ran, doc["count"].as_u64().unwrap() as usize);
    assert_eq!(ran, 44);
}

// ---------------------------------------------------------------------------
// Targeted privilege-escalation mutation checks (beyond the corpus).
// ---------------------------------------------------------------------------

#[test]
fn attenuation_catches_capability_widening() {
    let doc = vectors();
    let base = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "child_attenuated_ok")
        .unwrap();
    let parent = kv(&base["parent"]);

    // Widen fs_write_globs by one entry — must abort.
    let mut child = base["child"].clone();
    child["capabilities"]["fs_write_globs"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("secrets/**"));
    let p = validate_mandate(&parent).unwrap();
    let c = validate_mandate(&kv(&child)).unwrap();
    assert!(check_attenuation(&parent, &p, &c).is_err());

    // Shrink deny list — must abort.
    let mut child = base["child"].clone();
    child["capabilities"]["fs_deny_globs"]
        .as_array_mut()
        .unwrap()
        .pop();
    let c = validate_mandate(&kv(&child)).unwrap();
    assert!(check_attenuation(&parent, &p, &c).is_err());
}

#[test]
fn parent_hash_pin_is_canonical_sha256() {
    // Independently computed earlier: sha256(JCS-v2(parent)) for
    // child_attenuated_ok equals the recorded pin.
    let doc = vectors();
    let base = &doc["vectors"].as_array().unwrap()[0];
    let h = canonical_sha256_hex(&kv(&base["parent"]));
    assert_eq!(
        h,
        "04133d8173e886c6f2f27a15ae1e4d38ddc6aa96571132dd2fe1975b4998b39c"
    );
}

#[test]
fn join_readers_order_is_deterministic() {
    let a: BTreeSet<String> = ["alice", "bob"].iter().map(|s| s.to_string()).collect();
    let b: BTreeSet<String> = ["bob", "alice", "carol"].iter().map(|s| s.to_string()).collect();
    assert_eq!(
        a.intersection(&b).cloned().collect::<Vec<_>>(),
        vec!["alice".to_string(), "bob".to_string()]
    );
}
