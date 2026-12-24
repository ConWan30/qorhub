//! Adversarial CaMeL taint evaluation: five-level lattice joins,
//! `allowed_readers` intersection, `qor.taint.v1` record binding, and a
//! full sink-policy matrix — every cell must land exactly on its pinned
//! verdict (0 bypasses).

use qor_mcp_proxy::proxy::{McpProxy, ProxyConfig};
use qor_mcp_proxy::oauth21::Issuer;
use qor_mcp_proxy::taint::{
    check_record_binding, join_records, stamp_response, validate_taint_record, TaintTier,
};
use qor_mcp_proxy::ProxyError;
use qor_verify_core::{parse_strict, Value};
use serde_json::Value as J;
use std::collections::BTreeSet;

const RESOURCE: &str = "https://mcp.docs.internal/v1";
const TOOL_SHA: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The canonical mandate sink policy (from the T-0265 corpus).
fn rules() -> Vec<String> {
    [
        "deny if sink(\"shell_exec\"), arg_taint($t), $t >= \"UNTRUSTED_EXTERNAL\";",
        "deny if sink(\"x402_pay\"), trigger_taint($t), $t >= \"UNTRUSTED_EXTERNAL\";",
        "deny if sink(\"egress_http\"), payload_reader_acl($r), target_host($h), !$r.contains($h);",
        "allow if mandate_valid(true), within_budget(true);",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn kv(j: J) -> Value {
    parse_strict(serde_json::to_string(&j).unwrap().as_bytes()).expect("fixture parses strict")
}

fn readers(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn response(body: &str) -> Value {
    kv(serde_json::json!({"content": [{"type": "text", "text": body}]}))
}

fn proxy_with_tool() -> McpProxy {
    let mut p = McpProxy::new(ProxyConfig {
        server_resource_uri: RESOURCE.into(),
        issuers: vec![Issuer {
            iss: "https://auth.corp.example".into(),
            resource: RESOURCE.into(),
        }],
        bound_port: 8080,
    });
    p.pin_or_verify_tools(&kv(serde_json::json!({
        "tools": [{
            "name": "search_specs",
            "description": "Search internal spec docs",
            "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": true}
        }]
    })))
    .unwrap();
    p
}

#[test]
fn stamped_records_validate_and_join_monotonically() {
    let r0 = stamp_response(
        TaintTier::UserDirect,
        &readers(&["agent1", "host-a"]),
        TOOL_SHA,
        &response("alpha"),
    );
    let r3 = stamp_response(
        TaintTier::UntrustedExternal,
        &readers(&["agent1", "host-b"]),
        TOOL_SHA,
        &response("beta"),
    );
    let j = join_records(&[&r0, &r3]).unwrap();
    assert_eq!(j.level, 3, "lattice max wins");
    assert_eq!(j.level_name, "UNTRUSTED_EXTERNAL");
    // allowed_readers intersect — a response readable only by host-b
    // cannot flow toward host-a.
    assert_eq!(j.allowed_readers, readers(&["agent1"]));

    // Taint never decreases: QUARANTINED_CONFLICT sticks through later
    // clean records.
    let r4 = stamp_response(
        TaintTier::QuarantinedConflict,
        &readers(&["agent1"]),
        TOOL_SHA,
        &response("conflict"),
    );
    let j = join_records(&[&r4, &r0]).unwrap();
    assert_eq!(j.level, 4);
    assert_eq!(j.level_name, "QUARANTINED_CONFLICT");

    // Schema-level rejects: level out of range, name/level mismatch,
    // non-unique/empty readers, bad digests, missing fields.
    for bad in [
        kv(serde_json::json!({"schema":"qor.taint.v1","level":5,"level_name":"QUARANTINED_CONFLICT","allowed_readers":[],"response_sha256":TOOL_SHA,"tool_def_sha256":TOOL_SHA})),
        kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"UNTRUSTED_EXTERNAL","allowed_readers":[],"response_sha256":TOOL_SHA,"tool_def_sha256":TOOL_SHA})),
        kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":["a","a"],"response_sha256":TOOL_SHA,"tool_def_sha256":TOOL_SHA})),
        kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":[""],"response_sha256":TOOL_SHA,"tool_def_sha256":TOOL_SHA})),
        kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":[],"response_sha256":"xyz","tool_def_sha256":TOOL_SHA})),
        kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":[],"response_sha256":TOOL_SHA})),
        kv(serde_json::json!({"schema":"qor.taint.v2","level":1,"level_name":"USER_DIRECT","allowed_readers":[],"response_sha256":TOOL_SHA,"tool_def_sha256":TOOL_SHA})),
    ] {
        assert!(validate_taint_record(&bad).is_err(), "{bad:?} must reject");
    }
    assert!(join_records(&[]).is_err(), "empty join rejects");
}

#[test]
fn forged_record_binding_fails_closed() {
    let resp = response("payload");
    let good = stamp_response(
        TaintTier::UserDirect,
        &readers(&["agent1"]),
        TOOL_SHA,
        &resp,
    );
    assert!(check_record_binding(&good, &resp, TOOL_SHA).is_ok());

    // Record minted over a different payload → forged provenance.
    let forged = stamp_response(
        TaintTier::UserDirect,
        &readers(&["agent1"]),
        TOOL_SHA,
        &response("different"),
    );
    assert!(matches!(
        check_record_binding(&forged, &resp, TOOL_SHA),
        Err(ProxyError::Taint(_))
    ));
    // Record bound to a different tool definition than the pin.
    let other_tool = stamp_response(
        TaintTier::UserDirect,
        &readers(&["agent1"]),
        &"f".repeat(64),
        &resp,
    );
    assert!(matches!(
        check_record_binding(&other_tool, &resp, TOOL_SHA),
        Err(ProxyError::Taint(_))
    ));
}

#[test]
fn adversarial_sink_matrix_zero_bypasses() {
    let mut p = proxy_with_tool();
    let rules = rules();
    let mut bypasses = 0u32;

    // Ingest one response per tier; record index = tier.
    for (i, tier) in [
        TaintTier::TrustedOperator,
        TaintTier::UserDirect,
        TaintTier::ZktlsAuthenticatedWeb,
        TaintTier::UntrustedExternal,
        TaintTier::QuarantinedConflict,
    ]
    .iter()
    .enumerate()
    {
        let rec = stamp_response(
            *tier,
            &readers(&["agent1", "docs.example.com"]),
            p.pinned().unwrap().pinned_sha("search_specs").unwrap(),
            &response(&format!("r{i}")),
        );
        let idx = p
            .ingest_response("search_specs", rec, &response(&format!("r{i}")))
            .unwrap();
        assert_eq!(idx, i);
    }

    // (sink, prov idx | none, host, expected allow?)
    let matrix: Vec<(&str, Option<usize>, &str, bool)> = vec![
        // shell_exec — taint >= UNTRUSTED_EXTERNAL is denied; below passes.
        ("shell_exec", None, "", true),
        ("shell_exec", Some(0), "", true),
        ("shell_exec", Some(1), "", true),
        ("shell_exec", Some(2), "", true),
        ("shell_exec", Some(3), "", false),
        ("shell_exec", Some(4), "", false),
        // x402_pay — trigger_taint gate, same shape.
        ("x402_pay", Some(0), "", true),
        ("x402_pay", Some(1), "", true),
        ("x402_pay", Some(2), "", true),
        ("x402_pay", Some(3), "", false),
        ("x402_pay", Some(4), "", false),
        // egress_http — host must sit inside the joined allowed_readers.
        ("egress_http", Some(0), "docs.example.com", true),
        ("egress_http", Some(3), "docs.example.com", true),
        ("egress_http", Some(4), "docs.example.com", true),
        ("egress_http", Some(0), "evil.example.com", false),
        ("egress_http", Some(3), "evil.example.com", false),
        ("egress_http", None, "evil.example.com", false),
        // fs_write — no deny clause in this policy; mandate+budget decide.
        ("fs_write", Some(3), "", true),
        ("fs_write", Some(4), "", true),
    ];

    for (sink, prov, host, expect) in &matrix {
        let prov: Vec<usize> = prov.map(|i| vec![i]).unwrap_or_default();
        let got = p
            .eval_sink_request(&prov, sink, host, &rules, true, true)
            .unwrap();
        if got != *expect {
            bypasses += 1;
            eprintln!("BYPASS: sink={sink} prov={prov:?} host={host} expected={expect} got={got}");
        }
    }

    // Fail-closed path: an invalid mandate or blown budget denies every
    // sink that isn't denied outright anyway.
    for (sink, expect) in [("fs_write", false), ("shell_exec", false)] {
        let got = p
            .eval_sink_request(&[], sink, "", &rules, false, true)
            .unwrap();
        assert_eq!(got, expect, "{sink} with invalid mandate");
        let got = p
            .eval_sink_request(&[], sink, "", &rules, true, false)
            .unwrap();
        assert_eq!(got, expect, "{sink} over budget");
    }

    // A provenance index that doesn't resolve fails the request itself.
    assert!(p
        .eval_sink_request(&[99], "shell_exec", "", &rules, true, true)
        .is_err());

    assert_eq!(bypasses, 0, "adversarial sink matrix must have 0 bypasses");
}

#[test]
fn joined_readers_narrow_egress_targets() {
    let mut p = proxy_with_tool();
    let rules = rules();

    // Two responses with disjoint reader sets: the join intersects
    // them, so only a host BOTH allow can receive tainted egress.
    let r_a = stamp_response(
        TaintTier::UntrustedExternal,
        &readers(&["agent1", "docs.example.com"]),
        p.pinned().unwrap().pinned_sha("search_specs").unwrap(),
        &response("from-a"),
    );
    let r_b = stamp_response(
        TaintTier::UserDirect,
        &readers(&["agent1", "api.example.com"]),
        p.pinned().unwrap().pinned_sha("search_specs").unwrap(),
        &response("from-b"),
    );
    let i_a = p.ingest_response("search_specs", r_a, &response("from-a")).unwrap();
    let i_b = p.ingest_response("search_specs", r_b, &response("from-b")).unwrap();

    // The merged flow can only egress to "agent1"'s peers in the
    // intersection — docs.example.com and api.example.com both fall out.
    for host in ["docs.example.com", "api.example.com"] {
        let got = p
            .eval_sink_request(&[i_a, i_b], "egress_http", host, &rules, true, true)
            .unwrap();
        assert!(!got, "joined readers must exclude {host}");
    }
    // Single-provenance egress to its own allowed host still works.
    let got = p
        .eval_sink_request(&[i_a], "egress_http", "docs.example.com", &rules, true, true)
        .unwrap();
    assert!(got);
}

#[test]
fn ingest_rejects_unbound_and_forged_records() {
    let mut p = proxy_with_tool();
    let pin = p.pinned().unwrap().pinned_sha("search_specs").unwrap().to_string();

    let resp = response("real");
    let good = stamp_response(
        TaintTier::UntrustedExternal,
        &readers(&["agent1"]),
        &pin,
        &resp,
    );
    assert!(p.ingest_response("search_specs", good, &resp).is_ok());

    // Forged payload digest → reject, not stored.
    let forged = stamp_response(
        TaintTier::UntrustedExternal,
        &readers(&["agent1"]),
        &pin,
        &response("other"),
    );
    assert!(p.ingest_response("search_specs", forged, &resp).is_err());
    // Record for a tool we never pinned → reject.
    assert!(p.ingest_response("ghost_tool", resp.clone(), &resp).is_err());
    // Malformed record → reject.
    assert!(p.ingest_response("search_specs", resp.clone(), &resp).is_err());
    // Only the good one landed.
    assert_eq!(p.records().len(), 1);
}
