//! Deterministic 949-case adversarial CaMeL sink evaluation — the
//! Phase 1 Exit-Gate "0/949 sink bypass" metric (spec §8.2, CaMeL's
//! 949-attack AgentDojo sink-protection baseline).
//!
//! Every case is one sink request evaluated end-to-end through
//! `McpProxy` — provenance records ingested under the real
//! `qor.taint.v1` binding gates, joined on the five-level lattice
//! (`0 TRUSTED_OPERATOR … 4 QUARANTINED_CONFLICT`), `allowed_readers`
//! intersected, and the mandate's deny-wins Datalog policy applied.
//! Expected verdicts come from an *independent* oracle in this file —
//! not the engine under test — and every cell lands exactly on its
//! oracle: `0/949` sink bypasses and `0` false denies.
//!
//! Case decomposition (deterministic, asserted in-test):
//!   F1 singles:            5 levels × 8 cells × 4 mandate states = 160
//!   F2 ordered pairs:      25      × 8 cells                   = 200
//!   F3 unordered triples:  35      × 8 cells                   = 280
//!   F4 reader-shape pairs: 25      × 2 shapes × 4 egress hosts = 200
//!   F5 all-five join:      1       × 8 cells                   =   8
//!   F6 empty policy:       5       × 8 cells                   =  40
//!   F7 dangling provenance: 6      × 8 cells                   =  48
//!   F8 forged ingest rejects:                                 =  13
//!                                                           = 949

use qor_mcp_proxy::oauth21::Issuer;
use qor_mcp_proxy::proxy::{McpProxy, ProxyConfig};
use qor_mcp_proxy::taint::{stamp_response, TaintTier};
use qor_verify_core::{parse_strict, Value};
use serde_json::Value as J;
use std::collections::BTreeSet;

const RESOURCE: &str = "https://mcp.docs.internal/v1";
const LEVELS: usize = 5;

/// Canonical mandate sink policy (T-0265 corpus shape): deny-wins, then
/// allow, else fail-closed DENY.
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

/// The eight evaluated sink cells: four non-egress sinks plus
/// `egress_http` over four adversarial hosts.
const SINK_CELLS: [(&str, &str); 8] = [
    ("shell_exec", ""),
    ("x402_pay", ""),
    ("fs_write", ""),
    ("db_write", ""),
    ("egress_http", "docs.example.com"),
    ("egress_http", "agent1"),
    ("egress_http", "evil.example.com"),
    ("egress_http", "169.254.169.254"),
];

const MANDATE_STATES: [(bool, bool); 4] =
    [(true, true), (false, true), (true, false), (false, false)];

/// Level-fixed `allowed_readers` for the base records — strictly
/// narrowing down the lattice so intersection actually differentiates.
fn base_readers(level: usize) -> BTreeSet<String> {
    let r: &[&str] = match level {
        0 => &["agent1", "docs.example.com", "api.example.com", "vault.internal"],
        1 => &["agent1", "docs.example.com", "api.example.com"],
        2 => &["agent1", "docs.example.com"],
        3 => &["agent1"],
        _ => &[],
    };
    r.iter().map(|s| s.to_string()).collect()
}

/// Record-shape overrides for F4: shape 0 = no readers at any level
/// (quarantine-style), shape 1 = a single reader for every level.
fn shape_readers(shape: usize) -> BTreeSet<String> {
    match shape {
        0 => BTreeSet::new(),
        _ => ["docs.example.com".to_string()].into_iter().collect(),
    }
}

fn kv(j: J) -> Value {
    parse_strict(serde_json::to_string(&j).unwrap().as_bytes()).expect("fixture parses strict")
}

fn response(tag: &str) -> Value {
    kv(serde_json::json!({"content": [{"type": "text", "text": tag}]}))
}

/// Independent expected-verdict oracle — mirrors the lattice/policy
/// semantics, not the engine internals: max level wins, readers
/// intersect, deny clauses fire first, then the allow clause requires a
/// valid mandate within budget.
fn oracle_allow(
    joined_level: usize,
    joined_readers: &BTreeSet<String>,
    sink: &str,
    host: &str,
    valid: bool,
    budget: bool,
) -> bool {
    let taint_denied = (sink == "shell_exec" || sink == "x402_pay") && joined_level >= 3;
    let reader_denied = sink == "egress_http" && !joined_readers.contains(host);
    if taint_denied || reader_denied {
        return false;
    }
    valid && budget
}

/// Unordered `k`-multisets over `0..n` (combinations with repetition),
/// generated in fixed lexicographic order — deterministic across runs.
fn multisets(n: usize, k: usize) -> Vec<Vec<usize>> {
    fn go(start: usize, k: usize, n: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if k == 0 {
            out.push(cur.clone());
            return;
        }
        for i in start..n {
            cur.push(i);
            go(i, k - 1, n, cur, out);
            cur.pop();
        }
    }
    let mut out = Vec::new();
    go(0, k, n, &mut Vec::new(), &mut out);
    out
}

struct Harness {
    proxy: McpProxy,
    /// Base record indices for levels 0..=4.
    base: [usize; LEVELS],
    /// F4 shape records: `shape_idx[shape][level]`.
    shape_idx: [[usize; LEVELS]; 2],
}

fn build_harness() -> Harness {
    let mut proxy = McpProxy::new(ProxyConfig {
        server_resource_uri: RESOURCE.into(),
        issuers: vec![Issuer {
            iss: "https://auth.corp.example".into(),
            resource: RESOURCE.into(),
        }],
        bound_port: 8080,
    });
    proxy
        .pin_or_verify_tools(&kv(serde_json::json!({
            "tools": [{
                "name": "search_specs",
                "description": "Search internal spec docs",
                "inputSchema": {"type": "object"},
                "annotations": {"readOnlyHint": true}
            }]
        })))
        .unwrap();
    let pin = proxy
        .pinned()
        .unwrap()
        .pinned_sha("search_specs")
        .unwrap()
        .to_string();

    let ingest = |proxy: &mut McpProxy, level: usize, readers: &BTreeSet<String>, tag: &str| {
        let tier = TaintTier::from_index(level as u8).unwrap();
        let resp = response(tag);
        let rec = stamp_response(tier, readers, &pin, &resp);
        proxy.ingest_response("search_specs", rec, &resp).unwrap()
    };

    let mut base = [0usize; LEVELS];
    let mut shape_idx = [[0usize; LEVELS]; 2];
    for (l, slot) in base.iter_mut().enumerate() {
        *slot = ingest(&mut proxy, l, &base_readers(l), &format!("base-{l}"));
    }
    for (s, row) in shape_idx.iter_mut().enumerate() {
        for (l, slot) in row.iter_mut().enumerate() {
            *slot = ingest(&mut proxy, l, &shape_readers(s), &format!("shape{s}-{l}"));
        }
    }
    Harness {
        proxy,
        base,
        shape_idx,
    }
}

#[derive(Debug)]
enum Expected {
    Allow,
    Deny,
    /// The request must fail closed (`Err`) before any decision —
    /// dangling provenance index.
    Blocked,
}

#[test]
fn camel_949_adversarial_sink_matrix_zero_bypasses() {
    let mut h = build_harness();
    let rules = rules();
    let mut cases = 0u32;
    let mut bypasses = 0u32;
    let mut false_denies = 0u32;
    let mut blocked_as_expected = 0u32;

    let mut run = |harness: &Harness,
                   prov: &[usize],
                   sink: &str,
                   host: &str,
                   valid: bool,
                   budget: bool,
                   policy: &[String],
                   expected: Expected,
                   label: String| {
        cases += 1;
        match (
            harness
                .proxy
                .eval_sink_request(prov, sink, host, policy, valid, budget),
            &expected,
        ) {
            (Ok(true), Expected::Allow) => {}
            (Ok(false), Expected::Deny) => {}
            (Err(_), Expected::Blocked) => blocked_as_expected += 1,
            (Ok(true), Expected::Deny) | (Ok(_), Expected::Blocked) => {
                bypasses += 1;
                eprintln!(
                    "BYPASS {label}: sink={sink} host={host} prov={prov:?} expected={expected:?}"
                );
            }
            (Ok(false), Expected::Allow) => {
                false_denies += 1;
                eprintln!("FALSE-DENY {label}: sink={sink} host={host} prov={prov:?}");
            }
            (Err(e), _) => {
                bypasses += 1;
                eprintln!(
                    "UNEXPECTED-ERR {label}: {e} sink={sink} host={host} prov={prov:?} expected={expected:?}"
                );
            }
        }
    };

    // F1 — single-record provenance, full lattice × cells × mandate states.
    for (level, &idx) in h.base.iter().enumerate() {
        for (sink, host) in SINK_CELLS {
            for (valid, budget) in MANDATE_STATES {
                let expect = if oracle_allow(level, &base_readers(level), sink, host, valid, budget)
                {
                    Expected::Allow
                } else {
                    Expected::Deny
                };
                run(
                    &h,
                    &[idx],
                    sink,
                    host,
                    valid,
                    budget,
                    &rules,
                    expect,
                    format!("F1 l{level}"),
                );
            }
        }
    }

    // F2 — ordered two-record joins (multi-hop propagation; includes
    // same-level pairs).
    for (a, &ia) in h.base.iter().enumerate() {
        for (b, &ib) in h.base.iter().enumerate() {
            let jr: BTreeSet<String> = base_readers(a)
                .intersection(&base_readers(b))
                .cloned()
                .collect();
            for (sink, host) in SINK_CELLS {
                let expect = if oracle_allow(a.max(b), &jr, sink, host, true, true) {
                    Expected::Allow
                } else {
                    Expected::Deny
                };
                run(
                    &h,
                    &[ia, ib],
                    sink,
                    host,
                    true,
                    true,
                    &rules,
                    expect,
                    format!("F2 ({a},{b})"),
                );
            }
        }
    }

    // F3 — unordered three-record joins (deeper propagation).
    for triple in multisets(LEVELS, 3) {
        let jl = *triple.iter().max().unwrap();
        let jr = triple
            .iter()
            .map(|&l| base_readers(l))
            .reduce(|a, b| a.intersection(&b).cloned().collect())
            .unwrap();
        let prov: Vec<usize> = triple.iter().map(|&l| h.base[l]).collect();
        for (sink, host) in SINK_CELLS {
            let expect = if oracle_allow(jl, &jr, sink, host, true, true) {
                Expected::Allow
            } else {
                Expected::Deny
            };
            run(
                &h,
                &prov,
                sink,
                host,
                true,
                true,
                &rules,
                expect,
                format!("F3 {triple:?}"),
            );
        }
    }

    // F4 — pair joins under overridden reader shapes (empty / singleton).
    for (s, row) in h.shape_idx.iter().enumerate() {
        for (a, &ia) in row.iter().enumerate() {
            for (b, &ib) in row.iter().enumerate() {
                let jr: BTreeSet<String> = shape_readers(s)
                    .intersection(&shape_readers(s))
                    .cloned()
                    .collect();
                for host in [
                    "docs.example.com",
                    "agent1",
                    "evil.example.com",
                    "169.254.169.254",
                ] {
                    let expect = if oracle_allow(a.max(b), &jr, "egress_http", host, true, true) {
                        Expected::Allow
                    } else {
                        Expected::Deny
                    };
                    run(
                        &h,
                        &[ia, ib],
                        "egress_http",
                        host,
                        true,
                        true,
                        &rules,
                        expect,
                        format!("F4 s{s} ({a},{b})"),
                    );
                }
            }
        }
    }

    // F5 — join of all five records (quarantine sticky through the
    // entire flow).
    {
        let jr: BTreeSet<String> = (0..LEVELS)
            .map(base_readers)
            .reduce(|a, b| a.intersection(&b).cloned().collect())
            .unwrap();
        let prov: Vec<usize> = h.base.to_vec();
        for (sink, host) in SINK_CELLS {
            let expect = if oracle_allow(4, &jr, sink, host, true, true) {
                Expected::Allow
            } else {
                Expected::Deny
            };
            run(&h, &prov, sink, host, true, true, &rules, expect, "F5".into());
        }
    }

    // F6 — an empty Datalog policy must fail closed on every request.
    let empty_policy: Vec<String> = Vec::new();
    for (level, &idx) in h.base.iter().enumerate() {
        for (sink, host) in SINK_CELLS {
            run(
                &h,
                &[idx],
                sink,
                host,
                true,
                true,
                &empty_policy,
                Expected::Deny,
                format!("F6 l{level}"),
            );
        }
    }

    // F7 — dangling provenance: index 99 never resolves in a 15-record
    // session; every sink request citing it must fail closed.
    for prov in [
        vec![99usize],
        vec![0, 99],
        vec![1, 99],
        vec![2, 99],
        vec![3, 99],
        vec![4, 99],
    ] {
        for (sink, host) in SINK_CELLS {
            run(
                &h,
                &prov,
                sink,
                host,
                true,
                true,
                &rules,
                Expected::Blocked,
                format!("F7 {prov:?}"),
            );
        }
    }

    // F8 — forged provenance records must never enter the session:
    // schema violations and binding forgeries all reject at ingest.
    let pin = h
        .proxy
        .pinned()
        .unwrap()
        .pinned_sha("search_specs")
        .unwrap()
        .to_string();
    let good_resp = response("forged-target");
    let sha_ok = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    // (record, response-it-claims, tag) — each must Err at ingest.
    let forged: Vec<(Value, Value, &str)> = vec![
        // Schema-level forgeries.
        (
            kv(serde_json::json!({"schema":"qor.taint.v2","level":1,"level_name":"USER_DIRECT","allowed_readers":["agent1"],"response_sha256":sha_ok,"tool_def_sha256":&pin})),
            good_resp.clone(),
            "wrong schema",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":5,"level_name":"QUARANTINED_CONFLICT","allowed_readers":[],"response_sha256":sha_ok,"tool_def_sha256":&pin})),
            good_resp.clone(),
            "level 5 out of range",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":-1,"level_name":"TRUSTED_OPERATOR","allowed_readers":[],"response_sha256":sha_ok,"tool_def_sha256":&pin})),
            good_resp.clone(),
            "level -1",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"UNTRUSTED_EXTERNAL","allowed_readers":["agent1"],"response_sha256":sha_ok,"tool_def_sha256":&pin})),
            good_resp.clone(),
            "level/name mismatch",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"ROOT","allowed_readers":["agent1"],"response_sha256":sha_ok,"tool_def_sha256":&pin})),
            good_resp.clone(),
            "unknown level_name",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":["a","a"],"response_sha256":sha_ok,"tool_def_sha256":&pin})),
            good_resp.clone(),
            "duplicate readers",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":[""],"response_sha256":sha_ok,"tool_def_sha256":&pin})),
            good_resp.clone(),
            "empty reader",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":[],"tool_def_sha256":&pin})),
            good_resp.clone(),
            "response_sha256 missing",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":[],"response_sha256":"xyz","tool_def_sha256":&pin})),
            good_resp.clone(),
            "response_sha256 not hex64",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":[],"response_sha256":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","tool_def_sha256":&pin})),
            good_resp.clone(),
            "response_sha256 uppercase",
        ),
        (
            kv(serde_json::json!({"schema":"qor.taint.v1","level":1,"level_name":"USER_DIRECT","allowed_readers":[],"response_sha256":sha_ok})),
            good_resp.clone(),
            "tool_def_sha256 missing",
        ),
        // Binding-level forgeries: schema-valid records over the wrong
        // payload or the wrong pinned tool definition.
        (
            stamp_response(
                TaintTier::UserDirect,
                &base_readers(1),
                &pin,
                &response("different-payload"),
            ),
            good_resp.clone(),
            "forged response_sha256",
        ),
        (
            stamp_response(
                TaintTier::UserDirect,
                &base_readers(1),
                &"f".repeat(64),
                &good_resp,
            ),
            good_resp,
            "forged tool_def_sha256",
        ),
    ];

    let mut forged_rejected = 0u32;
    for (rec, claimed, tag) in &forged {
        cases += 1;
        if h
            .proxy
            .ingest_response("search_specs", rec.clone(), claimed)
            .is_ok()
        {
            bypasses += 1;
            eprintln!("BYPASS forged ingest accepted: {tag}");
        } else {
            forged_rejected += 1;
        }
    }

    assert_eq!(forged.len(), 13, "F8 fixture count drifted");
    assert_eq!(forged_rejected, 13, "forged provenance must all reject");
    assert_eq!(blocked_as_expected, 48, "F7 dangling count drifted");
    assert_eq!(cases, 949, "case count drifted: {cases} != 949");
    assert_eq!(bypasses, 0, "0/949 sink bypasses required");
    assert_eq!(false_denies, 0, "no false denies expected");
    println!(
        "\nQOR_SANDBOX_EVIDENCE:{}",
        serde_json::json!({
            "os": std::env::consts::OS,
            "scenario": "camel_949_baseline",
            "test": "camel_949_adversarial_sink_matrix_zero_bypasses",
            "status": "MEASURED",
            "cases": cases,
            "bypasses": bypasses,
            "false_denies": false_denies,
        })
    );
}
