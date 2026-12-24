//! `qor.x402.v2` spend-gating tests: all 10 T-0272 `x402` corpus
//! vectors plus ledger atomicity (reserve/commit/rollback), cumulative
//! session-ceiling exhaustion, nonce replay, binding mismatches, and
//! the `qor-mcp-proxy` `SpendGate` seam — fully offline, zero spend.

use qor_anchor::x402_v2::*;
use qor_verify_core::{parse_strict, Value};

const CORPUS: &[u8] = include_bytes!("../../../docs/specs/v2/vectors/anchor_v2_vectors.json");

fn corpus() -> Value {
    // Committed corpus is LF-only; drop bare CRs so `include_bytes!`
    // sees the committed form under `core.autocrlf` checkouts.
    let raw: Vec<u8> = CORPUS.iter().copied().filter(|b| *b != b'\r').collect();
    parse_strict(&raw).expect("corpus parses under strict JCS")
}

fn strings(doc: &Value, key: &str) -> Vec<String> {
    doc.get(key)
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn atomic_str(doc: &Value, key: &str) -> u64 {
    doc.get(key)
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u64>().ok())
        .expect("corpus session_spent_atomic is canonical")
}

/// All 10 T-0272 `x402` corpus vectors through the real gate path —
/// `X402SpendLedger::evaluate`, which folds committed spend and the
/// nonce sets into the normative checker.
#[test]
fn x402_corpus_vectors() {
    let corpus = corpus();
    let vectors = corpus.get("vectors").and_then(|v| v.as_array()).unwrap();
    let mut ran = 0usize;
    for v in vectors {
        if v.get("kind").and_then(|k| k.as_str()) != Some("x402") {
            continue;
        }
        ran += 1;
        let name = v.get("name").and_then(|n| n.as_str()).unwrap();
        let payment = parse_x402_payment(v.get("payment").unwrap());
        let mandate = parse_x402_mandate(v.get("mandate").unwrap());
        let spent = atomic_str(v, "session_spent_atomic");
        let ledger =
            X402SpendLedger::seeded(spent, strings(v, "seen_nonces"));
        let expect = v.get("expect").and_then(|e| e.as_str()).unwrap();
        let ok = payment.is_ok()
            && mandate.is_ok()
            && payment
                .as_ref()
                .map(|p| ledger.evaluate(p, mandate.as_ref().unwrap()).is_ok())
                .unwrap_or(false);
        assert_eq!(ok, expect == "PASS", "vector {name}");
    }
    assert_eq!(ran, 10, "all ten x402 vectors ran");
}

fn ok_payment(nonce: &str, amount: u64) -> X402Payment {
    X402Payment {
        schema: X402_SCHEMA.to_string(),
        x402_version: X402_VERSION,
        resource_url: "https://api.example.com/v1/search".to_string(),
        mandate_sha256: "0".repeat(64),
        accepts: X402Accepts {
            scheme: X402_SCHEME_EXACT.to_string(),
            network: "eip155:4691".to_string(),
            asset: "iotex-usdc".to_string(),
            currency: "USDC".to_string(),
            amount_atomic: amount,
            pay_to: "0x".to_string() + &"43".repeat(20),
            max_timeout_seconds: 60,
        },
        idempotency_nonce: nonce.to_string(),
        tool_name: "paid_search".to_string(),
    }
}

fn mandate() -> X402Mandate {
    X402Mandate {
        network: "eip155:4691".to_string(),
        asset: "iotex-usdc".to_string(),
        resource_url: Some("https://api.example.com/v1/search".to_string()),
        max_per_call_atomic: 1000,
        max_session_atomic: 10_000,
    }
}

#[test]
fn reserve_commit_rollback_is_atomic() {
    let m = X402Mandate { max_per_call_atomic: 10_000, ..mandate() };
    let mut ledger = X402SpendLedger::new();

    // Reserve holds budget against the ceiling: two reservations of
    // 6000 each cannot coexist under a 10000 session limit.
    let r1 = ledger.reserve(&ok_payment("n1", 6000), &m).unwrap();
    assert!(ledger.reserve(&ok_payment("n2", 6000), &m).is_err(),
        "held reservation must count toward the session ceiling");
    // The pending nonce is replay-locked while merely held.
    assert!(ledger.reserve(&ok_payment("n1", 1), &m).is_err(),
        "pending nonce replay must fail closed");
    // Rollback releases the hold with zero budget effect.
    ledger.rollback(&r1).unwrap();
    assert_eq!(ledger.committed_atomic(), 0);
    let r2 = ledger.reserve(&ok_payment("n2", 6000), &m).unwrap();
    // Commit settles spend and records the nonce permanently.
    ledger.commit(&r2).unwrap();
    assert_eq!(ledger.committed_atomic(), 6000);
    assert!(ledger.reserve(&ok_payment("n2", 1), &m).is_err(),
        "committed nonce replay must fail closed");
    // Unknown reservations cannot forge budget.
    let ghost = X402Reservation { nonce: "nX".to_string(), amount_atomic: 1 };
    assert!(ledger.commit(&ghost).is_err());
    assert!(ledger.rollback(&ghost).is_err());
}

#[test]
fn cumulative_session_ceiling_exhaustion() {
    let m = mandate();
    let mut ledger = X402SpendLedger::new();
    for i in 0..10u64 {
        let r = ledger
            .reserve(&ok_payment(&format!("n{i}"), 1000), &m)
            .unwrap();
        ledger.commit(&r).unwrap();
    }
    assert_eq!(ledger.committed_atomic(), 10_000);
    // The next call — even a tiny one — exceeds the session ceiling.
    assert!(ledger.reserve(&ok_payment("n11", 1), &m).is_err());
    assert_eq!(ledger.committed_atomic(), 10_000,
        "denied call must not consume budget");
}

#[test]
fn binding_and_amount_adversaries() {
    let m = mandate();
    let ledger = X402SpendLedger::new();
    // Network mismatch.
    let mut p = ok_payment("n", 1);
    p.accepts.network = "eip155:1".to_string();
    assert!(ledger.evaluate(&p, &m).is_err());
    // Asset mismatch.
    let mut p = ok_payment("n", 1);
    p.accepts.asset = "base-usdc".to_string();
    assert!(ledger.evaluate(&p, &m).is_err());
    // Resource mismatch (cross-merchant quote replay).
    let mut p = ok_payment("n", 1);
    p.resource_url = "https://evil.example.com/v1/search".to_string();
    assert!(ledger.evaluate(&p, &m).is_err());
    // Wrong schema / version / scheme all fail closed.
    let mut p = ok_payment("n", 1);
    p.schema = "qor.x402.v1".to_string();
    assert!(ledger.evaluate(&p, &m).is_err());
    let mut p = ok_payment("n", 1);
    p.x402_version = 3;
    assert!(ledger.evaluate(&p, &m).is_err());
    let mut p = ok_payment("n", 1);
    p.accepts.scheme = "escrow".to_string();
    assert!(ledger.evaluate(&p, &m).is_err());
    // Empty nonce fails closed.
    let mut p = ok_payment("n", 1);
    p.idempotency_nonce = String::new();
    assert!(ledger.evaluate(&p, &m).is_err());
}

// --- qor-mcp-proxy SpendGate seam -------------------------------------

use qor_mcp_proxy::proxy::{MandateSpendGate, SpendGate};

fn payment_value(amount: &str, nonce: &str) -> Value {
    parse_strict(
        format!(
            r#"{{"schema":"qor.x402.v2","x402_version":2,"resource_url":"https://api.example.com/v1/search","mandate_sha256":"{}","accepts":{{"scheme":"exact","network":"eip155:4691","asset":"iotex-usdc","currency":"USDC","amount_atomic":"{amount}","pay_to":"0x{}","max_timeout_seconds":60}},"idempotency_nonce":"{nonce}","tool_name":"paid_search"}}"#,
            "0".repeat(64),
            "43".repeat(20)
        )
        .as_bytes(),
    )
    .unwrap()
}

#[test]
fn mandate_spend_gate_fails_closed() {
    let mut gate = MandateSpendGate::new(1000, 10_000);

    // Per-call ceiling.
    assert!(!gate.check_payment(&payment_value("1001", "a")).unwrap());
    assert_eq!(gate.committed_atomic(), 0, "denied call leaked budget");
    // Honest call commits.
    assert!(gate.check_payment(&payment_value("1000", "b")).unwrap());
    assert_eq!(gate.committed_atomic(), 1000);
    // Nonce replay fails closed without consuming budget.
    assert!(!gate.check_payment(&payment_value("1", "b")).unwrap());
    assert_eq!(gate.committed_atomic(), 1000);
    // Non-canonical and missing fields are malformed, never denied-allow.
    assert!(gate.check_payment(&payment_value("0100", "c")).is_err());
    assert!(gate.check_payment(&payment_value("1", "")).is_err());
    assert!(gate
        .check_payment(&parse_strict(b"{\"accepts\":{}}").unwrap())
        .is_err());
    assert_eq!(gate.committed_atomic(), 1000);
    // Session ceiling across calls.
    for i in 0..9 {
        assert!(gate
            .check_payment(&payment_value("1000", &format!("s{i}")))
            .unwrap());
    }
    assert!(!gate.check_payment(&payment_value("1", "last")).unwrap());
    assert_eq!(gate.committed_atomic(), 10_000);
}

#[test]
fn proxy_paid_tool_call_seam() {
    use qor_mcp_proxy::proxy::{McpProxy, ProxyConfig};

    let mut proxy = McpProxy::new(ProxyConfig {
        server_resource_uri: "mcp://paid.example.com".to_string(),
        issuers: Vec::new(),
        bound_port: 8777,
    });
    // Pin a tools/list carrying `paid_search`.
    let tools_list = parse_strict(
        br#"{"tools":[{"name":"paid_search","description":"Paid search tool","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}"#,
    )
    .unwrap();
    proxy.pin_or_verify_tools(&tools_list).unwrap();
    let sha = proxy.pinned().unwrap().pinned_sha("paid_search").unwrap();
    let mandate_pin = format!("mcp://paid.example.com|paid_search|{sha}");
    let pins = vec![mandate_pin];

    let mut gate = MandateSpendGate::new(1000, 10_000);
    // Allowed payment reaches tool-call admission.
    assert!(proxy
        .check_paid_tool_call(
            "paid_search",
            &pins,
            &payment_value("500", "p1"),
            &mut gate,
        )
        .unwrap());
    // Over-ceiling payment is denied before execution.
    assert!(proxy
        .check_paid_tool_call(
            "paid_search",
            &pins,
            &payment_value("2000", "p2"),
            &mut gate,
        )
        .is_err());
    // Denied spend does not consume budget — a same-payment retry of
    // a *new* nonce still fails, but the original nonce is now committed.
    assert!(proxy
        .check_paid_tool_call(
            "paid_search",
            &pins,
            &payment_value("1", "p1"),
            &mut gate,
        )
        .is_err());
    // A mandate-unpinned tool fails the pin check before the gate is
    // even consulted.
    assert!(proxy
        .check_paid_tool_call(
            "unpinned_tool",
            &pins,
            &payment_value("1", "p3"),
            &mut gate,
        )
        .is_err());
    assert_eq!(gate.committed_atomic(), 500);
}
