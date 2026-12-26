//! Wave W4 (`T-0299`) MCP high-water semantic taint -> witnessed write-set binding tests.

use qor_mcp_proxy::taint::{stamp_response, HighWaterTaintTracker, TaintTier};
use qor_verify_core::Value;
use qor_witnessd::tree_hash::snapshot_workspace;
use std::collections::BTreeSet;
use std::fs;

const TOOL_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn w4_mcp_high_water_tracker_is_monotonic_and_binds_pre_post_writes() {
    let dir = std::env::temp_dir().join(format!("qor-w4-mcp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("mkdir");
    fs::write(dir.join("src/clean.rs"), b"pub fn clean() {}
").expect("write clean");

    let pre = snapshot_workspace(&dir).expect("pre snapshot");

    let mut tracker = HighWaterTaintTracker::new();
    assert_eq!(tracker.tier(), TaintTier::TrustedOperator);

    let mut readers = BTreeSet::new();
    readers.insert("did:qor:seat-a".to_string());

    // Observe an UNTRUSTED_EXTERNAL MCP response.
    let untrusted = stamp_response(
        TaintTier::UntrustedExternal,
        &readers,
        TOOL_SHA,
        &Value::String("external web payload".into()),
    );
    assert_eq!(
        tracker.observe_record(&untrusted).expect("observe untrusted"),
        TaintTier::UntrustedExternal
    );

    // Subsequent clean TRUSTED_OPERATOR response MUST NOT lower high-water tier.
    let clean = stamp_response(
        TaintTier::TrustedOperator,
        &readers,
        TOOL_SHA,
        &Value::String("operator note".into()),
    );
    assert_eq!(
        tracker.observe_record(&clean).expect("observe clean"),
        TaintTier::UntrustedExternal
    );

    // Write a derived file after tainting the session.
    fs::write(dir.join("src/derived.rs"), b"pub fn derived() {}
").expect("write derived");
    let post = snapshot_workspace(&dir).expect("post snapshot");

    let (products_root, records) = tracker
        .bind_pre_post_diff(&dir, &pre, &post)
        .expect("bind pre/post diff");
    assert_eq!(products_root.len(), 64);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].path, "src/derived.rs");
    assert_eq!(records[0].taint_tier, "UNTRUSTED_EXTERNAL");
    assert_eq!(records[0].products_root, products_root);
    assert_eq!(records[0].blob_sha256.len(), 64);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn w4_mcp_tracker_rejects_malformed_taint_record() {
    let mut tracker = HighWaterTaintTracker::new();
    let bad = Value::Object(vec![("schema".into(), Value::String("wrong".into()))]);
    assert!(tracker.observe_record(&bad).is_err());
    assert_eq!(tracker.tier(), TaintTier::TrustedOperator);
}
