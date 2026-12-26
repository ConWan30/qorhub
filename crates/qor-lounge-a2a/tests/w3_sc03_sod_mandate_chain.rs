//! W3-SC-03: Offline `sod_gate` replays the entire `parent_mandate_sha256`
//! chain and rejects any PR diff path outside the attenuated mandate chain
//! or touching hard-denied paths (`.github/workflows/**`, `.qorhub/**`, `AGENTS.md`).

use qor_lounge_a2a::{sod_gate, REJECT_MANDATE_CHAIN};
use qor_verify_core::mandate::{replay_mandate_chain_against_paths, MandateError};
use qor_verify_core::{canonicalize, parse_strict, sha256_hex, Value};

const ARTIFACT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn j(s: &str) -> Value {
    parse_strict(s.as_bytes()).unwrap()
}

fn make_mandate_doc(
    id: &str,
    parent_sha: Option<&str>,
    write_globs: &[&str],
    deny_globs: &[&str],
    allow_delete: bool,
    max_hop_depth: u32,
    max_usd_cents: u64,
) -> Value {
    let parent_json = match parent_sha {
        Some(h) => format!("\"{h}\""),
        None => "null".to_string(),
    };
    let wg: Vec<String> = write_globs.iter().map(|g| format!("\"{g}\"")).collect();
    let dg: Vec<String> = deny_globs.iter().map(|g| format!("\"{g}\"")).collect();
    j(&format!(
        r#"{{
  "schema": "qor.mandate.v1",
  "mandate_id": "{id}",
  "issuer_did": "did:qor:owner",
  "audience_agent_did": "did:io:builder01",
  "issued_at_unix_s": "1700000000",
  "expires_at_unix_s": "1700003600",
  "nonce_b64u": "dGVzdC1ub25jZQ",
  "parent_mandate_sha256": {parent_json},
  "capabilities": {{
    "fs_write_globs": [{}],
    "fs_deny_globs": [{}],
    "allow_delete": {allow_delete},
    "max_hop_depth": {max_hop_depth},
    "max_usd_cents": {max_usd_cents}
  }}
}}"#,
        wg.join(","),
        dg.join(",")
    ))
}

fn policy_and_records(leaf_mandate_sha: &str) -> (Value, Vec<Value>) {
    let policy = j(r#"{
  "extension_uri": "https://qorhub.dev/a2a/extensions/qorlounge-governance/v1",
  "high_risk_path_globs": ["**/*.keys", ".github/workflows/**"],
  "required_roles": ["BUILDER", "WITNESS", "REVIEWER"],
  "schema": "qor.sod_policy.v1",
  "seats": [
    {"controller_did": "did:io:builder01", "key_ids": ["key-builder-1"], "role": "BUILDER", "root_controllers": [{"id": "ioid-builder-01", "kind": "ioID"}]},
    {"controller_did": "did:io:witness01", "key_ids": ["key-witness-1"], "role": "WITNESS", "root_controllers": [{"id": "tpm-ek-witness-01", "kind": "TPM_EK"}]},
    {"controller_did": "did:io:reviewer02", "key_ids": ["key-reviewer-1"], "role": "REVIEWER", "root_controllers": [{"id": "keri-kel-rev-01", "kind": "KERI_KEL"}]}
  ],
  "version": "1.0",
  "x402_autonomous_spend_limit": {"asset": "USD", "max_per_call_atomic": "0", "max_session_atomic": "0", "network": "iotex"}
}"#);
    let rec = |role: &str, did: &str, kind: &str, id: &str, mandate: Option<&str>| {
        let m_field = match mandate {
            Some(m) => format!(r#","mandate_sha256":"{m}""#),
            None => String::new(),
        };
        j(&format!(
            r#"{{
  "version": "1.0",
  "role": "{role}",
  "controller_did": "{did}",
  "root_controller": {{"kind": "{kind}", "id": "{id}"}},
  "artifact_sha256": "{ARTIFACT}"{m_field},
  "governance_sig_dsse": "eyJ0eXBlIjoidGVzdCJ9"
}}"#
        ))
    };
    let records = vec![
        rec("BUILDER", "did:io:builder01", "ioID", "ioid-builder-01", Some(leaf_mandate_sha)),
        rec("WITNESS", "did:io:witness01", "TPM_EK", "tpm-ek-witness-01", None),
        rec("REVIEWER", "did:io:reviewer02", "KERI_KEL", "keri-kel-rev-01", None),
    ];
    (policy, records)
}

#[test]
fn w3_sc03_valid_three_hop_mandate_chain_passes_sod_commit() {
    let deny = [".github/workflows/**", ".qorhub/**", "AGENTS.md"];
    let root = make_mandate_doc("m-root", None, &["crates/**"], &deny, false, 3, 0);
    let root_sha = sha256_hex(&canonicalize(&root));
    let mid = make_mandate_doc(
        "m-mid",
        Some(&root_sha),
        &["crates/qor-witnessd/**"],
        &deny,
        false,
        2,
        0,
    );
    let mid_sha = sha256_hex(&canonicalize(&mid));
    let leaf = make_mandate_doc(
        "m-leaf",
        Some(&mid_sha),
        &["crates/qor-witnessd/src/**"],
        &deny,
        false,
        1,
        0,
    );
    let leaf_sha = sha256_hex(&canonicalize(&leaf));

    let chain = [root, mid, leaf];
    let (policy, records) = policy_and_records(&leaf_sha);

    let commit = sod_gate::check_sod_commit_with_mandate_chain(
        &records,
        &policy,
        ARTIFACT,
        &chain,
        &["crates/qor-witnessd/src/linux/sandbox.rs"],
    )
    .expect("valid 3-hop attenuated chain covering PR diff must pass");
    assert_eq!(commit.artifact_sha256, ARTIFACT);
}

#[test]
fn w3_sc03_rejects_diff_path_outside_attenuated_leaf_and_hard_denied_paths() {
    let deny = [".github/workflows/**", ".qorhub/**", "AGENTS.md"];
    let root = make_mandate_doc("m-root", None, &["crates/**"], &deny, false, 3, 0);
    let root_sha = sha256_hex(&canonicalize(&root));
    let leaf = make_mandate_doc(
        "m-leaf",
        Some(&root_sha),
        &["crates/qor-witnessd/src/**"],
        &deny,
        false,
        2,
        0,
    );
    let leaf_sha = sha256_hex(&canonicalize(&leaf));
    let chain = [root, leaf];
    let (policy, records) = policy_and_records(&leaf_sha);

    // 1. Path allowed by root ("crates/**") but NOT by attenuated leaf ("crates/qor-witnessd/src/**")
    assert_eq!(
        replay_mandate_chain_against_paths(&chain, &["crates/qor-anchor/src/lib.rs"]),
        Err(MandateError::PathOutsideMandate)
    );
    let e = sod_gate::check_sod_commit_with_mandate_chain(
        &records,
        &policy,
        ARTIFACT,
        &chain,
        &["crates/qor-anchor/src/lib.rs"],
    )
    .unwrap_err();
    assert_eq!(e.code, REJECT_MANDATE_CHAIN);

    // 2. Hard-denied governance paths always rejected fail-closed
    for denied_path in [
        ".github/workflows/ci.yml",
        ".qorhub/sod-policy.json",
        "AGENTS.md",
    ] {
        assert_eq!(
            replay_mandate_chain_against_paths(&chain, &[denied_path]),
            Err(MandateError::HardDeniedPath)
        );
        let e = sod_gate::check_sod_commit_with_mandate_chain(
            &records,
            &policy,
            ARTIFACT,
            &chain,
            &[denied_path],
        )
        .unwrap_err();
        assert_eq!(e.code, REJECT_MANDATE_CHAIN);
    }
}

#[test]
fn w3_sc03_rejects_broken_chain_hop_regression_delete_and_spend_widening() {
    let deny = [".github/workflows/**", ".qorhub/**", "AGENTS.md"];
    let root = make_mandate_doc("m-root", None, &["crates/**"], &deny, false, 2, 0);
    let root_sha = sha256_hex(&canonicalize(&root));

    // Broken parent_mandate_sha256
    let bad_parent = make_mandate_doc(
        "m-bad-parent",
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
        &["crates/qor-witnessd/**"],
        &deny,
        false,
        1,
        0,
    );
    assert_eq!(
        replay_mandate_chain_against_paths(&[root.clone(), bad_parent], &["crates/qor-witnessd/src/lib.rs"]),
        Err(MandateError::ParentHashMismatch)
    );

    // max_hop_depth not decremented (2 -> 2)
    let bad_hop = make_mandate_doc(
        "m-bad-hop",
        Some(&root_sha),
        &["crates/qor-witnessd/**"],
        &deny,
        false,
        2,
        0,
    );
    assert_eq!(
        replay_mandate_chain_against_paths(&[root.clone(), bad_hop], &["crates/qor-witnessd/src/lib.rs"]),
        Err(MandateError::HopDepthNotDecremented)
    );

    // allow_delete: true
    let bad_del = make_mandate_doc(
        "m-bad-del",
        Some(&root_sha),
        &["crates/qor-witnessd/**"],
        &deny,
        true,
        1,
        0,
    );
    assert_eq!(
        replay_mandate_chain_against_paths(&[root.clone(), bad_del], &["crates/qor-witnessd/src/lib.rs"]),
        Err(MandateError::DeleteNotAllowed)
    );

    // max_usd_cents widened (0 -> 50)
    let bad_spend = make_mandate_doc(
        "m-bad-spend",
        Some(&root_sha),
        &["crates/qor-witnessd/**"],
        &deny,
        false,
        1,
        50,
    );
    assert_eq!(
        replay_mandate_chain_against_paths(&[root.clone(), bad_spend], &["crates/qor-witnessd/src/lib.rs"]),
        Err(MandateError::SpendLimitWidened)
    );

    // BUILDER mandate_sha256 mismatch
    let valid_leaf = make_mandate_doc(
        "m-leaf",
        Some(&root_sha),
        &["crates/qor-witnessd/**"],
        &deny,
        false,
        1,
        0,
    );
    let (policy, records) = policy_and_records(
        "2222222222222222222222222222222222222222222222222222222222222222",
    );
    let e = sod_gate::check_sod_commit_with_mandate_chain(
        &records,
        &policy,
        ARTIFACT,
        &[root, valid_leaf],
        &["crates/qor-witnessd/src/lib.rs"],
    )
    .unwrap_err();
    assert_eq!(e.code, REJECT_MANDATE_CHAIN);
}

#[test]
fn w3_sc03_rejects_audience_did_mismatch_against_builder_controller_did() {
    let deny = [".github/workflows/**", ".qorhub/**", "AGENTS.md"];
    let root = j(r#"{
  "schema": "qor.mandate.v1",
  "mandate_id": "m-root-wrong-aud",
  "issuer_did": "did:qor:owner",
  "audience_agent_did": "did:io:impostor99",
  "issued_at_unix_s": "1700000000",
  "expires_at_unix_s": "1700003600",
  "nonce_b64u": "dGVzdC1ub25jZQ",
  "parent_mandate_sha256": null,
  "capabilities": {
    "fs_write_globs": ["crates/qor-witnessd/**"],
    "fs_deny_globs": [".github/workflows/**", ".qorhub/**", "AGENTS.md"],
    "allow_delete": false,
    "max_hop_depth": 1,
    "max_usd_cents": 0
  }
}"#);
    let _ = deny;
    let leaf_sha = sha256_hex(&canonicalize(&root));
    let (policy, records) = policy_and_records(&leaf_sha);
    let e = sod_gate::check_sod_commit_with_mandate_chain(
        &records,
        &policy,
        ARTIFACT,
        &[root],
        &["crates/qor-witnessd/src/lib.rs"],
    )
    .unwrap_err();
    assert_eq!(e.code, REJECT_MANDATE_CHAIN);
}
