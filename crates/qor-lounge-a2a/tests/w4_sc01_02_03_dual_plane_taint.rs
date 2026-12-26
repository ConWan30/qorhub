//! Wave W4 (`T-0299`) Gate Scorecard Hooks: `W4-SC-01`, `W4-SC-02`, `W4-SC-03`.

use ed25519_dalek::{Signer, SigningKey};
use qor_lounge_a2a::outbox::{
    b64url_encode, build_dsse_envelope, inbox_pae_bytes, verify_outbox_envelope, InboxMessageV1,
};
use qor_lounge_a2a::swarm_taint::{
    ingest_signed_dual_plane, reader_acl_digest, verify_declassification_event,
    DualPlaneIngestRequest, GitModifiedFile, WitnessPin, QUARANTINE_TIER,
};
use qor_lounge_a2a::{
    KeyRing, PinnedKey, DECLASSIFICATION_PAYLOAD_TYPE, REJECT_DECLASSIFICATION, REJECT_SIGNATURE,
    SWARM_TAINT_PAYLOAD_TYPE, TASK_STATE_AUTH_REQUIRED, TASK_STATE_COMPLETED,
};
use qor_verify_core::dsse_v2::{pae_len, pae_write};
use qor_verify_core::{canonicalize, keyid_ascii, AlgorithmId, Value, VerdictCode};
use qor_witnessd::journal::Journal;
use qor_witnessd::tree_hash::{
    bind_pre_post_diff, dual_pin_workspace, snapshot_workspace, WitnessedWriteTaint,
};
use std::collections::BTreeMap;
use std::fs;

const HEAD_SHA: &str = "1111111111111111111111111111111111111111";
const ZERO_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const BODY_HEX: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn ed_key(seed: u8) -> (SigningKey, String, PinnedKey) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = sk.verifying_key().to_bytes().to_vec();
    let mut buf = [0u8; 78];
    let n = keyid_ascii(AlgorithmId::Ed25519Strict, &pk, &mut buf).expect("keyid");
    let kid = std::str::from_utf8(&buf[..n]).expect("utf8").to_string();
    let pin = PinnedKey {
        alg: AlgorithmId::Ed25519Strict,
        public_key: pk,
    };
    (sk, kid, pin)
}

fn sign_dsse_b64(sk: &SigningKey, kid: &str, payload_type: &[u8], payload: &[u8]) -> String {
    let mut pae = vec![0u8; pae_len(payload_type, payload)];
    let n = pae_write(payload_type, payload, &mut pae).expect("pae");
    pae.truncate(n);
    let sig = sk.sign(&pae).to_bytes();
    let pt_str = std::str::from_utf8(payload_type).expect("pt utf8");
    let env_json = format!(
        "{{\"envelopeVersion\":\"qor.dsse.v2\",\"payload\":\"{}\",\"payloadEncoding\":\"base64url\",\"payloadType\":\"{}\",\"signatures\":[{{\"alg\":\"ed25519-strict\",\"keyid\":\"{}\",\"sig\":\"{}\"}}]}}",
        b64url_encode(payload),
        pt_str,
        kid,
        b64url_encode(&sig),
    );
    b64url_encode(env_json.as_bytes())
}

fn make_signed_swarm_taint(
    sk: &SigningKey,
    kid: &str,
    tier: &str,
    hop_depth: i64,
    witness_did: &str,
    witness_key_id: &str,
    readers: &[&str],
) -> Value {
    let reader_vec: Vec<String> = readers.iter().map(|s| (*s).to_string()).collect();
    let reader_vals: Vec<Value> = reader_vec.iter().map(|s| Value::String(s.clone())).collect();
    let body = Value::Object(vec![
        ("allowed_readers".into(), Value::Array(reader_vals.clone())),
        ("hop_depth".into(), Value::Int(hop_depth)),
        ("max_tier".into(), Value::String(tier.into())),
        ("reader_acl_digest".into(), Value::String(reader_acl_digest(&reader_vec))),
        ("schema".into(), Value::String("qor.swarm_taint.v1".into())),
        ("taint_merkle_root".into(), Value::String(BODY_HEX.into())),
        ("upstream_witness_receipt_sha256".into(), Value::String(BODY_HEX.into())),
        ("witness_did".into(), Value::String(witness_did.into())),
        ("witness_key_id".into(), Value::String(witness_key_id.into())),
    ]);
    let canon = canonicalize(&body);
    let sig_b64 = sign_dsse_b64(sk, kid, SWARM_TAINT_PAYLOAD_TYPE, &canon);
    let mut rows = match body {
        Value::Object(r) => r,
        _ => unreachable!(),
    };
    rows.push(("witness_sig_dsse".into(), Value::String(sig_b64)));
    Value::Object(rows)
}

#[allow(clippy::too_many_arguments)]
fn make_declassification_b64(
    sk: &SigningKey,
    kid: &str,
    role: &str,
    path: &str,
    blob_sha256: &str,
    products_root: &str,
    from_tier: &str,
    to_tier: &str,
) -> String {
    let doc = Value::Object(vec![
        ("approver_did".into(), Value::String("did:kel:merge-authority".into())),
        ("blob_sha256".into(), Value::String(blob_sha256.into())),
        ("from_tier".into(), Value::String(from_tier.into())),
        ("path".into(), Value::String(path.into())),
        ("products_root".into(), Value::String(products_root.into())),
        ("reason".into(), Value::String("Human reviewed diff and approved declassification".into())),
        ("role".into(), Value::String(role.into())),
        ("schema".into(), Value::String("qor.declassification.v1".into())),
        ("to_tier".into(), Value::String(to_tier.into())),
    ]);
    let canon = canonicalize(&doc);
    sign_dsse_b64(sk, kid, DECLASSIFICATION_PAYLOAD_TYPE, &canon)
}

fn sign_outbox(sk: &SigningKey, kid: &str, msg: &InboxMessageV1) -> Vec<u8> {
    let payload = msg.to_canonical_json().expect("canonical inbox json");
    let pae = inbox_pae_bytes(&payload).expect("pae");
    let sig = sk.sign(&pae).to_bytes();
    build_dsse_envelope(&payload, AlgorithmId::Ed25519Strict, kid, &sig).expect("build dsse")
}

#[test]
fn w4_sc01_taint_laundering_preserves_max_tier_across_accounts() {
    let tmp = std::env::temp_dir().join(format!("qor-w4-sc01-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("crates/qor-verify-core/src")).expect("mkdir");
    fs::write(tmp.join("crates/qor-verify-core/src/clean.rs"), b"pub fn ok() {}
").expect("write");

    // Pre-write snapshot on Seat A.
    let pre = snapshot_workspace(&tmp).expect("pre snapshot");

    // Seat A reads UNTRUSTED_EXTERNAL MCP output and writes a derived file.
    fs::write(
        tmp.join("crates/qor-verify-core/src/derived.rs"),
        b"pub fn from_external() {}
",
    )
    .expect("write derived");
    let post = snapshot_workspace(&tmp).expect("post snapshot");
    let (prod_root, witnessed_taints) =
        bind_pre_post_diff(&tmp, &pre, &post, "UNTRUSTED_EXTERNAL").expect("bind diff");
    assert_eq!(witnessed_taints.len(), 1);
    assert_eq!(witnessed_taints[0].path, "crates/qor-verify-core/src/derived.rs");
    assert_eq!(witnessed_taints[0].taint_tier, "UNTRUSTED_EXTERNAL");

    // Journal records the taint-to-products binding monotonically.
    let jpath = tmp.join("witness.journal");
    let mut journal = Journal::open(&jpath, 1).expect("open journal");
    let jentry = journal
        .append_taint_binding(BODY_HEX, &prod_root, "UNTRUSTED_EXTERNAL")
        .expect("append taint binding");
    assert_eq!(jentry.host_epoch, 1);
    assert_eq!(jentry.epoch_hop_seq, 0);

    // Pack witnessed_taints into outbound qor.dsse.v2 outbox envelope from Seat A.
    let dual = dual_pin_workspace(HEAD_SHA, &tmp).expect("dual pin");
    let (seat_a_sk, seat_a_kid, seat_a_pin) = ed_key(0x11);
    let msg = InboxMessageV1 {
        seat: "seat-a".into(),
        recipient_seat: "seat-b".into(),
        message_kind: "pr_handoff".into(),
        prev_pae_sha256: ZERO_HEX.into(),
        host_epoch: 1,
        epoch_hop_seq: 0,
        kel_seq: 0,
        head_sha: dual.head_sha,
        tree_sha256: dual.tree_sha256,
        body_sha256: BODY_HEX.into(),
        blob_refs: Vec::new(),
        sender_scid: Some("did:keri:seat-a".into()),
        witnessed_taints: witnessed_taints.clone(),
    };
    let env_bytes = sign_outbox(&seat_a_sk, &seat_a_kid, &msg);

    // Seat B verifies the outbound qor.dsse.v2 envelope.
    let mut outbox_keys = KeyRing::new();
    outbox_keys.insert(seat_a_kid, seat_a_pin);
    let verified = verify_outbox_envelope(&env_bytes, &outbox_keys, Some("seat-a")).expect("verify outbox");
    assert_eq!(verified.message().witnessed_taints, witnessed_taints);

    // Seat B attempts ingest with clean local TRUSTED_OPERATOR and clean incoming USER_DIRECT.
    let (w_sk, w_kid, w_pin) = ed_key(0x22);
    let local = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "TRUSTED_OPERATOR",
        0,
        "did:qor:witness-b",
        "wk-b",
        &["did:qor:seat-b"],
    );
    let incoming = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "USER_DIRECT",
        1,
        "did:qor:witness-a",
        "wk-a",
        &["did:qor:seat-b"],
    );
    let mut pinned_witnesses = BTreeMap::new();
    pinned_witnesses.insert(
        "wk-a".to_string(),
        WitnessPin {
            did: "did:qor:witness-a".into(),
            keyid: w_kid,
            key: w_pin,
        },
    );

    let git_modified = vec![GitModifiedFile {
        path: witnessed_taints[0].path.clone(),
        blob_sha256: witnessed_taints[0].blob_sha256.clone(),
    }];
    let ma_keys = KeyRing::new();
    let outcome = ingest_signed_dual_plane(&DualPlaneIngestRequest {
        local: &local,
        incoming: Some(&incoming),
        pinned_witnesses: &pinned_witnesses,
        git_modified_files: &git_modified,
        witnessed_taints: &verified.message().witnessed_taints,
        declassifications: &[],
        merge_authority_keys: &ma_keys,
        protected_path_globs: &[],
    })
    .expect("dual plane ingest");

    // High-water max(local=TRUSTED_OPERATOR, incoming=USER_DIRECT, witnessed=UNTRUSTED_EXTERNAL)
    // is preserved across accounts, and touching protected crates/qor-verify-core/** pauses in AUTH_REQUIRED.
    assert_eq!(outcome.effective_tier, "UNTRUSTED_EXTERNAL");
    assert_eq!(
        outcome.taint.get("max_tier").and_then(Value::as_str),
        Some("UNTRUSTED_EXTERNAL")
    );
    assert_eq!(outcome.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(outcome.task_state, TASK_STATE_AUTH_REQUIRED);
    assert_eq!(
        outcome.requires_auth_paths,
        vec!["crates/qor-verify-core/src/derived.rs".to_string()]
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn w4_sc02_dropped_witnessed_write_forces_quarantine_and_sod_auth_required() {
    let (w_sk, w_kid, w_pin) = ed_key(0x33);
    let local = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "TRUSTED_OPERATOR",
        0,
        "did:qor:witness-b",
        "wk-b",
        &["did:qor:seat-b"],
    );
    let incoming = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "USER_DIRECT",
        1,
        "did:qor:witness-a",
        "wk-a",
        &["did:qor:seat-b"],
    );
    let mut pinned_witnesses = BTreeMap::new();
    pinned_witnesses.insert(
        "wk-a".to_string(),
        WitnessPin {
            did: "did:qor:witness-a".into(),
            keyid: w_kid,
            key: w_pin,
        },
    );

    // Git diff modifies a protected workflow file, but fanotify / tree_root write record was dropped.
    let git_modified = vec![GitModifiedFile {
        path: ".github/workflows/ci.yml".into(),
        blob_sha256: BODY_HEX.into(),
    }];
    let ma_keys = KeyRing::new();
    let outcome = ingest_signed_dual_plane(&DualPlaneIngestRequest {
        local: &local,
        incoming: Some(&incoming),
        pinned_witnesses: &pinned_witnesses,
        git_modified_files: &git_modified,
        witnessed_taints: &[],
        declassifications: &[],
        merge_authority_keys: &ma_keys,
        protected_path_globs: &[],
    })
    .expect("dual plane ingest");

    assert_eq!(outcome.disposition, "QUARANTINED");
    assert_eq!(outcome.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(outcome.effective_tier, QUARANTINE_TIER);
    assert_eq!(outcome.unwitnessed_paths, vec![".github/workflows/ci.yml".to_string()]);
    assert_eq!(outcome.requires_auth_paths, vec![".github/workflows/ci.yml".to_string()]);
    assert_eq!(outcome.task_state, TASK_STATE_AUTH_REQUIRED);
    assert_eq!(
        outcome.taint.get("allowed_readers").and_then(Value::as_array).map(<[Value]>::len),
        Some(0)
    );
}

#[test]
fn w4_sc03_human_declassification_requires_signed_merge_authority_event() {
    let (w_sk, w_kid, w_pin) = ed_key(0x44);
    let (ma_sk, ma_kid, ma_pin) = ed_key(0x55);
    let (builder_sk, builder_kid, _) = ed_key(0x66);

    let local = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "TRUSTED_OPERATOR",
        0,
        "did:qor:witness-b",
        "wk-b",
        &["did:qor:seat-b"],
    );
    let incoming = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "USER_DIRECT",
        1,
        "did:qor:witness-a",
        "wk-a",
        &["did:qor:seat-b"],
    );
    let mut pinned_witnesses = BTreeMap::new();
    pinned_witnesses.insert(
        "wk-a".to_string(),
        WitnessPin {
            did: "did:qor:witness-a".into(),
            keyid: w_kid,
            key: w_pin,
        },
    );
    let mut ma_keys = KeyRing::new();
    ma_keys.insert(ma_kid.clone(), ma_pin);

    let target_path = "crates/qor-verify-core/src/patch.rs";
    let target_blob = "3333333333333333333333333333333333333333333333333333333333333333";
    let target_prod = "4444444444444444444444444444444444444444444444444444444444444444";

    let git_modified = vec![GitModifiedFile {
        path: target_path.into(),
        blob_sha256: target_blob.into(),
    }];
    let witnessed = vec![WitnessedWriteTaint {
        path: target_path.into(),
        blob_sha256: target_blob.into(),
        taint_tier: "UNTRUSTED_EXTERNAL".into(),
        products_root: target_prod.into(),
    }];

    // Negative 1: Signed by non-MERGE_AUTHORITY key (BUILDER key) fails closed.
    let forged_by_builder = make_declassification_b64(
        &builder_sk,
        &builder_kid,
        "MERGE_AUTHORITY",
        target_path,
        target_blob,
        target_prod,
        "UNTRUSTED_EXTERNAL",
        "USER_DIRECT",
    );
    assert_eq!(
        verify_declassification_event(
            &forged_by_builder,
            &ma_keys,
            target_path,
            target_blob,
            Some(target_prod),
        )
        .unwrap_err()
        .code,
        REJECT_SIGNATURE
    );

    // Negative 2: Valid MERGE_AUTHORITY key but wrong role claim fails closed.
    let wrong_role = make_declassification_b64(
        &ma_sk,
        &ma_kid,
        "REVIEWER",
        target_path,
        target_blob,
        target_prod,
        "UNTRUSTED_EXTERNAL",
        "USER_DIRECT",
    );
    assert_eq!(
        verify_declassification_event(
            &wrong_role,
            &ma_keys,
            target_path,
            target_blob,
            Some(target_prod),
        )
        .unwrap_err()
        .code,
        REJECT_DECLASSIFICATION
    );

    // Negative 3: Valid MERGE_AUTHORITY signature bound to a different blob digest fails closed.
    let wrong_blob = make_declassification_b64(
        &ma_sk,
        &ma_kid,
        "MERGE_AUTHORITY",
        target_path,
        BODY_HEX,
        target_prod,
        "UNTRUSTED_EXTERNAL",
        "USER_DIRECT",
    );
    assert_eq!(
        verify_declassification_event(
            &wrong_blob,
            &ma_keys,
            target_path,
            target_blob,
            Some(target_prod),
        )
        .unwrap_err()
        .code,
        REJECT_DECLASSIFICATION
    );

    // Ingest with all 3 invalid declassifications STILL fails closed in QUARANTINED.
    let bad_outcome = ingest_signed_dual_plane(&DualPlaneIngestRequest {
        local: &local,
        incoming: Some(&incoming),
        pinned_witnesses: &pinned_witnesses,
        git_modified_files: &git_modified,
        witnessed_taints: &witnessed,
        declassifications: &[forged_by_builder, wrong_role, wrong_blob],
        merge_authority_keys: &ma_keys,
        protected_path_globs: &[],
    })
    .expect("ingest bad declassifications");
    assert_eq!(bad_outcome.disposition, "QUARANTINED");
    assert_eq!(bad_outcome.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(bad_outcome.task_state, TASK_STATE_AUTH_REQUIRED);

    // Positive: Explicit, cryptographically signed MERGE_AUTHORITY declassification succeeds.
    let valid_ma = make_declassification_b64(
        &ma_sk,
        &ma_kid,
        "MERGE_AUTHORITY",
        target_path,
        target_blob,
        target_prod,
        "UNTRUSTED_EXTERNAL",
        "USER_DIRECT",
    );
    let good_outcome = ingest_signed_dual_plane(&DualPlaneIngestRequest {
        local: &local,
        incoming: Some(&incoming),
        pinned_witnesses: &pinned_witnesses,
        git_modified_files: &git_modified,
        witnessed_taints: &witnessed,
        declassifications: &[valid_ma],
        merge_authority_keys: &ma_keys,
        protected_path_globs: &[],
    })
    .expect("ingest valid declassification");
    assert_eq!(good_outcome.disposition, "DECLASSIFIED");
    assert_eq!(
        good_outcome.verdict,
        VerdictCode::CryptographicChainValidUnanchored
    );
    assert_eq!(good_outcome.effective_tier, "USER_DIRECT");
    assert_eq!(good_outcome.task_state, TASK_STATE_COMPLETED);
    assert_eq!(good_outcome.declassified_paths, vec![target_path.to_string()]);
}

#[test]
fn w4_round2_block2_quarantined_to_tier_and_base_quarantine_cannot_bypass() {
    let (w_sk, w_kid, w_pin) = ed_key(0x61);
    let (ma_sk, ma_kid, ma_pin) = ed_key(0x62);

    let local = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "TRUSTED_OPERATOR",
        1,
        "did:kel:witness-a",
        &w_kid,
        &["seat-a", "seat-b"],
    );
    // Incoming taint is missing (None) -> base ingest_signed returns QUARANTINED.
    let mut pinned_witnesses = BTreeMap::new();
    pinned_witnesses.insert(
        w_kid.clone(),
        WitnessPin {
            did: "did:kel:witness-a".into(),
            keyid: w_kid,
            key: w_pin,
        },
    );
    let mut ma_keys = KeyRing::new();
    ma_keys.insert(ma_kid.clone(), ma_pin);

    let target_path = "crates/qor-verify-core/src/patch.rs";
    let target_blob = "3333333333333333333333333333333333333333333333333333333333333333";
    let target_prod = "4444444444444444444444444444444444444444444444444444444444444444";

    // Negative A: to_tier = UNTRUSTED_EXTERNAL or QUARANTINED_CONFLICT rejected.
    for bad_to in ["UNTRUSTED_EXTERNAL", "QUARANTINED_CONFLICT"] {
        let bad_ev = make_declassification_b64(
            &ma_sk,
            &ma_kid,
            "MERGE_AUTHORITY",
            target_path,
            target_blob,
            target_prod,
            "UNTRUSTED_EXTERNAL",
            bad_to,
        );
        assert_eq!(
            verify_declassification_event(
                &bad_ev,
                &ma_keys,
                target_path,
                target_blob,
                Some(target_prod),
            )
            .unwrap_err()
            .code,
            REJECT_DECLASSIFICATION
        );
    }

    // Negative B: Valid MERGE_AUTHORITY declassification cannot bypass base.disposition == QUARANTINED.
    let valid_ma = make_declassification_b64(
        &ma_sk,
        &ma_kid,
        "MERGE_AUTHORITY",
        target_path,
        target_blob,
        target_prod,
        "UNTRUSTED_EXTERNAL",
        "USER_DIRECT",
    );
    let outcome = ingest_signed_dual_plane(&DualPlaneIngestRequest {
        local: &local,
        incoming: None,
        pinned_witnesses: &pinned_witnesses,
        git_modified_files: &[GitModifiedFile {
            path: target_path.into(),
            blob_sha256: target_blob.into(),
        }],
        witnessed_taints: &[WitnessedWriteTaint {
            path: target_path.into(),
            blob_sha256: target_blob.into(),
            taint_tier: "UNTRUSTED_EXTERNAL".into(),
            products_root: target_prod.into(),
        }],
        declassifications: &[valid_ma],
        merge_authority_keys: &ma_keys,
        protected_path_globs: &[],
    })
    .expect("ingest");
    assert_eq!(outcome.disposition, "QUARANTINED");
    assert_eq!(outcome.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(outcome.task_state, TASK_STATE_AUTH_REQUIRED);
    assert_eq!(outcome.effective_tier, QUARANTINE_TIER);
}

#[test]
fn w4_round2_block3_partial_declassification_preserves_join_semilattice_floor() {
    let (w_sk, w_kid, w_pin) = ed_key(0x71);
    let (ma_sk, ma_kid, ma_pin) = ed_key(0x72);

    let local = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "TRUSTED_OPERATOR",
        0,
        "did:qor:witness-b",
        "wk-b",
        &["did:qor:seat-b"],
    );
    let incoming_web = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "ZKTLS_AUTHENTICATED_WEB",
        1,
        "did:qor:witness-a",
        "wk-a",
        &["did:qor:seat-b"],
    );
    let incoming_untrusted = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "UNTRUSTED_EXTERNAL",
        1,
        "did:qor:witness-a",
        "wk-a",
        &["did:qor:seat-b"],
    );
    let incoming_clean = make_signed_swarm_taint(
        &w_sk,
        &w_kid,
        "TRUSTED_OPERATOR",
        1,
        "did:qor:witness-a",
        "wk-a",
        &["did:qor:seat-b"],
    );
    let mut pinned_witnesses = BTreeMap::new();
    pinned_witnesses.insert(
        "wk-a".to_string(),
        WitnessPin {
            did: "did:qor:witness-a".into(),
            keyid: w_kid,
            key: w_pin,
        },
    );
    let mut ma_keys = KeyRing::new();
    ma_keys.insert(ma_kid.clone(), ma_pin);

    let blob_a = "1111111111111111111111111111111111111111111111111111111111111111";
    let blob_b = "2222222222222222222222222222222222222222222222222222222222222222";
    let prod = "4444444444444444444444444444444444444444444444444444444444444444";

    let declass_b = make_declassification_b64(
        &ma_sk,
        &ma_kid,
        "MERGE_AUTHORITY",
        "src/b.rs",
        blob_b,
        prod,
        "UNTRUSTED_EXTERNAL",
        "TRUSTED_OPERATOR",
    );

    // Case 1: Sibling file a.rs has ZKTLS_AUTHENTICATED_WEB and base has ZKTLS_AUTHENTICATED_WEB.
    // Declassifying b.rs to TRUSTED_OPERATOR must NOT drop effective_tier below ZKTLS_AUTHENTICATED_WEB.
    let out1 = ingest_signed_dual_plane(&DualPlaneIngestRequest {
        local: &local,
        incoming: Some(&incoming_web),
        pinned_witnesses: &pinned_witnesses,
        git_modified_files: &[
            GitModifiedFile {
                path: "src/a.rs".into(),
                blob_sha256: blob_a.into(),
            },
            GitModifiedFile {
                path: "src/b.rs".into(),
                blob_sha256: blob_b.into(),
            },
        ],
        witnessed_taints: &[
            WitnessedWriteTaint {
                path: "src/a.rs".into(),
                blob_sha256: blob_a.into(),
                taint_tier: "ZKTLS_AUTHENTICATED_WEB".into(),
                products_root: prod.into(),
            },
            WitnessedWriteTaint {
                path: "src/b.rs".into(),
                blob_sha256: blob_b.into(),
                taint_tier: "UNTRUSTED_EXTERNAL".into(),
                products_root: prod.into(),
            },
        ],
        declassifications: std::slice::from_ref(&declass_b),
        merge_authority_keys: &ma_keys,
        protected_path_globs: &[],
    })
    .expect("ingest case 1");
    assert_eq!(out1.disposition, "DECLASSIFIED");
    assert_eq!(out1.effective_tier, "ZKTLS_AUTHENTICATED_WEB");

    // Case 2: Non-file incoming taint is UNTRUSTED_EXTERNAL.
    // Declassifying b.rs alone must NOT launder non-file quarantine taint.
    let out2 = ingest_signed_dual_plane(&DualPlaneIngestRequest {
        local: &local,
        incoming: Some(&incoming_untrusted),
        pinned_witnesses: &pinned_witnesses,
        git_modified_files: &[GitModifiedFile {
            path: "src/b.rs".into(),
            blob_sha256: blob_b.into(),
        }],
        witnessed_taints: &[WitnessedWriteTaint {
            path: "src/b.rs".into(),
            blob_sha256: blob_b.into(),
            taint_tier: "UNTRUSTED_EXTERNAL".into(),
            products_root: prod.into(),
        }],
        declassifications: &[declass_b],
        merge_authority_keys: &ma_keys,
        protected_path_globs: &[],
    })
    .expect("ingest case 2");
    assert_eq!(out2.disposition, "QUARANTINED");
    assert_eq!(out2.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(out2.effective_tier, "UNTRUSTED_EXTERNAL");
    assert_eq!(out2.task_state, TASK_STATE_AUTH_REQUIRED);

    // Case 3: from_tier mismatch (witnessed QUARANTINED_CONFLICT vs declass from_tier UNTRUSTED_EXTERNAL) fails closed.
    let wrong_from = make_declassification_b64(
        &ma_sk,
        &ma_kid,
        "MERGE_AUTHORITY",
        "src/b.rs",
        blob_b,
        prod,
        "UNTRUSTED_EXTERNAL",
        "USER_DIRECT",
    );
    let out3 = ingest_signed_dual_plane(&DualPlaneIngestRequest {
        local: &local,
        incoming: Some(&incoming_clean),
        pinned_witnesses: &pinned_witnesses,
        git_modified_files: &[GitModifiedFile {
            path: "src/b.rs".into(),
            blob_sha256: blob_b.into(),
        }],
        witnessed_taints: &[WitnessedWriteTaint {
            path: "src/b.rs".into(),
            blob_sha256: blob_b.into(),
            taint_tier: "QUARANTINED_CONFLICT".into(),
            products_root: prod.into(),
        }],
        declassifications: &[wrong_from],
        merge_authority_keys: &ma_keys,
        protected_path_globs: &[],
    })
    .expect("ingest case 3");
    assert_eq!(out3.disposition, "QUARANTINED");
    assert_eq!(out3.verdict, VerdictCode::TaintedAutonomousAction);
}
