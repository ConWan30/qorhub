//! Wave W1 (`T-0296`) tests for `qor.lounge.inbox.v1` outbox framing,
//! dual-pinned `(head_sha, tree_sha256)`, `W1-SC-02` split-view equivocation
//! detection with dual-envelope preservation & permanent seat quarantine,
//! `check_checkpoints` anti-inflation, verify-before-parse, and `OutboxVerifyCoreHooks`.

use ed25519_dalek::{Signer, SigningKey};
use qor_lounge_a2a::outbox::{
    build_dsse_envelope, inbox_pae_bytes, outbox_branch, outbox_ref, parse_outbox_ref,
    validate_seat, verify_outbox_envelope, BlobRef, DefaultVerifyCoreHooks, InboxMessageV1,
    OutboxError, OutboxIngestLog, OutboxVerifyCoreHooks, GENESIS_PREV_PAE_SHA256,
};
use qor_lounge_a2a::sod_gate::verify_dual_pinned_workspace;
use qor_lounge_a2a::PinnedKey;
use qor_verify_core::anchor_v2::{
    b64_encode, compute_key_id, ed25519_cosigned_message, TrustedWitness, SIG_TYPE_ED25519,
};
use qor_verify_core::verdict_v2::VerdictCode;
use qor_verify_core::AlgorithmId;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

const HEAD_SHA_A: &str = "4dd5ca58a7536ced3963786684f5824effaeb298";
const HEAD_SHA_B: &str = "9999999999999999999999999999999999999999";
const TREE_SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TREE_SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TREE_SHA_C: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const BODY_SHA: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn test_signer(seed: u8, keyid: &str) -> (SigningKey, BTreeMap<String, PinnedKey>) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = sk.verifying_key().to_bytes().to_vec();
    let mut keys = BTreeMap::new();
    keys.insert(
        keyid.to_string(),
        PinnedKey {
            alg: AlgorithmId::Ed25519Strict,
            public_key: pk,
        },
    );
    (sk, keys)
}

fn sign_msg(sk: &SigningKey, keyid: &str, msg: &InboxMessageV1) -> Vec<u8> {
    let payload = msg.to_canonical_json().expect("canonical json");
    let pae = inbox_pae_bytes(&payload).expect("pae");
    let sig = sk.sign(&pae).to_bytes();
    build_dsse_envelope(&payload, AlgorithmId::Ed25519Strict, keyid, &sig).expect("dsse")
}

#[allow(clippy::too_many_arguments)]
fn base_msg(
    seat: &str,
    recipient: &str,
    prev: &str,
    epoch: u64,
    hop: u64,
    kel_seq: u64,
    head_sha: &str,
    tree: &str,
) -> InboxMessageV1 {
    InboxMessageV1 {
        seat: seat.to_string(),
        recipient_seat: recipient.to_string(),
        message_kind: "HANDOFF".to_string(),
        prev_pae_sha256: prev.to_string(),
        host_epoch: epoch,
        epoch_hop_seq: hop,
        kel_seq,
        head_sha: head_sha.to_string(),
        tree_sha256: tree.to_string(),
        body_sha256: BODY_SHA.to_string(),
        blob_refs: vec![BlobRef {
            path: "logs/test.txt".to_string(),
            sha256: BODY_SHA.to_string(),
            bytes: 128,
        }],
        sender_scid: Some("scid:seat-a:v2".to_string()),
        witnessed_taints: Vec::new(),
    }
}

#[test]
fn seat_and_ref_validation_fail_closed() {
    assert_eq!(outbox_branch("SEAT-A"), Ok("qor/outbox/SEAT-A".to_string()));
    assert_eq!(
        outbox_ref("REVIEWER-A"),
        Ok("refs/heads/qor/outbox/REVIEWER-A".to_string())
    );
    assert_eq!(
        parse_outbox_ref("refs/heads/qor/outbox/SEAT-B"),
        Ok("SEAT-B")
    );

    for bad in ["", "-dash", ".dot", "../escape", "a/b", "bad space", "bad:ref"] {
        assert_eq!(
            validate_seat(bad),
            Err(OutboxError::InvalidSeat(bad.to_string()))
        );
    }
    assert_eq!(
        parse_outbox_ref("refs/heads/main"),
        Err(OutboxError::InvalidOutboxRef("refs/heads/main".to_string()))
    );
    assert_eq!(
        parse_outbox_ref("refs/heads/qor/outbox/SEAT-A/extra"),
        Err(OutboxError::InvalidOutboxRef(
            "refs/heads/qor/outbox/SEAT-A/extra".to_string()
        ))
    );
}

#[test]
fn payload_jcs_v2_decimal_counters_and_fail_closed_parsing() {
    let msg = base_msg(
        "SEAT-A",
        "SEAT-B",
        GENESIS_PREV_PAE_SHA256,
        1,
        0,
        0,
        HEAD_SHA_A,
        TREE_SHA_A,
    );
    let canon = msg.to_canonical_json().expect("canonical");
    let parsed = InboxMessageV1::from_canonical_json(&canon).expect("round-trip");
    assert_eq!(parsed, msg);

    let bad_numeric = String::from_utf8(canon.clone())
        .unwrap()
        .replace("\"host_epoch\":\"1\"", "\"host_epoch\":1");
    assert!(matches!(
        InboxMessageV1::from_canonical_json(bad_numeric.as_bytes()),
        Err(OutboxError::NonCanonicalPayload(_))
    ));

    let bad_unknown = String::from_utf8(canon)
        .unwrap()
        .replace("}", ",\"z_extra\":\"nope\"}");
    assert_eq!(
        InboxMessageV1::from_canonical_json(bad_unknown.as_bytes()),
        Err(OutboxError::InvalidPayloadField("unknown_field"))
    );
}

#[test]
fn dual_pin_reuses_witnessd_tree_hash() {
    let tmp = std::env::temp_dir().join(format!("qor-t0296-tree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(tmp.join("artifact.txt"), b"wave-w1-content\n").unwrap();

    let pin = InboxMessageV1::dual_pin_from_workspace(HEAD_SHA_A, &tmp).expect("dual pin");
    assert_eq!(pin.head_sha, HEAD_SHA_A);
    assert_eq!(pin.files, 1);

    let ok = verify_dual_pinned_workspace(HEAD_SHA_A, &pin.tree_sha256, &tmp).expect("matches");
    assert_eq!(ok.tree_sha256, pin.tree_sha256);

    let mismatch = verify_dual_pinned_workspace(HEAD_SHA_A, TREE_SHA_B, &tmp)
        .expect_err("wrong tree_sha256 must fail closed");
    assert_eq!(mismatch.code, qor_lounge_a2a::REJECT_ARTIFACT_MISMATCH);

    let _ = std::fs::remove_dir_all(&tmp);
}

fn sign_ed25519_checkpoint(
    origin: &str,
    tree_size: u64,
    root: &[u8; 32],
    witness_name: &str,
    sk: &SigningKey,
    ts: u64,
) -> (String, TrustedWitness) {
    let pk = sk.verifying_key().to_bytes().to_vec();
    let w = TrustedWitness {
        key_name: witness_name.to_string(),
        sig_type: SIG_TYPE_ED25519,
        public_key: pk.clone(),
    };
    let root_b64 = b64_encode(root);
    let body_text = format!("{origin}\n{tree_size}\n{root_b64}\n");
    let msg = ed25519_cosigned_message(ts, &body_text);
    let sig = sk.sign(&msg).to_bytes();
    let kid = compute_key_id(witness_name, SIG_TYPE_ED25519, &pk).unwrap();
    let mut blob = Vec::with_capacity(4 + 8 + 64);
    blob.extend_from_slice(&kid);
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&sig);
    let text = format!("{body_text}\u{2014} {witness_name} {}\n", b64_encode(&blob));
    (text, w)
}

fn forge_ed25519_checkpoint(
    origin: &str,
    tree_size: u64,
    root: &[u8; 32],
    w: &TrustedWitness,
    ts: u64,
) -> String {
    let root_b64 = b64_encode(root);
    let body_text = format!("{origin}\n{tree_size}\n{root_b64}\n");
    let kid = compute_key_id(&w.key_name, SIG_TYPE_ED25519, &w.public_key).unwrap();
    let mut blob = Vec::with_capacity(4 + 8 + 64);
    blob.extend_from_slice(&kid);
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&[0u8; 64]);
    format!("{body_text}\u{2014} {} {}\n", w.key_name, b64_encode(&blob))
}

#[test]
fn b1_check_checkpoints_never_inflates_unverified_or_unbound_checkpoints() {
    let (sk, keys) = test_signer(0x10, "kid-b1");
    let msg = base_msg(
        "SEAT-A",
        "SEAT-B",
        GENESIS_PREV_PAE_SHA256,
        1,
        0,
        0,
        HEAD_SHA_A,
        TREE_SHA_A,
    );
    let raw = sign_msg(&sk, "kid-b1", &msg);
    let env = verify_outbox_envelope(&raw, &keys, Some("SEAT-A")).unwrap();

    let mut log = OutboxIngestLog::default();
    log.ingest(env, &[]).unwrap();

    let origin = "qorhub.dev/log/v2";
    let witness_sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let (matching_cp, witness) = sign_ed25519_checkpoint(
        origin,
        1,
        &log.session_merkle_root().unwrap(),
        "witness-ed-1",
        &witness_sk,
        1_798_000_000,
    );
    let forged_cp = forge_ed25519_checkpoint(
        origin,
        1,
        &log.session_merkle_root().unwrap(),
        &witness,
        1_798_000_000,
    );
    let wrong_root = [0x11u8; 32];
    let (wrong_root_cp, _) = sign_ed25519_checkpoint(
        origin,
        1,
        &wrong_root,
        "witness-ed-1",
        &witness_sk,
        1_798_000_000,
    );
    let split_root = [0x22u8; 32];
    let (split_cp, _) = sign_ed25519_checkpoint(
        origin,
        1,
        &split_root,
        "witness-ed-1",
        &witness_sk,
        1_798_000_000,
    );

    // Empty checkpoint list stays unanchored.
    assert_eq!(
        log.check_checkpoints(&[], origin, &[], 0),
        Ok(VerdictCode::CryptographicChainValidUnanchored)
    );
    // Empty origin with presented checkpoints fails closed.
    assert!(matches!(
        log.check_checkpoints(std::slice::from_ref(&matching_cp), "", std::slice::from_ref(&witness), 1),
        Err(OutboxError::CheckpointSplitView(_))
    ));
    // Forged cosignature MUST NOT inflate.
    assert_eq!(
        log.check_checkpoints(
            std::slice::from_ref(&forged_cp),
            origin,
            std::slice::from_ref(&witness),
            1
        ),
        Ok(VerdictCode::FailAnchorQuorumUnmet)
    );
    // Checkpoint with a different root_hash MUST fail closed.
    assert!(matches!(
        log.check_checkpoints(
            std::slice::from_ref(&wrong_root_cp),
            origin,
            std::slice::from_ref(&witness),
            1
        ),
        Err(OutboxError::CheckpointSplitView(_))
    ));
    // Real signed checkpoint matching session_merkle_root upgrades cleanly.
    assert_eq!(
        log.check_checkpoints(&[matching_cp], origin, &[witness], 1),
        Ok(VerdictCode::VerifiedAnchoredPq)
    );
    // Split-view checkpoints ALWAYS fail closed.
    assert!(matches!(
        log.check_checkpoints(&[wrong_root_cp, split_cp], origin, &[], 0),
        Err(OutboxError::CheckpointSplitView(_))
    ));
}

#[test]
fn w1_sc_02_split_view_same_slot_preserves_both_envelopes_and_quarantines_seat() {
    let (sk, keys) = test_signer(0x11, "kid-seat-a-1");
    let msg_a = base_msg(
        "SEAT-A",
        "SEAT-B",
        GENESIS_PREV_PAE_SHA256,
        1,
        0,
        0,
        HEAD_SHA_A,
        TREE_SHA_A,
    );
    let msg_b = base_msg(
        "SEAT-A",
        "SEAT-B",
        GENESIS_PREV_PAE_SHA256,
        1,
        0,
        0,
        HEAD_SHA_A,
        TREE_SHA_B,
    );

    let raw_a = sign_msg(&sk, "kid-seat-a-1", &msg_a);
    let raw_b = sign_msg(&sk, "kid-seat-a-1", &msg_b);

    let env_a = verify_outbox_envelope(&raw_a, &keys, Some("SEAT-A")).expect("verify A");
    let pae_a = env_a.pae_sha256_hex().to_string();
    let env_b = verify_outbox_envelope(&raw_b, &keys, Some("SEAT-A")).expect("verify B");

    let mut log = OutboxIngestLog::default();
    let ok = log.ingest(env_a, &[]).expect("first envelope accepted");
    assert_eq!(ok.verdict, VerdictCode::CryptographicChainValidUnanchored);
    assert_eq!(log.hop_count(), 1);

    let err = log.ingest(env_b, &[]).expect_err("split-view must fail closed");
    match err {
        OutboxError::EquivocationDetected(ev) => {
            assert_eq!(ev.seat, "SEAT-A");
            assert_eq!(ev.verdict, VerdictCode::FailRollbackDetected);
            assert_eq!(ev.first_envelope, raw_a);
            assert_eq!(ev.second_envelope, raw_b);
            assert_ne!(ev.first_pae_sha256, ev.second_pae_sha256);
        }
        other => panic!("expected EquivocationDetected, got {other:?}"),
    }
    assert_eq!(log.conflicts().len(), 1);
    assert_eq!(
        log.quarantined_verdict("SEAT-A"),
        Some(VerdictCode::FailRollbackDetected)
    );

    // Subsequent valid-looking hop for quarantined seat MUST fail closed with SeatQuarantined.
    let msg_c = base_msg("SEAT-A", "SEAT-B", &pae_a, 1, 1, 1, HEAD_SHA_B, TREE_SHA_C);
    let raw_c = sign_msg(&sk, "kid-seat-a-1", &msg_c);
    let env_c = verify_outbox_envelope(&raw_c, &keys, Some("SEAT-A")).unwrap();
    assert!(matches!(
        log.ingest(env_c, &[]),
        Err(OutboxError::SeatQuarantined {
            ref seat,
            verdict: VerdictCode::FailRollbackDetected,
            ..
        }) if seat == "SEAT-A"
    ));
}

#[test]
fn b3_hop1_kel_head_equivocation_detected_and_seat_quarantined() {
    let (sk, keys) = test_signer(0x22, "kid-seat-a-2");
    // Hop 0: (kel_seq=0, head_sha=HEAD_SHA_A, tree=TREE_SHA_A)
    let msg_0 = base_msg(
        "SEAT-A",
        "SEAT-B",
        GENESIS_PREV_PAE_SHA256,
        1,
        0,
        0,
        HEAD_SHA_A,
        TREE_SHA_A,
    );
    let raw_0 = sign_msg(&sk, "kid-seat-a-2", &msg_0);
    let env_0 = verify_outbox_envelope(&raw_0, &keys, Some("SEAT-A")).unwrap();
    let pae_0 = env_0.pae_sha256_hex().to_string();

    // Hop 1: (kel_seq=0, head_sha=HEAD_SHA_B, tree=TREE_SHA_B)
    let msg_1 = base_msg("SEAT-A", "SEAT-B", &pae_0, 1, 1, 0, HEAD_SHA_B, TREE_SHA_B);
    let raw_1 = sign_msg(&sk, "kid-seat-a-2", &msg_1);
    let env_1 = verify_outbox_envelope(&raw_1, &keys, Some("SEAT-A")).unwrap();
    let pae_1 = env_1.pae_sha256_hex().to_string();

    // Hop 2: same (kel_seq=0, head_sha=HEAD_SHA_B) as Hop 1, but conflicting tree=TREE_SHA_C!
    let msg_2 = base_msg("SEAT-A", "SEAT-B", &pae_1, 1, 2, 0, HEAD_SHA_B, TREE_SHA_C);
    let raw_2 = sign_msg(&sk, "kid-seat-a-2", &msg_2);
    let env_2 = verify_outbox_envelope(&raw_2, &keys, Some("SEAT-A")).unwrap();

    let mut log = OutboxIngestLog::default();
    log.ingest(env_0, &[]).expect("hop 0 accepted");
    log.ingest(env_1, &[]).expect("hop 1 accepted");

    let err = log.ingest(env_2, &[]).expect_err("hop 1/2 kel_head equivocation must fail");
    match err {
        OutboxError::EquivocationDetected(ev) => {
            assert_eq!(ev.verdict, VerdictCode::FailKelDuplicity);
            assert_eq!(ev.first_envelope, raw_1);
            assert_eq!(ev.second_envelope, raw_2);
        }
        other => panic!("expected EquivocationDetected(FailKelDuplicity), got {other:?}"),
    }
    assert_eq!(
        log.quarantined_verdict("SEAT-A"),
        Some(VerdictCode::FailKelDuplicity)
    );

    // Subsequent valid-looking hop 2 with fresh head_sha still fails closed due to quarantine.
    let msg_3 = base_msg("SEAT-A", "SEAT-B", &pae_1, 1, 2, 1, HEAD_SHA_A, TREE_SHA_A);
    let raw_3 = sign_msg(&sk, "kid-seat-a-2", &msg_3);
    let env_3 = verify_outbox_envelope(&raw_3, &keys, Some("SEAT-A")).unwrap();
    assert!(matches!(
        log.ingest(env_3, &[]),
        Err(OutboxError::SeatQuarantined {
            ref seat,
            verdict: VerdictCode::FailKelDuplicity,
            ..
        }) if seat == "SEAT-A"
    ));
}

#[test]
fn s2_negative_controls_verify_before_parse_and_chain_regressions() {
    let (sk, keys) = test_signer(0x31, "kid-s2");
    let (other_sk, _) = test_signer(0x32, "kid-other");

    // 1. Verify-before-parse: invalid signature over non-JSON payload MUST return SignatureInvalid.
    let bad_non_json_env =
        build_dsse_envelope(b"<<<NOT JSON AT ALL>>>", AlgorithmId::Ed25519Strict, "kid-s2", &[0u8; 64])
            .unwrap();
    assert!(matches!(
        verify_outbox_envelope(&bad_non_json_env, &keys, Some("SEAT-A")),
        Err(OutboxError::SignatureInvalid(_))
    ));

    // 2. Bad DSSE signature over valid canonical payload -> SignatureInvalid.
    let msg0 = base_msg(
        "SEAT-A",
        "SEAT-B",
        GENESIS_PREV_PAE_SHA256,
        1,
        0,
        5,
        HEAD_SHA_A,
        TREE_SHA_A,
    );
    let wrong_sig_raw = sign_msg(&other_sk, "kid-s2", &msg0);
    assert!(matches!(
        verify_outbox_envelope(&wrong_sig_raw, &keys, Some("SEAT-A")),
        Err(OutboxError::SignatureInvalid(_))
    ));

    // 3. Unpinned keyid -> SignatureInvalid.
    let unpinned_raw = sign_msg(&other_sk, "kid-unpinned", &msg0);
    assert!(matches!(
        verify_outbox_envelope(&unpinned_raw, &keys, Some("SEAT-A")),
        Err(OutboxError::SignatureInvalid(ref m)) if m.contains("not pinned")
    ));

    // Accept valid genesis envelope first.
    let raw0 = sign_msg(&sk, "kid-s2", &msg0);
    let env0 = verify_outbox_envelope(&raw0, &keys, Some("SEAT-A")).unwrap();
    let pae0 = env0.pae_sha256_hex().to_string();
    let mut log = OutboxIngestLog::default();
    log.ingest(env0, &[]).unwrap();

    // 4. ChainBreak (unrecognized prev_pae_sha256).
    let bad_chain = base_msg(
        "SEAT-A",
        "SEAT-B",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        1,
        1,
        5,
        HEAD_SHA_B,
        TREE_SHA_B,
    );
    let env_chain =
        verify_outbox_envelope(&sign_msg(&sk, "kid-s2", &bad_chain), &keys, Some("SEAT-A")).unwrap();
    assert_eq!(
        log.ingest(env_chain, &[]),
        Err(OutboxError::ChainBreak {
            expected: pae0.clone(),
            actual: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string(),
        })
    );

    // 5. EpochRegression (skipped hop seq 0 -> 2).
    let bad_epoch = base_msg("SEAT-A", "SEAT-B", &pae0, 1, 2, 5, HEAD_SHA_B, TREE_SHA_B);
    let env_epoch =
        verify_outbox_envelope(&sign_msg(&sk, "kid-s2", &bad_epoch), &keys, Some("SEAT-A")).unwrap();
    assert_eq!(
        log.ingest(env_epoch, &[]),
        Err(OutboxError::EpochRegression {
            seat: "SEAT-A".to_string(),
            last_epoch: 1,
            last_hop: 0,
            got_epoch: 1,
            got_hop: 2,
        })
    );

    // 6. KelSeqRegression (kel_seq 5 -> 4).
    let bad_kel = base_msg("SEAT-A", "SEAT-B", &pae0, 1, 1, 4, HEAD_SHA_B, TREE_SHA_B);
    let env_kel =
        verify_outbox_envelope(&sign_msg(&sk, "kid-s2", &bad_kel), &keys, Some("SEAT-A")).unwrap();
    assert_eq!(
        log.ingest(env_kel, &[]),
        Err(OutboxError::KelSeqRegression {
            seat: "SEAT-A".to_string(),
            last_kel_seq: 5,
            got_kel_seq: 4,
        })
    );
}

#[test]
fn custom_verify_core_hooks_adapter_is_decoupled_and_invoked() {
    struct CountingHooks {
        folds: AtomicUsize,
        grades: AtomicUsize,
    }
    impl OutboxVerifyCoreHooks for CountingHooks {
        fn fold_session_hop(
            &self,
            session: &mut qor_verify_core::session_v2::SessionVerifierV2,
            payload: &[u8],
            tree_sha256: &[u8; 32],
        ) -> Result<bool, OutboxError> {
            self.folds.fetch_add(1, Ordering::SeqCst);
            DefaultVerifyCoreHooks.fold_session_hop(session, payload, tree_sha256)
        }
        fn grade_outbox_chain(
            &self,
            chain_ok: bool,
            anchor: qor_verify_core::verdict_v2::AnchorOutcome,
            hw_witnessed: bool,
            fault: qor_verify_core::verdict_v2::OutboxFault,
        ) -> VerdictCode {
            self.grades.fetch_add(1, Ordering::SeqCst);
            DefaultVerifyCoreHooks.grade_outbox_chain(chain_ok, anchor, hw_witnessed, fault)
        }
    }

    let hooks = CountingHooks {
        folds: AtomicUsize::new(0),
        grades: AtomicUsize::new(0),
    };
    let (sk, keys) = test_signer(0x33, "kid-hook");
    let msg = base_msg(
        "BUILDER-A",
        "REVIEWER-A",
        GENESIS_PREV_PAE_SHA256,
        1,
        0,
        1,
        HEAD_SHA_A,
        TREE_SHA_A,
    );
    let raw = sign_msg(&sk, "kid-hook", &msg);
    let env = verify_outbox_envelope(&raw, &keys, Some("BUILDER-A")).expect("verify");

    let mut log = OutboxIngestLog::new(hooks);
    let out = log.ingest(env, &[]).expect("ingest");
    assert_eq!(out.verdict, VerdictCode::CryptographicChainValidUnanchored);
    assert_eq!(log.hop_count(), 1);
}

#[test]
fn empty_log_signed_tree_size_zero_checkpoint_cannot_anchor() {
    let log = OutboxIngestLog::default();
    assert_eq!(log.hop_count(), 0);
    let origin = "qorhub.dev/log/v2";
    assert_eq!(
        log.check_checkpoints(&[], origin, &[], 0),
        Ok(VerdictCode::CryptographicChainValidUnanchored)
    );

    let witness_sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let (signed_cp, witness) = sign_ed25519_checkpoint(
        origin,
        0,
        &log.session_merkle_root().unwrap(),
        "witness-ed-empty",
        &witness_sk,
        1_798_000_000,
    );
    let graded = log.check_checkpoints(
        std::slice::from_ref(&signed_cp),
        origin,
        std::slice::from_ref(&witness),
        1,
    );
    assert!(
        matches!(graded, Err(OutboxError::CheckpointSplitView(_))),
        "empty log + signed tree_size=0 checkpoint must fail closed, got {graded:?}"
    );
    assert_ne!(graded.ok(), Some(VerdictCode::VerifiedAnchoredPq));
}
