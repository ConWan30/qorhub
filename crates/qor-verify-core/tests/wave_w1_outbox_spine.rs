//! Wave W1 (`T-0296`) spine tests for `qor-verify-core`.
//!
//! Covers:
//! - `W1-SC-02`: deterministic synthetic split-view failure (same
//!   `(seat, host_epoch, epoch_hop_seq)`, `(seat, prev_pae_sha256)` fork,
//!   or `(seat/scid, kel_seq)` KEL equivocation) producing exact
//!   `VerdictCode` and preserving both conflicting envelopes as evidence.
//! - `W1-SC-03`: additive compatibility with existing `v2.0.0-rc.1`
//!   primitives and 16-code `VerdictCode::ALL` stability.
//! - Independent review hardening: cryptographic C2SP witness checks,
//!   valid multi-hop same-`kel_seq` chains, `payload_type` & `tree_sha256`
//!   binding in `fold_outbox_hop`, multi-checkpoint quorum scanning, and
//!   strict `seat` / `head_sha` / `tree_sha256` payload checks.

use ed25519_dalek::{Signer, SigningKey};
use qor_verify_core::anchor_v2::{
    b64_encode, check_outbox_split_view, compute_key_id, cross_check_outbox_checkpoint,
    ed25519_cosigned_message, OutboxCheckpointStatus, OutboxEnvelopeSummary, OutboxSplitViewError,
    SplitViewKind, TrustedWitness, MAX_SPLIT_VIEW_SCAN, SIG_TYPE_ED25519,
};
use qor_verify_core::dsse_v2::{
    extract_prev_pae_sha256, pae_sha256, verify_pae_chain, verify_prev_pae_chain_link,
    GENESIS_PREV_PAE_SHA256, LOUNGE_INBOX_PAYLOAD_TYPE,
};
use qor_verify_core::jcs_v2::{
    parse_u64_decimal_str, validate_ascii_keys_v2, validate_decimal_u64_fields_v2,
    validate_outbox_payload_v2,
};
use qor_verify_core::kel_v2::{
    bind_outbox_kel_seq, detect_outbox_kel_duplicity, kel_event_digest, OutboxKelBinding,
    MAX_KEL_DUPLICITY_SCAN,
};
use qor_verify_core::merkle_v2::merkle_root;
use qor_verify_core::session_v2::{outbox_fold_digest, SessionVerifierV2};
use qor_verify_core::verdict_v2::{
    grade_outbox_chain, map_outbox_fault, AnchorOutcome, OutboxFault, VerdictCode,
};
use qor_verify_core::VerifyError;

fn hex32(b: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &byte in b {
        s.push(HEX[(byte >> 4) as usize] as char);
        s.push(HEX[(byte & 0x0f) as usize] as char);
    }
    s
}

fn make_outbox_payload(
    epoch_hop_seq: &str,
    head_sha: &str,
    host_epoch: &str,
    kel_seq: &str,
    prev_pae_hex: &str,
    seat: &str,
    tree_sha256_hex: &str,
) -> Vec<u8> {
    format!(
        "{{\"epoch_hop_seq\":\"{epoch_hop_seq}\",\"head_sha\":\"{head_sha}\",\"host_epoch\":\"{host_epoch}\",\"kel_seq\":\"{kel_seq}\",\"prev_pae_sha256\":\"{prev_pae_hex}\",\"schema\":\"qor.lounge.inbox.v1\",\"seat\":\"{seat}\",\"tree_sha256\":\"{tree_sha256_hex}\"}}"
    )
    .into_bytes()
}

fn hybrid_pub_b64u(fill: u8) -> String {
    // 1984-byte RFC 10073 composite public key, unpadded base64url.
    let raw = vec![fill; 1984];
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let (chunks, rem) = raw.as_chunks::<3>();
    for c in chunks {
        let v = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | c[2] as u32;
        out.push(A[(v >> 18) as usize & 63] as char);
        out.push(A[(v >> 12) as usize & 63] as char);
        out.push(A[(v >> 6) as usize & 63] as char);
        out.push(A[v as usize & 63] as char);
    }
    if rem.len() == 1 {
        let v = (rem[0] as u32) << 16;
        out.push(A[(v >> 18) as usize & 63] as char);
        out.push(A[(v >> 12) as usize & 63] as char);
    } else if rem.len() == 2 {
        let v = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
        out.push(A[(v >> 18) as usize & 63] as char);
        out.push(A[(v >> 12) as usize & 63] as char);
        out.push(A[(v >> 6) as usize & 63] as char);
    }
    out
}

fn make_kel_event(
    event_type: &str,
    prev_hex: &str,
    scid: &str,
    seq: u64,
    pub_b64u: &str,
    next_digest_hex: &str,
) -> Vec<u8> {
    format!(
        "{{\"current_keys\":[{{\"alg\":\"mldsa65-ed25519-sha512\",\"pub_b64u\":\"{pub_b64u}\"}}],\"current_threshold\":\"1\",\"event_type\":\"{event_type}\",\"next_key_digests\":[\"sha256:{next_digest_hex}\"],\"next_threshold\":\"1\",\"prev_event_sha256\":\"{prev_hex}\",\"schema\":\"qorhub.kel.v2\",\"scid\":\"{scid}\",\"seq\":{seq}}}"
    )
    .into_bytes()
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
    blob.extend_from_slice(&[0u8; 64]); // forged all-zero signature
    format!("{body_text}\u{2014} {} {}\n", w.key_name, b64_encode(&blob))
}

#[test]
fn w1_sc_02_synthetic_split_view_same_seat_epoch_hop_seq_distinct_tree_sha256() {
    let ptype = LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes();
    let genesis_hex = hex32(&GENESIS_PREV_PAE_SHA256);
    let kel_digest = [0x99u8; 32];
    let tree_a = [0x11u8; 32];
    let tree_b = [0x22u8; 32];

    let payload_a = make_outbox_payload(
        "7",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "3",
        "1",
        &genesis_hex,
        "builder-a",
        &hex32(&tree_a),
    );
    let payload_b = make_outbox_payload(
        "7",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "3",
        "1",
        &genesis_hex,
        "builder-a",
        &hex32(&tree_b),
    );
    let pae_a = pae_sha256(ptype, &payload_a);
    let pae_b = pae_sha256(ptype, &payload_b);

    let env_a = OutboxEnvelopeSummary {
        seat: "builder-a".to_string(),
        host_epoch: 3,
        epoch_hop_seq: 7,
        kel_seq: 1,
        kel_event_sha256: kel_digest,
        prev_pae_sha256: GENESIS_PREV_PAE_SHA256,
        tree_sha256: tree_a,
        pae_sha256: pae_a,
        envelope_bytes: payload_a.clone(),
    };
    let env_b = OutboxEnvelopeSummary {
        seat: "builder-a".to_string(),
        host_epoch: 3,
        epoch_hop_seq: 7,
        kel_seq: 1,
        kel_event_sha256: kel_digest,
        prev_pae_sha256: GENESIS_PREV_PAE_SHA256,
        tree_sha256: tree_b,
        pae_sha256: pae_b,
        envelope_bytes: payload_b.clone(),
    };

    let err = check_outbox_split_view(&[env_a, env_b])
        .expect_err("split-view at same (seat, host_epoch, epoch_hop_seq) must fail");
    let OutboxSplitViewError::Conflict(err) = err else {
        panic!("expected dual-envelope conflict, got {err:?}");
    };
    assert_eq!(err.kind, SplitViewKind::EpochHopEquivocation);
    assert_eq!(err.verdict_code(), VerdictCode::FailRollbackDetected);
    assert_eq!(err.seat, "builder-a");
    assert_eq!(err.first.envelope_bytes, payload_a);
    assert_eq!(err.second.envelope_bytes, payload_b);
    assert_eq!(err.first.tree_sha256, tree_a);
    assert_eq!(err.second.tree_sha256, tree_b);

    let graded = grade_outbox_chain(
        true,
        AnchorOutcome::Absent,
        false,
        OutboxFault::SplitViewEquivocation,
    );
    assert_eq!(graded, VerdictCode::FailRollbackDetected);
    assert_eq!(graded.name(), "FAIL_ROLLBACK_DETECTED");
}

#[test]
fn w1_sc_02_synthetic_split_view_same_prev_pae_fork_detected() {
    let ptype = LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes();
    let parent_pae = [0x55u8; 32];
    let kel_digest = [0x88u8; 32];
    let tree_a = [0x61u8; 32];
    let tree_b = [0x62u8; 32];

    let payload_a = make_outbox_payload(
        "1",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "2",
        "0",
        &hex32(&parent_pae),
        "seat-b",
        &hex32(&tree_a),
    );
    let payload_b = make_outbox_payload(
        "2",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "2",
        "0",
        &hex32(&parent_pae),
        "seat-b",
        &hex32(&tree_b),
    );
    let pae_a = pae_sha256(ptype, &payload_a);
    let pae_b = pae_sha256(ptype, &payload_b);

    let env_a = OutboxEnvelopeSummary {
        seat: "seat-b".to_string(),
        host_epoch: 2,
        epoch_hop_seq: 1,
        kel_seq: 0,
        kel_event_sha256: kel_digest,
        prev_pae_sha256: parent_pae,
        tree_sha256: tree_a,
        pae_sha256: pae_a,
        envelope_bytes: payload_a.clone(),
    };
    let env_b = OutboxEnvelopeSummary {
        seat: "seat-b".to_string(),
        host_epoch: 2,
        epoch_hop_seq: 2,
        kel_seq: 0,
        kel_event_sha256: kel_digest,
        prev_pae_sha256: parent_pae,
        tree_sha256: tree_b,
        pae_sha256: pae_b,
        envelope_bytes: payload_b.clone(),
    };

    let err = check_outbox_split_view(&[env_a, env_b])
        .expect_err("two distinct envelopes claiming same (seat, prev_pae_sha256) must fail");
    let OutboxSplitViewError::Conflict(err) = err else {
        panic!("expected dual-envelope conflict, got {err:?}");
    };
    assert_eq!(err.kind, SplitViewKind::PrevPaeFork);
    assert_eq!(err.verdict_code(), VerdictCode::FailRollbackDetected);
    assert_eq!(err.first.envelope_bytes, payload_a);
    assert_eq!(err.second.envelope_bytes, payload_b);
}

#[test]
fn w1_sc_02_synthetic_split_view_same_kel_seq_distinct_kel_event_sha256() {
    let ptype = LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes();
    let tree_a = [0x33u8; 32];
    let tree_b = [0x44u8; 32];
    let kel_ev_a = [0xaa; 32];
    let kel_ev_b = [0xbb; 32];

    let payload_a = make_outbox_payload(
        "10",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "4",
        "5",
        &hex32(&[0x01; 32]),
        "builder-b",
        &hex32(&tree_a),
    );
    let payload_b = make_outbox_payload(
        "11",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "4",
        "5",
        &hex32(&[0x02; 32]),
        "builder-b",
        &hex32(&tree_b),
    );
    let pae_a = pae_sha256(ptype, &payload_a);
    let pae_b = pae_sha256(ptype, &payload_b);

    let env_a = OutboxEnvelopeSummary {
        seat: "builder-b".to_string(),
        host_epoch: 4,
        epoch_hop_seq: 10,
        kel_seq: 5,
        kel_event_sha256: kel_ev_a,
        prev_pae_sha256: [0x01; 32],
        tree_sha256: tree_a,
        pae_sha256: pae_a,
        envelope_bytes: payload_a.clone(),
    };
    let env_b = OutboxEnvelopeSummary {
        seat: "builder-b".to_string(),
        host_epoch: 4,
        epoch_hop_seq: 11,
        kel_seq: 5,
        kel_event_sha256: kel_ev_b,
        prev_pae_sha256: [0x02; 32],
        tree_sha256: tree_b,
        pae_sha256: pae_b,
        envelope_bytes: payload_b.clone(),
    };

    let conflict = check_outbox_split_view(&[env_a, env_b])
        .expect_err("KEL equivocation at same (seat, kel_seq) with distinct kel_event_sha256 must fail");
    let OutboxSplitViewError::Conflict(conflict) = conflict else {
        panic!("expected dual-envelope conflict, got {conflict:?}");
    };
    assert_eq!(conflict.kind, SplitViewKind::KelSeqEquivocation);
    assert_eq!(conflict.verdict_code(), VerdictCode::FailKelDuplicity);
    assert_eq!(conflict.first.envelope_bytes, payload_a);
    assert_eq!(conflict.second.envelope_bytes, payload_b);

    let obs_a =
        OutboxKelBinding::new(b"did:webvh:builder-b", 5, kel_ev_a, tree_a, pae_a).unwrap();
    let obs_b =
        OutboxKelBinding::new(b"did:webvh:builder-b", 5, kel_ev_b, tree_b, pae_b).unwrap();
    let ev = detect_outbox_kel_duplicity(&[obs_a, obs_b])
        .unwrap()
        .expect("must return KelDuplicityEvidence");
    assert_eq!(ev.scid_bytes(), b"did:webvh:builder-b");
    assert_eq!(ev.kel_seq, 5);
    assert_eq!(ev.first_kel_event_sha256, kel_ev_a);
    assert_eq!(ev.second_kel_event_sha256, kel_ev_b);
    assert_eq!(ev.first_tree_sha256, tree_a);
    assert_eq!(ev.second_tree_sha256, tree_b);
    assert_eq!(ev.first_pae_sha256, pae_a);
    assert_eq!(ev.second_pae_sha256, pae_b);

    let graded = grade_outbox_chain(
        true,
        AnchorOutcome::Absent,
        false,
        OutboxFault::KelDuplicity,
    );
    assert_eq!(graded, VerdictCode::FailKelDuplicity);
    assert_eq!(graded.name(), "FAIL_KEL_DUPLICITY");
}

#[test]
fn block2_valid_three_hop_same_kel_seq_chain_passes_split_view_and_kel_duplicity() {
    let ptype = LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes();
    let active_kel_digest = [0x77u8; 32];
    let trees = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];

    let p0 = make_outbox_payload(
        "0",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "1",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "seat-a",
        &hex32(&trees[0]),
    );
    let d0 = pae_sha256(ptype, &p0);
    let p1 = make_outbox_payload(
        "1",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "1",
        &hex32(&d0),
        "seat-a",
        &hex32(&trees[1]),
    );
    let d1 = pae_sha256(ptype, &p1);
    let p2 = make_outbox_payload(
        "2",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "1",
        &hex32(&d1),
        "seat-a",
        &hex32(&trees[2]),
    );
    let d2 = pae_sha256(ptype, &p2);

    let envs = [
        OutboxEnvelopeSummary {
            seat: "seat-a".to_string(),
            host_epoch: 1,
            epoch_hop_seq: 0,
            kel_seq: 1,
            kel_event_sha256: active_kel_digest,
            prev_pae_sha256: GENESIS_PREV_PAE_SHA256,
            tree_sha256: trees[0],
            pae_sha256: d0,
            envelope_bytes: p0,
        },
        OutboxEnvelopeSummary {
            seat: "seat-a".to_string(),
            host_epoch: 1,
            epoch_hop_seq: 1,
            kel_seq: 1,
            kel_event_sha256: active_kel_digest,
            prev_pae_sha256: d0,
            tree_sha256: trees[1],
            pae_sha256: d1,
            envelope_bytes: p1,
        },
        OutboxEnvelopeSummary {
            seat: "seat-a".to_string(),
            host_epoch: 1,
            epoch_hop_seq: 2,
            kel_seq: 1,
            kel_event_sha256: active_kel_digest,
            prev_pae_sha256: d1,
            tree_sha256: trees[2],
            pae_sha256: d2,
            envelope_bytes: p2,
        },
    ];
    check_outbox_split_view(&envs)
        .expect("valid 3-hop chain under the same active kel_seq must pass");

    let obs = [
        OutboxKelBinding::new(b"did:webvh:seat-a", 1, active_kel_digest, trees[0], d0).unwrap(),
        OutboxKelBinding::new(b"did:webvh:seat-a", 1, active_kel_digest, trees[1], d1).unwrap(),
        OutboxKelBinding::new(b"did:webvh:seat-a", 1, active_kel_digest, trees[2], d2).unwrap(),
    ];
    assert_eq!(detect_outbox_kel_duplicity(&obs), Ok(None));
}

#[test]
fn block1_forged_c2sp_cosignature_rejected_and_real_signed_checkpoint_anchored() {
    let origin = "qorhub.example/outbox";
    let root = [0x42u8; 32];
    let sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let (signed_cp, witness) =
        sign_ed25519_checkpoint(origin, 3, &root, "witness-ed-1", &sk, 1_798_000_000);
    let forged_cp = forge_ed25519_checkpoint(origin, 3, &root, &witness, 1_798_000_000);

    // Negative control (BLOCK-1): forged all-zero Ed25519 cosignature with valid key_id
    // MUST NOT pass as AnchoredMatched.
    let forged_status = cross_check_outbox_checkpoint(
        &root,
        3,
        std::slice::from_ref(&forged_cp),
        origin,
        std::slice::from_ref(&witness),
        1,
    )
    .unwrap();
    assert_eq!(forged_status, OutboxCheckpointStatus::RootMatchedUnwitnessed);
    assert_eq!(forged_status.to_anchor_outcome(), AnchorOutcome::Failed);
    assert_eq!(
        grade_outbox_chain(
            true,
            forged_status.to_anchor_outcome(),
            false,
            OutboxFault::None,
        ),
        VerdictCode::FailAnchorQuorumUnmet
    );

    // Positive control (BLOCK-1): real cryptographically signed checkpoint passes quorum.
    let valid_status = cross_check_outbox_checkpoint(
        &root,
        3,
        std::slice::from_ref(&signed_cp),
        origin,
        std::slice::from_ref(&witness),
        1,
    )
    .unwrap();
    assert_eq!(valid_status, OutboxCheckpointStatus::AnchoredMatched);
    assert_eq!(valid_status.to_anchor_outcome(), AnchorOutcome::Verified);
    assert_eq!(
        grade_outbox_chain(
            true,
            valid_status.to_anchor_outcome(),
            false,
            OutboxFault::None,
        ),
        VerdictCode::VerifiedAnchoredPq
    );

    // SHOULD-1: checkpoint 0 has forged/unwitnessed sig, checkpoint 1 has valid quorum -> AnchoredMatched.
    let mixed_status = cross_check_outbox_checkpoint(
        &root,
        3,
        &[forged_cp, signed_cp],
        origin,
        &[witness],
        1,
    )
    .unwrap();
    assert_eq!(mixed_status, OutboxCheckpointStatus::AnchoredMatched);
}

#[test]
fn block3_fold_outbox_hop_rejects_wrong_payload_type_and_tree_sha256_mismatch() {
    let ptype = LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes();
    let real_tree = [0x12u8; 32];
    let wrong_tree = [0x99u8; 32];
    let payload = make_outbox_payload(
        "0",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "seat-a",
        &hex32(&real_tree),
    );

    let mut sv = SessionVerifierV2::new();
    // Wrong payload_type rejected with SchemaError.
    assert_eq!(
        sv.fold_outbox_hop(b"application/vnd.qorhub.session.v2+json", &payload, &real_tree),
        Err(VerifyError::SchemaError)
    );
    // Caller-supplied tree_sha256 disagrees with payload's tree_sha256 -> PrevHashMismatch.
    assert_eq!(
        sv.fold_outbox_hop(ptype, &payload, &wrong_tree),
        Err(VerifyError::PrevHashMismatch)
    );
    // Missing tree_sha256 field in payload rejected with SchemaError.
    let missing_tree = br#"{"epoch_hop_seq":"0","head_sha":"4dd5ca58a7536ced3963786684f5824effaeb298","host_epoch":"1","kel_seq":"0","schema":"qor.lounge.inbox.v1","seat":"seat-a"}"#;
    assert_eq!(
        sv.fold_outbox_hop(ptype, missing_tree, &real_tree),
        Err(VerifyError::SchemaError)
    );
    assert_eq!(sv.hop_count(), 0);
    assert_eq!(sv.outbox_count(), 0);
}

#[test]
fn jcs_v2_enforces_7bit_ascii_keys_decimal_u64_and_should4_seat_head_tree() {
    let valid_sha1 = make_outbox_payload(
        "18446744073709551615",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "0",
        "42",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "seat-a",
        &hex32(&[0xab; 32]),
    );
    validate_outbox_payload_v2(&valid_sha1).expect("40-hex head_sha + u64::MAX must pass");

    let valid_sha256 = make_outbox_payload(
        "0",
        &hex32(&[0xcd; 32]),
        "1",
        "0",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "builder-b",
        &hex32(&[0xab; 32]),
    );
    validate_outbox_payload_v2(&valid_sha256).expect("64-hex head_sha must pass");

    assert_eq!(parse_u64_decimal_str(b"\"0\""), Ok(0));
    assert_eq!(parse_u64_decimal_str(b"\"18446744073709551615\""), Ok(u64::MAX));
    assert_eq!(
        parse_u64_decimal_str(b"\"18446744073709551616\""),
        Err(VerifyError::IntOutOfRange)
    );
    assert_eq!(parse_u64_decimal_str(b"\"01\""), Err(VerifyError::SchemaError));
    assert_eq!(parse_u64_decimal_str(b"42"), Err(VerifyError::SchemaError));

    // SHOULD-4 negative controls: empty/space seat, malformed/uppercase head_sha, bad tree_sha256.
    let bad_seat = make_outbox_payload(
        "0",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "",
        &hex32(&[0xab; 32]),
    );
    assert_eq!(validate_outbox_payload_v2(&bad_seat), Err(VerifyError::SchemaError));

    let bad_head_sha = make_outbox_payload(
        "0",
        "4DD5CA58A7536CED3963786684F5824EFFAEB298", // uppercase rejected
        "1",
        "0",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "seat-a",
        &hex32(&[0xab; 32]),
    );
    assert_eq!(validate_outbox_payload_v2(&bad_head_sha), Err(VerifyError::SchemaError));

    let short_tree = make_outbox_payload(
        "0",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "seat-a",
        "deadbeef",
    );
    assert_eq!(validate_outbox_payload_v2(&short_tree), Err(VerifyError::SchemaError));

    // Reject non-7-bit-ASCII key (escaped or raw UTF-8).
    let non_ascii_key = br#"{"a":[{"caf\u00e9":"1"}]}"#;
    assert_eq!(validate_ascii_keys_v2(non_ascii_key), Err(VerifyError::SchemaError));
    let raw_utf8_key = "{\"a\":[{\"café\":\"1\"}]}".as_bytes();
    assert_eq!(validate_ascii_keys_v2(raw_utf8_key), Err(VerifyError::SchemaError));

    // Reject bare integer counter or null counter.
    let bare_int = br#"{"epoch_hop_seq":7,"head_sha":"4dd5ca58a7536ced3963786684f5824effaeb298","host_epoch":"0","kel_seq":"1","schema":"qor.lounge.inbox.v1","seat":"seat-a","tree_sha256":"abababababababababababababababababababababababababababababababab"}"#;
    assert_eq!(validate_outbox_payload_v2(bare_int), Err(VerifyError::SchemaError));
    let null_counter = br#"{"epoch_hop_seq":null,"host_epoch":"0","kel_seq":"1"}"#;
    assert_eq!(
        validate_decimal_u64_fields_v2(null_counter, &["epoch_hop_seq"]),
        Err(VerifyError::SchemaError)
    );
}

#[test]
fn dsse_v2_prev_pae_sha256_chaining_and_legacy_compat() {
    let ptype = LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes();
    let p0 = make_outbox_payload(
        "0",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "seat-b",
        &hex32(&[0x01; 32]),
    );
    let d0 = pae_sha256(ptype, &p0);
    let p1 = make_outbox_payload(
        "1",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&d0),
        "seat-b",
        &hex32(&[0x02; 32]),
    );
    let d1 = pae_sha256(ptype, &p1);
    let p2 = make_outbox_payload(
        "2",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&d1),
        "seat-b",
        &hex32(&[0x03; 32]),
    );
    let d2 = pae_sha256(ptype, &p2);

    let tip = verify_pae_chain(&[(ptype, &p0), (ptype, &p1), (ptype, &p2)])
        .expect("3-hop prev_pae_sha256 chain must pass");
    assert_eq!(tip, d2);

    let mut bad_p1 = p1.clone();
    let pos = bad_p1.windows(64).position(|w| w == hex32(&d0).as_bytes()).unwrap();
    bad_p1[pos] = if bad_p1[pos] == b'a' { b'b' } else { b'a' };
    assert_eq!(
        verify_prev_pae_chain_link(ptype, &bad_p1, Some(&d0)),
        Err(VerifyError::PrevHashMismatch)
    );
    assert_eq!(
        verify_prev_pae_chain_link(ptype, &p1, None),
        Err(VerifyError::PrevHashMismatch)
    );

    let legacy = br#"{"schema":"qor.session.v2","seq":0}"#;
    assert_eq!(extract_prev_pae_sha256(legacy), Ok(None));
}

#[test]
fn kel_v2_bind_outbox_kel_seq_two_tier_prerotation_and_scan_cap() {
    let scid = "did:webvh:qorhub-seat-a";
    let ev0 = make_kel_event(
        "inception",
        &hex32(&[0u8; 32]),
        scid,
        0,
        &hybrid_pub_b64u(0xaa),
        &hex32(&[0xaa; 32]),
    );
    let mut scratch = [0u8; 8192];
    let d0 = kel_event_digest(&ev0, &mut scratch).unwrap();
    let ev1 = make_kel_event(
        "rotation",
        &hex32(&d0),
        scid,
        1,
        &hybrid_pub_b64u(0xbb),
        &hex32(&[0xbb; 32]),
    );

    assert_eq!(bind_outbox_kel_seq(&[&ev0, &ev1], scid.as_bytes(), 0), Ok(1));
    assert_eq!(bind_outbox_kel_seq(&[&ev0, &ev1], scid.as_bytes(), 1), Ok(1));
    assert_eq!(
        bind_outbox_kel_seq(&[&ev0, &ev1], scid.as_bytes(), 2),
        Err(VerifyError::SeqGap)
    );
    assert_eq!(
        bind_outbox_kel_seq(&[&ev0, &ev1], b"did:webvh:other-seat", 0),
        Err(VerifyError::RoleKeyMismatch)
    );

    let ev1_fork = make_kel_event(
        "rotation",
        &hex32(&d0),
        scid,
        1,
        &hybrid_pub_b64u(0xcc),
        &hex32(&[0xcc; 32]),
    );
    assert_eq!(
        bind_outbox_kel_seq(&[&ev0, &ev1, &ev1_fork], scid.as_bytes(), 1),
        Err(VerifyError::PrevHashMismatch)
    );

    // SHOULD-3: cap enforced on detect_outbox_kel_duplicity.
    let item =
        OutboxKelBinding::new(scid.as_bytes(), 0, d0, [0x01; 32], [0x02; 32]).unwrap();
    let oversized = vec![item; MAX_KEL_DUPLICITY_SCAN + 1];
    assert_eq!(
        detect_outbox_kel_duplicity(&oversized),
        Err(VerifyError::BufferTooSmall)
    );
}

#[test]
fn session_v2_folds_outbox_hops_into_merkle_root_and_rejects_rollback() {
    let ptype = LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes();
    let t0 = [0x10u8; 32];
    let t1 = [0x20u8; 32];
    let t2 = [0x30u8; 32];

    let p0 = make_outbox_payload(
        "0",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&GENESIS_PREV_PAE_SHA256),
        "seat-a",
        &hex32(&t0),
    );
    let d0 = pae_sha256(ptype, &p0);
    let p1 = make_outbox_payload(
        "1",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&d0),
        "seat-a",
        &hex32(&t1),
    );
    let d1 = pae_sha256(ptype, &p1);
    let p2 = make_outbox_payload(
        "0",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "2",
        "0",
        &hex32(&d1),
        "seat-a",
        &hex32(&t2),
    );
    let d2 = pae_sha256(ptype, &p2);

    let mut sv = SessionVerifierV2::new();
    let (got0, due0) = sv.fold_outbox_hop(ptype, &p0, &t0).unwrap();
    let (got1, due1) = sv.fold_outbox_hop(ptype, &p1, &t1).unwrap();
    let (got2, due2) = sv.fold_outbox_hop(ptype, &p2, &t2).unwrap();
    assert_eq!((got0, got1, got2), (d0, d1, d2));
    assert!(!due0 && !due1 && !due2);
    assert_eq!(sv.hop_count(), 3);
    assert_eq!(sv.outbox_count(), 3);
    assert_eq!(sv.last_outbox_pae(), Some(d2));
    assert_eq!(sv.last_epoch_cursor(), Some((2, 0)));

    let expected_leaves = [
        outbox_fold_digest(&d0, 1, 0, &t0),
        outbox_fold_digest(&d1, 1, 1, &t1),
        outbox_fold_digest(&d2, 2, 0, &t2),
    ];
    let expected_root = merkle_root(&expected_leaves).unwrap();
    assert_eq!(sv.merkle_root(), expected_root);

    let p_rollback_epoch = make_outbox_payload(
        "2",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "1",
        "0",
        &hex32(&d2),
        "seat-a",
        &hex32(&[0x40; 32]),
    );
    assert_eq!(
        sv.fold_outbox_hop(ptype, &p_rollback_epoch, &[0x40; 32]),
        Err(VerifyError::SeqGap)
    );
    let p_gap_seq = make_outbox_payload(
        "2",
        "4dd5ca58a7536ced3963786684f5824effaeb298",
        "2",
        "0",
        &hex32(&d2),
        "seat-a",
        &hex32(&[0x41; 32]),
    );
    assert_eq!(
        sv.fold_outbox_hop(ptype, &p_gap_seq, &[0x41; 32]),
        Err(VerifyError::SeqGap)
    );

    let status = cross_check_outbox_checkpoint(&expected_root, 3, &[], "qorhub.example/outbox", &[], 0)
        .unwrap();
    assert_eq!(status, OutboxCheckpointStatus::Unanchored);
    assert_eq!(
        grade_outbox_chain(true, status.to_anchor_outcome(), false, OutboxFault::None),
        VerdictCode::CryptographicChainValidUnanchored
    );

    let fake_root = [0xffu8; 32];
    let fake_sig = b64_encode(&[0u8; 76]);
    let bad_cp = format!(
        "qorhub.example/outbox\n3\n{}\n\u{2014} witness-a {}\n",
        b64_encode(&fake_root),
        fake_sig
    );
    assert_eq!(
        cross_check_outbox_checkpoint(
            &expected_root,
            3,
            &[bad_cp],
            "qorhub.example/outbox",
            &[],
            1,
        ),
        Err(VerifyError::PrevHashMismatch)
    );
}

#[test]
fn w1_sc_03_verdict_v2_all_16_codes_stable_and_fault_mappings_exact() {
    assert_eq!(VerdictCode::ALL.len(), 16);
    assert_eq!(VerdictCode::ALL[0], VerdictCode::VerifiedAnchoredPq);
    assert_eq!(VerdictCode::ALL[2], VerdictCode::CryptographicChainValidUnanchored);
    assert_eq!(VerdictCode::ALL[11], VerdictCode::FailRollbackDetected);
    assert_eq!(VerdictCode::ALL[12], VerdictCode::FailKelDuplicity);
    assert_eq!(VerdictCode::ALL[15], VerdictCode::FailAnchorQuorumUnmet);

    assert_eq!(map_outbox_fault(OutboxFault::None), None);
    assert_eq!(
        map_outbox_fault(OutboxFault::EpochHopRollback),
        Some(VerdictCode::FailRollbackDetected)
    );
    assert_eq!(
        map_outbox_fault(OutboxFault::SplitViewEquivocation),
        Some(VerdictCode::FailRollbackDetected)
    );
    assert_eq!(
        map_outbox_fault(OutboxFault::KelDuplicity),
        Some(VerdictCode::FailKelDuplicity)
    );
    assert_eq!(
        map_outbox_fault(OutboxFault::SignatureInvalid),
        Some(VerdictCode::FailSigInvalid)
    );
    assert_eq!(
        map_outbox_fault(OutboxFault::NonCanonicalJcs),
        Some(VerdictCode::FailNonCanonicalJcs)
    );
}

#[test]
fn should_a_check_outbox_split_view_scan_cap_fails_closed() {
    let item = OutboxEnvelopeSummary {
        seat: "seat-a".to_string(),
        host_epoch: 1,
        epoch_hop_seq: 0,
        kel_seq: 0,
        kel_event_sha256: [0x11; 32],
        prev_pae_sha256: GENESIS_PREV_PAE_SHA256,
        tree_sha256: [0x22; 32],
        pae_sha256: [0x33; 32],
        envelope_bytes: b"scan-cap".to_vec(),
    };
    let at_cap = vec![item.clone(); MAX_SPLIT_VIEW_SCAN];
    check_outbox_split_view(&at_cap).expect("identical envelopes at the scan cap must pass");

    let oversized = vec![item; MAX_SPLIT_VIEW_SCAN + 1];
    let err = check_outbox_split_view(&oversized)
        .expect_err("envelope count above MAX_SPLIT_VIEW_SCAN must fail closed");
    assert_eq!(
        err,
        OutboxSplitViewError::ScanCapExceeded {
            actual: MAX_SPLIT_VIEW_SCAN + 1,
            limit: MAX_SPLIT_VIEW_SCAN,
        }
    );
    assert_eq!(err.verdict_code(), None);
    assert_eq!(err.kernel_error(), VerifyError::BufferTooSmall);
}

#[test]
fn should1_cross_check_outbox_checkpoint_requires_matching_origin() {
    let origin = "qorhub.example/outbox";
    let root = [0x42u8; 32];
    let sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let (signed_cp, witness) =
        sign_ed25519_checkpoint(origin, 3, &root, "witness-ed-1", &sk, 1_798_000_000);

    assert_eq!(
        cross_check_outbox_checkpoint(
            &root,
            3,
            std::slice::from_ref(&signed_cp),
            "",
            std::slice::from_ref(&witness),
            1,
        ),
        Err(VerifyError::SchemaError)
    );
    assert_eq!(
        cross_check_outbox_checkpoint(
            &root,
            3,
            std::slice::from_ref(&signed_cp),
            "foreign.example/outbox",
            std::slice::from_ref(&witness),
            1,
        ),
        Err(VerifyError::SchemaError)
    );
    assert_eq!(
        cross_check_outbox_checkpoint(
            &root,
            0,
            std::slice::from_ref(&signed_cp),
            origin,
            std::slice::from_ref(&witness),
            1
        ),
        Err(VerifyError::SchemaError)
    );
    assert_eq!(
        cross_check_outbox_checkpoint(
            &root,
            3,
            std::slice::from_ref(&signed_cp),
            origin,
            std::slice::from_ref(&witness),
            1,
        ),
        Ok(OutboxCheckpointStatus::AnchoredMatched)
    );
}
