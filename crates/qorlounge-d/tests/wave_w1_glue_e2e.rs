//! Wave W1 glue: `qor-lounge-a2a` + `qorlounge-d` + `qor-anchor` +
//! `qor-verify-core` on a multi-hop signed Git outbox chain.

use ed25519_dalek::{Signer, SigningKey};
use qor_anchor::outbox_anchor::verify_pr_outbox_checkpoints;
use qor_lounge_a2a::outbox::{
    build_dsse_envelope, inbox_pae_bytes, verify_outbox_envelope, InboxMessageV1, OutboxError,
    OutboxIngestLog, GENESIS_PREV_PAE_SHA256,
};
use qor_lounge_a2a::PinnedKey;
use qor_verify_core::anchor_v2::{
    b64_encode, compute_key_id, ed25519_cosigned_message, TrustedWitness, SIG_TYPE_ED25519,
};
use qor_verify_core::verdict_v2::VerdictCode;
use qor_verify_core::AlgorithmId;
use qorlounge_d::git_outbox::{GitOutboxTransport, PublishEnvelopeParams};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const HEAD_SHA: &str = "5e23eb9ef4a7a9e0d84f6260487f25e48de742ac";
const TREE_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TREE_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BODY_SHA: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const ORIGIN: &str = "qorhub.dev/outbox/v2";

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("qor-w1-glue-{label}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn signer(seed: u8, keyid: &str) -> (SigningKey, BTreeMap<String, PinnedKey>) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let mut map = BTreeMap::new();
    map.insert(
        keyid.to_string(),
        PinnedKey {
            alg: AlgorithmId::Ed25519Strict,
            public_key: sk.verifying_key().to_bytes().to_vec(),
        },
    );
    (sk, map)
}

struct HopSpec<'a> {
    sk: &'a SigningKey,
    keyid: &'a str,
    seat: &'a str,
    recipient: &'a str,
    prev: &'a str,
    epoch: u64,
    hop: u64,
    kel_seq: u64,
    tree: &'a str,
}

fn signed_hop(spec: HopSpec<'_>) -> (Vec<u8>, String) {
    let msg = InboxMessageV1 {
        seat: spec.seat.to_string(),
        recipient_seat: spec.recipient.to_string(),
        message_kind: "HANDOFF".to_string(),
        prev_pae_sha256: spec.prev.to_string(),
        host_epoch: spec.epoch,
        epoch_hop_seq: spec.hop,
        kel_seq: spec.kel_seq,
        head_sha: HEAD_SHA.to_string(),
        tree_sha256: spec.tree.to_string(),
        body_sha256: BODY_SHA.to_string(),
        blob_refs: Vec::new(),
        sender_scid: Some("did:webvh:seat-a".to_string()),
        witnessed_taints: Vec::new(),
    };
    let payload = msg.to_canonical_json().unwrap();
    let pae = inbox_pae_bytes(&payload).unwrap();
    let sig = spec.sk.sign(&pae).to_bytes();
    let raw = build_dsse_envelope(&payload, AlgorithmId::Ed25519Strict, spec.keyid, &sig).unwrap();
    (raw, msg.pae_sha256_hex().unwrap())
}

fn publish_params<'a>(seat: &'a str, raw: &'a [u8]) -> PublishEnvelopeParams<'a> {
    PublishEnvelopeParams {
        seat,
        raw_envelope: raw,
        sibling_blobs: &[],
        author_name: "ConWan30",
        author_email: "218774523+ConWan30@users.noreply.github.com",
    }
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
    let body_text = format!("{origin}\n{tree_size}\n{}\n", b64_encode(root));
    let msg = ed25519_cosigned_message(ts, &body_text);
    let sig = sk.sign(&msg).to_bytes();
    let kid = compute_key_id(witness_name, SIG_TYPE_ED25519, &pk).unwrap();
    let mut blob = Vec::with_capacity(4 + 8 + 64);
    blob.extend_from_slice(&kid);
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&sig);
    (
        format!("{body_text}\u{2014} {witness_name} {}\n", b64_encode(&blob)),
        w,
    )
}

fn forge_ed25519_checkpoint(
    origin: &str,
    tree_size: u64,
    root: &[u8; 32],
    w: &TrustedWitness,
    ts: u64,
) -> String {
    let body_text = format!("{origin}\n{tree_size}\n{}\n", b64_encode(root));
    let kid = compute_key_id(&w.key_name, SIG_TYPE_ED25519, &w.public_key).unwrap();
    let mut blob = Vec::with_capacity(4 + 8 + 64);
    blob.extend_from_slice(&kid);
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&[0u8; 64]);
    format!("{body_text}\u{2014} {} {}\n", w.key_name, b64_encode(&blob))
}

#[test]
fn wave_w1_glue_multi_hop_unanchored_anchored_and_fail_closed() {
    let root = temp_dir("e2e");
    let remote = root.join("remote.git");
    let bare_cache = root.join("cache.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "--quiet", remote.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let (sk, keys) = signer(0x91, "kid-seat-a-e2e");
    let (raw0, pae0) = signed_hop(HopSpec {
        sk: &sk,
        keyid: "kid-seat-a-e2e",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: GENESIS_PREV_PAE_SHA256,
        epoch: 1,
        hop: 0,
        kel_seq: 0,
        tree: TREE_A,
    });
    GitOutboxTransport::publish_envelope(&remote, &publish_params("SEAT-A", &raw0)).unwrap();

    let (raw1, pae1) = signed_hop(HopSpec {
        sk: &sk,
        keyid: "kid-seat-a-e2e",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: &pae0,
        epoch: 1,
        hop: 1,
        kel_seq: 0,
        tree: TREE_A,
    });
    GitOutboxTransport::publish_envelope(&remote, &publish_params("SEAT-A", &raw1)).unwrap();

    let (raw2, _pae2) = signed_hop(HopSpec {
        sk: &sk,
        keyid: "kid-seat-a-e2e",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: &pae1,
        epoch: 1,
        hop: 2,
        kel_seq: 0,
        tree: TREE_A,
    });
    GitOutboxTransport::publish_envelope(&remote, &publish_params("SEAT-A", &raw2)).unwrap();

    let mut transport = GitOutboxTransport::open_bare(bare_cache).unwrap();
    let mut log = OutboxIngestLog::default();
    let outcomes = transport
        .fetch_and_ingest_seat(remote.to_str().unwrap(), "SEAT-A", &keys, &[], &mut log)
        .expect("multi-hop signed outbox ingest");
    assert_eq!(outcomes.len(), 3);
    assert_eq!(log.hop_count(), 3);
    for outcome in &outcomes {
        assert_eq!(
            outcome.verdict,
            VerdictCode::CryptographicChainValidUnanchored
        );
    }

    let unanchored = verify_pr_outbox_checkpoints(
        log.session_merkle_root().unwrap(),
        log.hop_count(),
        &[],
        ORIGIN,
        &[],
        0,
    )
    .expect("unanchored PR root");
    assert_eq!(
        unanchored.verdict,
        VerdictCode::CryptographicChainValidUnanchored
    );
    assert_eq!(
        log.check_checkpoints(&[], ORIGIN, &[], 0),
        Ok(VerdictCode::CryptographicChainValidUnanchored)
    );

    let witness_sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let (signed_cp, witness) = sign_ed25519_checkpoint(
        ORIGIN,
        log.hop_count(),
        &log.session_merkle_root().unwrap(),
        "witness-ed-e2e",
        &witness_sk,
        1_798_000_000,
    );
    let anchored = verify_pr_outbox_checkpoints(
        log.session_merkle_root().unwrap(),
        log.hop_count(),
        std::slice::from_ref(&signed_cp),
        ORIGIN,
        std::slice::from_ref(&witness),
        1,
    )
    .expect("real signed C2SP checkpoint");
    assert_eq!(anchored.verdict, VerdictCode::VerifiedAnchoredPq);
    assert_eq!(
        log.check_checkpoints(
            std::slice::from_ref(&signed_cp),
            ORIGIN,
            std::slice::from_ref(&witness),
            1
        ),
        Ok(VerdictCode::VerifiedAnchoredPq)
    );

    let forged_cp = forge_ed25519_checkpoint(
        ORIGIN,
        log.hop_count(),
        &log.session_merkle_root().unwrap(),
        &witness,
        1_798_000_000,
    );
    let forged = verify_pr_outbox_checkpoints(
        log.session_merkle_root().unwrap(),
        log.hop_count(),
        std::slice::from_ref(&forged_cp),
        ORIGIN,
        std::slice::from_ref(&witness),
        1,
    )
    .expect("forged cosignature is graded fail-closed");
    assert_eq!(forged.verdict, VerdictCode::FailAnchorQuorumUnmet);
    assert_eq!(
        log.check_checkpoints(
            std::slice::from_ref(&forged_cp),
            ORIGIN,
            std::slice::from_ref(&witness),
            1
        ),
        Ok(VerdictCode::FailAnchorQuorumUnmet)
    );

    // Synthetic split-view: second envelope at the same (epoch, hop) with a distinct tree.
    let (raw_split, _) = signed_hop(HopSpec {
        sk: &sk,
        keyid: "kid-seat-a-e2e",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: GENESIS_PREV_PAE_SHA256,
        epoch: 1,
        hop: 0,
        kel_seq: 0,
        tree: TREE_B,
    });
    let env_split = verify_outbox_envelope(&raw_split, &keys, Some("SEAT-A")).unwrap();
    let split_err = log
        .ingest(env_split, &[])
        .expect_err("synthetic split-view must fail closed");
    match split_err {
        OutboxError::EquivocationDetected(ev) => {
            assert_eq!(ev.verdict, VerdictCode::FailRollbackDetected);
            assert_eq!(ev.first_envelope, raw0);
            assert_eq!(ev.second_envelope, raw_split);
        }
        OutboxError::SeatQuarantined { verdict, .. } => {
            panic!("expected EquivocationDetected, seat already quarantined: {verdict:?}");
        }
        other => panic!("expected EquivocationDetected, got {other:?}"),
    }

    // Rollback on a fresh log: hop 0 then a rewritten genesis claiming hop 0 again
    // with a different prev is covered above; here a later hop with a stale prev
    // after the tip advanced must fail closed.
    let mut rollback_log = OutboxIngestLog::default();
    let env0 = verify_outbox_envelope(&raw0, &keys, Some("SEAT-A")).unwrap();
    rollback_log.ingest(env0, &[]).unwrap();
    let env1 = verify_outbox_envelope(&raw1, &keys, Some("SEAT-A")).unwrap();
    rollback_log.ingest(env1, &[]).unwrap();
    let (raw_rollback, _) = signed_hop(HopSpec {
        sk: &sk,
        keyid: "kid-seat-a-e2e",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: &pae0,
        epoch: 1,
        hop: 2,
        kel_seq: 0,
        tree: TREE_A,
    });
    let env_rb = verify_outbox_envelope(&raw_rollback, &keys, Some("SEAT-A")).unwrap();
    let rb_err = rollback_log
        .ingest(env_rb, &[])
        .expect_err("rollback prev_pae must fail closed");
    match rb_err {
        OutboxError::EquivocationDetected(ev) => {
            assert_eq!(ev.verdict, VerdictCode::FailRollbackDetected);
        }
        OutboxError::ChainBreak { expected, actual } => {
            assert_eq!(expected, pae1);
            assert_eq!(actual, pae0);
        }
        other => panic!("expected rollback fail-closed, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&root);
}
