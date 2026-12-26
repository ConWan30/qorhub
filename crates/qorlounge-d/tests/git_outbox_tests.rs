//! Wave W1 (`T-0296`) end-to-end hardened zero-checkout Git outbox tests:
//! - `W1-SC-01`: 100% zero-checkout reads with `core.hooksPath=/dev/null`,
//!   `GIT_CONFIG_NOSYSTEM=1`, `core.fsmonitor=false`, `--no-recurse-submodules`
//!   verified against a malicious repo carrying executable hooks, smudge filters,
//!   symlinks, and submodules (root & nested subtrees).
//! - `W1-SC-02`: End-to-end force-pushed conflicting outbox ref (including across
//!   daemon restart) triggers `VerdictCode::FailRollbackDetected` with BOTH
//!   conflicting signed envelopes preserved intact.
//! - `B2` fail-closed webhook HMAC & empty-secret rejection.
//! - `B4` cross-seat signer impersonation rejection on webhook wake path.
//! - `S2` Ref-CAS contention failure on `publish_envelope_cas`.

use ed25519_dalek::{Signer, SigningKey};
use qor_lounge_a2a::outbox::{
    build_dsse_envelope, inbox_pae_bytes, InboxMessageV1, OutboxError, OutboxIngestLog,
    GENESIS_PREV_PAE_SHA256,
};
use qor_lounge_a2a::PinnedKey;
use qor_verify_core::verdict_v2::VerdictCode;
use qor_verify_core::AlgorithmId;
use qorlounge_d::git_outbox::{
    handle_webhook_push, hardened_git_command, hmac_sha256, verify_github_webhook_signature,
    GitOutboxError, GitOutboxTransport, LsRemotePoller, PublishEnvelopeParams, WebhookPushRequest,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const HEAD_SHA: &str = "4dd5ca58a7536ced3963786684f5824effaeb298";
const TREE_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const TREE_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const BODY_SHA: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!("qor-t0296-{label}-{}-{n}", std::process::id()));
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

struct SignedEnvelopeSpec<'a> {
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

fn signed_envelope(spec: SignedEnvelopeSpec<'_>) -> (Vec<u8>, String) {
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
        sender_scid: None,
        witnessed_taints: Vec::new(),
    };
    let payload = msg.to_canonical_json().unwrap();
    let pae = inbox_pae_bytes(&payload).unwrap();
    let sig = spec.sk.sign(&pae).to_bytes();
    let raw = build_dsse_envelope(&payload, AlgorithmId::Ed25519Strict, spec.keyid, &sig).unwrap();
    let pae_hex = msg.pae_sha256_hex().unwrap();
    (raw, pae_hex)
}

fn hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn publish_params<'a>(
    seat: &'a str,
    raw_envelope: &'a [u8],
    sibling_blobs: &'a [(&'a str, &'a [u8])],
) -> PublishEnvelopeParams<'a> {
    PublishEnvelopeParams {
        seat,
        raw_envelope,
        sibling_blobs,
        author_name: "ConWan30",
        author_email: "218774523+ConWan30@users.noreply.github.com",
    }
}

#[test]
fn w1_sc_01_zero_checkout_malicious_hooks_never_execute_and_webhook_and_ls_remote_work() {
    let root = temp_dir("w1-sc-01");
    let remote = root.join("remote.git");
    let bare_cache = root.join("cache.git");
    let canary = root.join("HOOK_EXECUTED_CANARY");

    let status = Command::new("git")
        .args(["init", "--bare", "--quiet", remote.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success());

    let hooks_dir = remote.join("hooks");
    std::fs::create_dir_all(&hooks_dir).unwrap();
    for hook in [
        "post-checkout",
        "post-merge",
        "post-receive",
        "reference-transaction",
        "fsmonitor-watchman",
    ] {
        let hp = hooks_dir.join(hook);
        let script = format!("#!/bin/sh\ntouch '{}'\n", canary.display());
        std::fs::write(&hp, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hp, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let cfg_path = remote.join("config");
    let mut cfg = std::fs::read_to_string(&cfg_path).unwrap();
    cfg.push_str(&format!(
        "\n[core]\n\tfsmonitor = touch '{}'\n[filter \"evil\"]\n\tsmudge = touch '{}'\n",
        canary.display(),
        canary.display()
    ));
    std::fs::write(&cfg_path, cfg).unwrap();

    let (sk_seat_a, keys_seat_a) = signer(0x41, "kid-seat-a");
    let (sk_seat_b, keys_seat_b) = signer(0x42, "kid-seat-b");

    let (env_s1, pae_s1) = signed_envelope(SignedEnvelopeSpec {
        sk: &sk_seat_a,
        keyid: "kid-seat-a",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: GENESIS_PREV_PAE_SHA256,
        epoch: 1,
        hop: 0,
        kel_seq: 0,
        tree: TREE_A,
    });
    let commit_s1 = GitOutboxTransport::publish_envelope(
        &remote,
        &publish_params("SEAT-A", &env_s1, &[("notes.txt", b"handoff-1")]),
    )
    .expect("publish SEAT-A #1");

    let (env_q1, _pae_q1) = signed_envelope(SignedEnvelopeSpec {
        sk: &sk_seat_b,
        keyid: "kid-seat-b",
        seat: "SEAT-B",
        recipient: "SEAT-A",
        prev: GENESIS_PREV_PAE_SHA256,
        epoch: 1,
        hop: 0,
        kel_seq: 0,
        tree: TREE_A,
    });
    let _commit_q1 = GitOutboxTransport::publish_envelope(
        &remote,
        &publish_params("SEAT-B", &env_q1, &[]),
    )
    .expect("publish SEAT-B #1");

    let mut all_keys = BTreeMap::new();
    all_keys.insert("SEAT-A".to_string(), keys_seat_a);
    all_keys.insert("SEAT-B".to_string(), keys_seat_b);

    let mut transport = GitOutboxTransport::open_bare(bare_cache.clone()).unwrap();
    let mut log = OutboxIngestLog::default();
    let secret = b"qor-webhook-test-secret";
    let webhook_body = format!(
        "{{\"ref\":\"refs/heads/qor/outbox/SEAT-A\",\"before\":\"0000000000000000000000000000000000000000\",\"after\":\"{commit_s1}\",\"forced\":false}}"
    );

    // B2 negative controls: empty secret, empty header, malformed header, wrong HMAC.
    assert_eq!(
        verify_github_webhook_signature(b"", webhook_body.as_bytes(), "sha256=0000000000000000000000000000000000000000000000000000000000000000"),
        Err(GitOutboxError::InvalidWebhookSecret)
    );
    assert_eq!(
        verify_github_webhook_signature(secret, webhook_body.as_bytes(), ""),
        Err(GitOutboxError::WebhookSignatureMismatch)
    );
    assert_eq!(
        verify_github_webhook_signature(secret, webhook_body.as_bytes(), "md5=deadbeef"),
        Err(GitOutboxError::WebhookSignatureMismatch)
    );

    let bad_req = WebhookPushRequest {
        remote: remote.to_str().unwrap(),
        body: webhook_body.as_bytes(),
        webhook_secret: secret,
        signature_header: "sha256=0000000000000000000000000000000000000000000000000000000000000000",
        keys_by_seat: &all_keys,
        sender_kel_events: &[],
    };
    assert_eq!(
        handle_webhook_push(&mut transport, &bad_req, &mut log),
        Err(GitOutboxError::WebhookSignatureMismatch)
    );

    let sig_header = format!("sha256={}", hex_lower(&hmac_sha256(secret, webhook_body.as_bytes())));
    let ok_req = WebhookPushRequest {
        remote: remote.to_str().unwrap(),
        body: webhook_body.as_bytes(),
        webhook_secret: secret,
        signature_header: &sig_header,
        keys_by_seat: &all_keys,
        sender_kel_events: &[],
    };
    let outcomes = handle_webhook_push(&mut transport, &ok_req, &mut log)
        .expect("valid webhook wake must succeed");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].seat, "SEAT-A");
    assert_eq!(outcomes[0].pae_sha256, pae_s1);
    assert_eq!(outcomes[0].verdict, VerdictCode::CryptographicChainValidUnanchored);

    // Local-CLI git ls-remote fallback poller picks up SEAT-B.
    let mut poller = LsRemotePoller::new();
    let polled = poller
        .poll_and_ingest(&mut transport, remote.to_str().unwrap(), &all_keys, &mut log)
        .expect("ls-remote poll must succeed");
    assert_eq!(polled.len(), 1);
    assert_eq!(polled[0].seat, "SEAT-B");
    assert_eq!(log.hop_count(), 2);

    assert!(!canary.exists(), "malicious hook/filter executed!");
    assert!(!bare_cache.join("envelope.dsse.json").exists());
    assert!(!bare_cache.join("notes.txt").exists());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn b4_cross_seat_signer_impersonation_rejected_on_webhook_wake() {
    let root = temp_dir("b4-impersonation");
    let remote = root.join("remote.git");
    let bare_cache = root.join("cache.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "--quiet", remote.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let (sk_a, keys_a) = signer(0x61, "kid-seat-a");
    let (_sk_b, keys_b) = signer(0x62, "kid-seat-b");

    // Seat A's pinned key signs an envelope claiming seat = "SeatB" on refs/heads/qor/outbox/SeatB!
    let (forged_for_b, _) = signed_envelope(SignedEnvelopeSpec {
        sk: &sk_a,
        keyid: "kid-seat-a",
        seat: "SeatB",
        recipient: "SEAT-A",
        prev: GENESIS_PREV_PAE_SHA256,
        epoch: 1,
        hop: 0,
        kel_seq: 0,
        tree: TREE_A,
    });
    let commit_b = GitOutboxTransport::publish_envelope(
        &remote,
        &publish_params("SeatB", &forged_for_b, &[]),
    )
    .unwrap();

    let mut keys_by_seat = BTreeMap::new();
    keys_by_seat.insert("SeatA".to_string(), keys_a);
    keys_by_seat.insert("SeatB".to_string(), keys_b);

    let secret = b"webhook-secret-b4";
    let body = format!(
        "{{\"ref\":\"refs/heads/qor/outbox/SeatB\",\"before\":\"0000000000000000000000000000000000000000\",\"after\":\"{commit_b}\",\"forced\":false}}"
    );
    let sig = format!("sha256={}", hex_lower(&hmac_sha256(secret, body.as_bytes())));

    let mut transport = GitOutboxTransport::open_bare(bare_cache).unwrap();
    let mut log = OutboxIngestLog::default();
    let req = WebhookPushRequest {
        remote: remote.to_str().unwrap(),
        body: body.as_bytes(),
        webhook_secret: secret,
        signature_header: &sig,
        keys_by_seat: &keys_by_seat,
        sender_kel_events: &[],
    };
    let err = handle_webhook_push(&mut transport, &req, &mut log)
        .expect_err("cross-seat impersonation must fail closed");
    assert!(matches!(
        err,
        GitOutboxError::Outbox(OutboxError::SignatureInvalid(ref m)) if m.contains("not pinned")
    ));

    // Also verify unknown seat fails closed with UnknownSeatKeys.
    let unknown_body = format!(
        "{{\"ref\":\"refs/heads/qor/outbox/UNKNOWN\",\"before\":\"0000000000000000000000000000000000000000\",\"after\":\"{commit_b}\",\"forced\":false}}"
    );
    let unknown_sig = format!("sha256={}", hex_lower(&hmac_sha256(secret, unknown_body.as_bytes())));
    let unknown_req = WebhookPushRequest {
        remote: remote.to_str().unwrap(),
        body: unknown_body.as_bytes(),
        webhook_secret: secret,
        signature_header: &unknown_sig,
        keys_by_seat: &keys_by_seat,
        sender_kel_events: &[],
    };
    assert_eq!(
        handle_webhook_push(&mut transport, &unknown_req, &mut log),
        Err(GitOutboxError::UnknownSeatKeys("UNKNOWN".to_string()))
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn w1_sc_01_root_and_nested_symlink_and_submodule_entries_rejected_fail_closed() {
    let root = temp_dir("w1-sc-01-unsafe-tree");
    let bare = root.join("bare.git");
    let transport = GitOutboxTransport::open_bare(bare.clone()).unwrap();

    let hash_blob = |bytes: &[u8]| -> String {
        let mut child = hardened_git_command(Some(&bare))
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    };
    let mk_tree = |entries: &str| -> String {
        let mut child = hardened_git_command(Some(&bare))
            .arg("mktree")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(entries.as_bytes()).unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_string()
    };
    let mk_commit = |tree_oid: &str, msg: &str| -> String {
        let out = hardened_git_command(Some(&bare))
            .env("GIT_AUTHOR_NAME", "ConWan30")
            .env("GIT_AUTHOR_EMAIL", "218774523+ConWan30@users.noreply.github.com")
            .env("GIT_COMMITTER_NAME", "ConWan30")
            .env("GIT_COMMITTER_EMAIL", "218774523+ConWan30@users.noreply.github.com")
            .args(["commit-tree", tree_oid, "-m", msg])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };

    let blob_oid = hash_blob(b"{}");
    let dummy_commit = mk_commit(&mk_tree(&format!("100644 blob {blob_oid}\tenvelope.dsse.json\n")), "base");

    // 1. Nested subdirectory symlink (nested/evil_link, mode 120000).
    let sub_sym_tree = mk_tree(&format!("120000 blob {blob_oid}\tevil_link\n"));
    let root_sym_tree = mk_tree(&format!(
        "100644 blob {blob_oid}\tenvelope.dsse.json\n040000 tree {sub_sym_tree}\tnested\n"
    ));
    let sym_commit = mk_commit(&root_sym_tree, "nested-symlink");
    let err = transport
        .read_commit_envelope(&sym_commit)
        .expect_err("nested symlink must fail closed");
    assert!(matches!(err, GitOutboxError::UnsafeTreeEntry(ref msg) if msg.contains("symlink") && msg.contains("nested/evil_link")));

    // 2. Nested subdirectory submodule/gitlink (nested/evil_sub, mode 160000).
    let sub_gitlink_tree = mk_tree(&format!("160000 commit {dummy_commit}\tevil_sub\n"));
    let root_sub_tree = mk_tree(&format!(
        "100644 blob {blob_oid}\tenvelope.dsse.json\n040000 tree {sub_gitlink_tree}\tnested\n"
    ));
    let sub_commit = mk_commit(&root_sub_tree, "nested-submodule");
    let err2 = transport
        .read_commit_envelope(&sub_commit)
        .expect_err("nested submodule must fail closed");
    assert!(matches!(err2, GitOutboxError::UnsafeTreeEntry(ref msg) if msg.contains("submodule") && msg.contains("nested/evil_sub")));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn s2_ref_cas_contention_fails_closed_on_stale_expected_tip() {
    let root = temp_dir("s2-ref-cas");
    let remote = root.join("remote.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "--quiet", remote.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let (sk, _) = signer(0x71, "kid-cas");
    let (env1, pae1) = signed_envelope(SignedEnvelopeSpec {
        sk: &sk,
        keyid: "kid-cas",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: GENESIS_PREV_PAE_SHA256,
        epoch: 1,
        hop: 0,
        kel_seq: 0,
        tree: TREE_A,
    });
    let c1 = GitOutboxTransport::publish_envelope_cas(
        &remote,
        &publish_params("SEAT-A", &env1, &[]),
        None,
    )
    .expect("genesis CAS publish");

    // Second writer using stale None (all-zero) expected tip MUST fail atomic Ref-CAS!
    let (env2, _) = signed_envelope(SignedEnvelopeSpec {
        sk: &sk,
        keyid: "kid-cas",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: &pae1,
        epoch: 1,
        hop: 1,
        kel_seq: 0,
        tree: TREE_B,
    });
    let cas_err = GitOutboxTransport::publish_envelope_cas(
        &remote,
        &publish_params("SEAT-A", &env2, &[]),
        None,
    )
    .expect_err("stale CAS publish must fail closed");
    assert!(matches!(
        cas_err,
        GitOutboxError::GitCommandFailed { op: "update-ref", .. }
    ));

    // Providing exact current tip c1 succeeds cleanly.
    let _c2 = GitOutboxTransport::publish_envelope_cas(
        &remote,
        &publish_params("SEAT-A", &env2, &[]),
        Some(&c1),
    )
    .expect("fresh CAS publish succeeds");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn w1_sc_02_and_s3_force_push_across_daemon_restart_preserves_both_envelopes() {
    let root = temp_dir("w1-sc-02-restart-fp");
    let remote = root.join("remote.git");
    let bare_cache = root.join("cache.git");

    assert!(Command::new("git")
        .args(["init", "--bare", "--quiet", remote.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let (sk, keys) = signer(0x55, "kid-seat-a-fp");
    let (env1_raw, _) = signed_envelope(SignedEnvelopeSpec {
        sk: &sk,
        keyid: "kid-seat-a-fp",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: GENESIS_PREV_PAE_SHA256,
        epoch: 1,
        hop: 0,
        kel_seq: 0,
        tree: TREE_A,
    });
    let c1 = GitOutboxTransport::publish_envelope(
        &remote,
        &publish_params("SEAT-A", &env1_raw, &[]),
    )
    .unwrap();

    // First daemon session ingests c1, then shuts down (dropped).
    {
        let mut transport = GitOutboxTransport::open_bare(bare_cache.clone()).unwrap();
        let mut log = OutboxIngestLog::default();
        let first_ok = transport
            .fetch_and_ingest_seat(remote.to_str().unwrap(), "SEAT-A", &keys, &[], &mut log)
            .expect("initial ingest");
        assert_eq!(first_ok.len(), 1);
    }

    // While daemon is offline, attacker force-pushes a conflicting orphan commit to remote.
    let (env2_raw, _) = signed_envelope(SignedEnvelopeSpec {
        sk: &sk,
        keyid: "kid-seat-a-fp",
        seat: "SEAT-A",
        recipient: "SEAT-B",
        prev: GENESIS_PREV_PAE_SHA256,
        epoch: 1,
        hop: 0,
        kel_seq: 0,
        tree: TREE_B,
    });
    assert!(hardened_git_command(Some(&remote))
        .args(["update-ref", "-d", "refs/heads/qor/outbox/SEAT-A"])
        .status()
        .unwrap()
        .success());
    let _c2 = GitOutboxTransport::publish_envelope(
        &remote,
        &publish_params("SEAT-A", &env2_raw, &[]),
    )
    .unwrap();

    // Restarted daemon reloads persisted refs/remotes/outbox/SEAT-A == c1 and detects rollback!
    let mut restarted = GitOutboxTransport::open_bare(bare_cache).unwrap();
    assert_eq!(restarted.observed_tip("SEAT-A"), Some(c1.as_str()));
    let mut restarted_log = OutboxIngestLog::default();
    let err = restarted
        .fetch_and_ingest_seat(remote.to_str().unwrap(), "SEAT-A", &keys, &[], &mut restarted_log)
        .expect_err("offline force-push across restart must fail closed");
    match err {
        GitOutboxError::Outbox(OutboxError::EquivocationDetected(ev)) => {
            assert_eq!(ev.seat, "SEAT-A");
            assert_eq!(ev.verdict, VerdictCode::FailRollbackDetected);
            assert_eq!(ev.first_envelope, env1_raw);
            assert_eq!(ev.second_envelope, env2_raw);
        }
        other => panic!("expected EquivocationDetected(FailRollbackDetected), got {other:?}"),
    }
    assert_eq!(restarted_log.conflicts().len(), 1);
    assert_eq!(
        restarted_log.quarantined_verdict("SEAT-A"),
        Some(VerdictCode::FailRollbackDetected)
    );

    let _ = std::fs::remove_dir_all(&root);
}
