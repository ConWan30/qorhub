mod common;

use common::{apply, claim, event, fresh, key, room, scratch};
use qorlounge_d::{
    card::{canonical, Action, Status},
    envelope::{
        hash_worktree_file, key_id_for, run_envelope_checks, verify_check_receipt, verify_envelope,
        verify_worktree_files, CommandResult, Envelope, EnvelopeCheckReceiptPayload, EnvelopeFile,
        EnvelopePayload, EnvelopeRunner, SignerRole, CHECK_RECEIPT_SCHEMA, ENVELOPE_SCHEMA,
    },
    store::Lounge,
    Error, Result,
};
use rusqlite::{params, Connection};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

struct MockRunner {
    exit_code: i32,
    calls: Vec<Vec<String>>,
}

impl EnvelopeRunner for MockRunner {
    fn run(
        &mut self,
        _worktree: &Path,
        argv: &[String],
        _timeout: Duration,
    ) -> Result<CommandResult> {
        self.calls.push(argv.to_vec());
        Ok(CommandResult {
            exit_code: self.exit_code,
            output_sha256: qor_verify_core::sha256_hex(b"mock-output"),
        })
    }
}

fn make_envelope(
    worktree: &Path,
    task: &str,
    fence: u64,
    signer: &str,
    role: SignerRole,
    rel_files: &[&str],
) -> Envelope {
    let files = rel_files
        .iter()
        .map(|p| hash_worktree_file(worktree, p).unwrap())
        .collect();
    let sk = key(signer);
    EnvelopePayload {
        schema: ENVELOPE_SCHEMA.into(),
        task_id: task.into(),
        fence_token: fence,
        signer_seat: signer.into(),
        signer_role: role,
        key_id: key_id_for(&sk.verifying_key()),
        files,
        commands: vec![vec!["check".into(), "--all".into()]],
    }
    .sign(&sk)
    .unwrap()
}

fn make_receipt(
    task: &str,
    fence: u64,
    env_sha: &str,
    head_sha: &str,
    worktree: &Path,
    check_digest: &str,
    signer: &str,
) -> qorlounge_d::envelope::EnvelopeCheckReceipt {
    let sk = key(signer);
    let wt_str = worktree
        .canonicalize()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let role = if signer == "O" {
        SignerRole::Owner
    } else {
        SignerRole::Reviewer
    };
    EnvelopeCheckReceiptPayload {
        schema: CHECK_RECEIPT_SCHEMA.into(),
        task_id: task.into(),
        fence_token: fence,
        envelope_sha256: env_sha.into(),
        head_sha: head_sha.into(),
        worktree_path: wt_str,
        passed: true,
        check_digest: check_digest.into(),
        signer_seat: signer.into(),
        signer_role: role,
        key_id: key_id_for(&sk.verifying_key()),
    }
    .sign(&sk)
    .unwrap()
}

#[test]
fn envelope_seals_checks_and_gates_commit() {
    let mut db = fresh();
    apply(&mut db, "A", 1, claim());

    let wt = scratch();
    fs::write(wt.join("spec.txt"), b"expected-bytes").unwrap();

    let env = make_envelope(&wt, "T-1", 1, "R", SignerRole::Reviewer, &["spec.txt"]);
    let env_sha = db.store_envelope(&env, &wt, &key("R")).unwrap();

    // Storing a second envelope for the same (task, fence) must not silently overwrite (B2).
    let env2 = make_envelope(&wt, "T-1", 1, "O", SignerRole::Owner, &["spec.txt"]);
    assert_eq!(
        db.store_envelope(&env2, &wt, &key("O")).err(),
        Some(Error::EnvelopeExists)
    );

    // COMMIT without envelope_sha256 is rejected when a sealed envelope exists.
    let commit_missing = event(
        &db,
        "A",
        1,
        Action::Commit {
            branch: "feat/x".into(),
            pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
            head_sha: "abcdef1".into(),
            result_summary: "done".into(),
            envelope_sha256: None,
        },
    )
    .sign(&key("A"))
    .unwrap();
    assert_eq!(db.apply(&commit_missing).err(), Some(Error::EnvelopeMissing));

    // COMMIT before envelope checks pass is rejected fail-closed.
    let commit_with_sha = event(
        &db,
        "A",
        1,
        Action::Commit {
            branch: "feat/x".into(),
            pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
            head_sha: "abcdef1".into(),
            result_summary: "done".into(),
            envelope_sha256: Some(env_sha.clone()),
        },
    )
    .sign(&key("A"))
    .unwrap();
    assert_eq!(
        db.apply(&commit_with_sha).err(),
        Some(Error::EnvelopeCheckFailed)
    );

    // Run deterministic mock runner.
    let mut runner = MockRunner { exit_code: 0, calls: Vec::new() };
    let report = run_envelope_checks(&wt, &env, &mut runner, Duration::from_secs(5)).unwrap();
    assert!(report.passed);
    assert_eq!(report.envelope_sha256, env_sha);
    assert_eq!(runner.calls.len(), 1);

    // Builder cannot sign a check receipt (B2 key separation).
    let bad_receipt = make_receipt("T-1", 1, &env_sha, "abcdef1", &wt, &report.check_digest, "A");
    assert_eq!(
        db.record_envelope_check(&bad_receipt, &wt).err(),
        Some(Error::EnvelopeBuilderKeyRejected)
    );

    // Record reviewer-signed check receipt bound to head_sha "abcdef1" and worktree.
    let receipt = make_receipt("T-1", 1, &env_sha, "abcdef1", &wt, &report.check_digest, "R");
    db.record_envelope_check(&receipt, &wt).unwrap();

    // COMMIT with wrong envelope_sha256 is rejected.
    let commit_wrong = event(
        &db,
        "A",
        1,
        Action::Commit {
            branch: "feat/x".into(),
            pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
            head_sha: "abcdef1".into(),
            result_summary: "done".into(),
            envelope_sha256: Some("0".repeat(64)),
        },
    )
    .sign(&key("A"))
    .unwrap();
    assert_eq!(db.apply(&commit_wrong).err(), Some(Error::EnvelopeMismatch));

    // S3: COMMIT with a different head_sha than the check receipt is rejected.
    let commit_wrong_head = event(
        &db,
        "A",
        1,
        Action::Commit {
            branch: "feat/x".into(),
            pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
            head_sha: "deadbee".into(),
            result_summary: "done".into(),
            envelope_sha256: Some(env_sha.clone()),
        },
    )
    .sign(&key("A"))
    .unwrap();
    assert_eq!(
        db.apply(&commit_wrong_head).err(),
        Some(Error::EnvelopeMismatch)
    );

    // S3: Modifying a sealed file in the worktree after checks passed rejects COMMIT.
    fs::write(wt.join("spec.txt"), b"modified-after-check").unwrap();
    assert_eq!(
        db.apply(&commit_with_sha).err(),
        Some(Error::EnvelopeHashMismatch)
    );
    fs::write(wt.join("spec.txt"), b"expected-bytes").unwrap();

    // COMMIT with matching envelope_sha256, head_sha, and intact files succeeds.
    let after = db.apply(&commit_with_sha).unwrap();
    assert_eq!(after.status, Status::InReview);
    // Cards: CLAIM (1), RegisterEnvelope (2), COMMIT (3).
    assert_eq!(db.replay_check(), Ok(3));
}

#[test]
fn envelope_rejects_builder_key_bad_sig_stale_future_fence_key_id_and_modified_file() {
    let mut db = fresh();
    apply(&mut db, "A", 1, claim());
    let st = db.state("T-1").unwrap();
    let wt = scratch();
    fs::write(wt.join("check.txt"), b"v1").unwrap();

    // Builder seat attempting to sign an envelope -> EnvelopeBuilderKeyRejected
    let builder_env = make_envelope(&wt, "T-1", 1, "A", SignerRole::Reviewer, &["check.txt"]);
    assert_eq!(
        verify_envelope(&room(), &st, &builder_env).unwrap_err(),
        Error::EnvelopeBuilderKeyRejected
    );

    // Invalid signature -> EnvelopeBadSig
    let mut bad_sig = make_envelope(&wt, "T-1", 1, "R", SignerRole::Reviewer, &["check.txt"]);
    bad_sig.sig = "a".repeat(128);
    assert_eq!(
        verify_envelope(&room(), &st, &bad_sig).unwrap_err(),
        Error::EnvelopeBadSig
    );

    // S1: Wrong key_id even with valid signature -> EnvelopeInvalid
    let r_sk = key("R");
    let bad_kid = EnvelopePayload {
        schema: ENVELOPE_SCHEMA.into(),
        task_id: "T-1".into(),
        fence_token: 1,
        signer_seat: "R".into(),
        signer_role: SignerRole::Reviewer,
        key_id: "wrong-key-id".into(),
        files: vec![hash_worktree_file(&wt, "check.txt").unwrap()],
        commands: vec![vec!["true".into()]],
    }
    .sign(&r_sk)
    .unwrap();
    assert_eq!(
        verify_envelope(&room(), &st, &bad_kid).unwrap_err(),
        Error::EnvelopeInvalid
    );

    // S1: Wrong key_id on check receipt -> EnvelopeInvalid
    let good = make_envelope(&wt, "T-1", 1, "R", SignerRole::Reviewer, &["check.txt"]);
    let good_sha = good.sha256_hex().unwrap();
    let bad_rcpt_kid = EnvelopeCheckReceiptPayload {
        schema: CHECK_RECEIPT_SCHEMA.into(),
        task_id: "T-1".into(),
        fence_token: 1,
        envelope_sha256: good_sha.clone(),
        head_sha: "abcdef1".into(),
        worktree_path: wt.canonicalize().unwrap().to_str().unwrap().to_owned(),
        passed: true,
        check_digest: "b".repeat(64),
        signer_seat: "R".into(),
        signer_role: SignerRole::Reviewer,
        key_id: "forged-kid".into(),
    }
    .sign(&r_sk)
    .unwrap();
    assert_eq!(
        verify_check_receipt(&room(), &st, "T-1", 1, &good_sha, &bad_rcpt_kid).unwrap_err(),
        Error::EnvelopeInvalid
    );

    // Stale fence -> StaleFence; future fence -> Fence
    let stale = make_envelope(&wt, "T-1", 0, "R", SignerRole::Reviewer, &["check.txt"]);
    assert_eq!(
        verify_envelope(&room(), &st, &stale).unwrap_err(),
        Error::StaleFence
    );
    let future = make_envelope(&wt, "T-1", 2, "R", SignerRole::Reviewer, &["check.txt"]);
    assert_eq!(
        verify_envelope(&room(), &st, &future).unwrap_err(),
        Error::Fence
    );

    // Modified file hash -> EnvelopeHashMismatch
    fs::write(wt.join("check.txt"), b"v2-modified").unwrap();
    assert_eq!(
        verify_worktree_files(&wt, &good.files).unwrap_err(),
        Error::EnvelopeHashMismatch
    );
}

#[test]
fn envelope_rejects_empty_commands_and_shell_wrappers() {
    let sk = key("R");
    // S4: Empty commands array rejected.
    let empty_cmds = EnvelopePayload {
        schema: ENVELOPE_SCHEMA.into(),
        task_id: "T-1".into(),
        fence_token: 1,
        signer_seat: "R".into(),
        signer_role: SignerRole::Reviewer,
        key_id: key_id_for(&sk.verifying_key()),
        files: vec![],
        commands: vec![],
    };
    assert_eq!(empty_cmds.sign(&sk).unwrap_err(), Error::EnvelopeInvalid);

    // S4: Shell -c wrappers rejected.
    for shell_cmd in [
        vec!["sh".into(), "-c".into(), "true".into()],
        vec!["/bin/sh".into(), "-c".into(), "true".into()],
        vec!["/usr/bin/bash".into(), "-c".into(), "echo ok".into()],
        vec!["cmd.exe".into(), "/c".into(), "echo ok".into()],
        vec!["powershell".into(), "-Command".into(), "exit 0".into()],
        vec!["pwsh".into(), "-c".into(), "exit 0".into()],
    ] {
        let env = EnvelopePayload {
            schema: ENVELOPE_SCHEMA.into(),
            task_id: "T-1".into(),
            fence_token: 1,
            signer_seat: "R".into(),
            signer_role: SignerRole::Reviewer,
            key_id: key_id_for(&sk.verifying_key()),
            files: vec![],
            commands: vec![shell_cmd],
        };
        assert_eq!(env.sign(&sk).unwrap_err(), Error::EnvelopeInvalid);
    }
}

#[test]
fn envelope_rejects_path_traversal_and_absolute_paths() {
    let sk = key("R");
    for bad_path in ["../outside.txt", "/etc/passwd", "a/../b.txt", "C:\\x.txt"] {
        let env = EnvelopePayload {
            schema: ENVELOPE_SCHEMA.into(),
            task_id: "T-1".into(),
            fence_token: 1,
            signer_seat: "R".into(),
            signer_role: SignerRole::Reviewer,
            key_id: key_id_for(&sk.verifying_key()),
            files: vec![EnvelopeFile {
                path: bad_path.into(),
                sha256: "a".repeat(64),
            }],
            commands: vec![vec!["true".into()]],
        };
        assert_eq!(env.sign(&sk).unwrap_err(), Error::EnvelopeInvalid);
    }
}

#[test]
fn b2_db_edit_probes_fail_closed_at_commit_and_replay() {
    let dir = scratch();
    let wt = scratch();
    fs::write(wt.join("spec.txt"), b"ok").unwrap();

    // Helper to build a fresh claimed room with a stored envelope.
    let setup = |sub: &str| {
        let d = dir.join(sub);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&d).unwrap();
        let p = d.join("room.db");
        let mut lounge = Lounge::open(&p, room()).unwrap();
        apply(&mut lounge, "A", 1, claim());
        let env = make_envelope(&wt, "T-1", 1, "R", SignerRole::Reviewer, &["spec.txt"]);
        let sha = lounge.store_envelope(&env, &wt, &key("R")).unwrap();
        (p, lounge, env, sha)
    };

    // Probe 1: direct SQL UPDATE setting passed=1 without a signed check receipt.
    {
        let (p, mut lounge, _env, sha) = setup("p1");
        let raw = Connection::open(&p).unwrap();
        raw.execute(
            "UPDATE envelopes SET passed=1 WHERE task='T-1' AND fence_token=1",
            [],
        )
        .unwrap();
        assert_eq!(
            lounge.replay_check().unwrap_err().error,
            Error::EnvelopeCheckFailed
        );
        let commit = event(
            &lounge,
            "A",
            1,
            Action::Commit {
                branch: "feat/x".into(),
                pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
                head_sha: "abcdef1".into(),
                result_summary: "done".into(),
                envelope_sha256: Some(sha),
            },
        )
        .sign(&key("A"))
        .unwrap();
        assert_eq!(lounge.apply(&commit).err(), Some(Error::EnvelopeCheckFailed));
    }

    // Probe 2: replace stored blob + sha with builder-A-signed envelope, passed=1.
    {
        let (p, mut lounge, _env, _sha) = setup("p2");
        let builder_env = make_envelope(&wt, "T-1", 1, "A", SignerRole::Reviewer, &["spec.txt"]);
        let b_sha = builder_env.sha256_hex().unwrap();
        let raw = Connection::open(&p).unwrap();
        raw.execute(
            "UPDATE envelopes SET envelope=?, envelope_sha256=?, passed=1 WHERE task='T-1' AND fence_token=1",
            params![builder_env.canonical_bytes().unwrap(), b_sha],
        )
        .unwrap();
        assert_eq!(
            lounge.replay_check().unwrap_err().error,
            Error::EnvelopeBuilderKeyRejected
        );
        let commit = event(
            &lounge,
            "A",
            1,
            Action::Commit {
                branch: "feat/x".into(),
                pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
                head_sha: "abcdef1".into(),
                result_summary: "done".into(),
                envelope_sha256: Some(b_sha),
            },
        )
        .sign(&key("A"))
        .unwrap();
        assert_eq!(
            lounge.apply(&commit).err(),
            Some(Error::EnvelopeBuilderKeyRejected)
        );
    }

    // Probe 3: forge envelope_sha256 column while blob stays valid reviewer envelope.
    {
        let (p, mut lounge, _env, _sha) = setup("p3");
        let forged_sha = "a".repeat(64);
        let raw = Connection::open(&p).unwrap();
        raw.execute(
            "UPDATE envelopes SET envelope_sha256=? WHERE task='T-1' AND fence_token=1",
            params![forged_sha],
        )
        .unwrap();
        assert_eq!(
            lounge.replay_check().unwrap_err().error,
            Error::EnvelopeMismatch
        );
        let commit = event(
            &lounge,
            "A",
            1,
            Action::Commit {
                branch: "feat/x".into(),
                pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
                head_sha: "abcdef1".into(),
                result_summary: "done".into(),
                envelope_sha256: Some(forged_sha),
            },
        )
        .sign(&key("A"))
        .unwrap();
        assert_eq!(lounge.apply(&commit).err(), Some(Error::EnvelopeMismatch));
    }

    // Probe 4: replace blob with garbage bytes.
    {
        let (p, mut lounge, _env, sha) = setup("p4");
        let raw = Connection::open(&p).unwrap();
        raw.execute(
            "UPDATE envelopes SET envelope=? WHERE task='T-1' AND fence_token=1",
            params![b"{}".as_slice()],
        )
        .unwrap();
        assert_eq!(
            lounge.replay_check().unwrap_err().error,
            Error::EnvelopeInvalid
        );
        let commit = event(
            &lounge,
            "A",
            1,
            Action::Commit {
                branch: "feat/x".into(),
                pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
                head_sha: "abcdef1".into(),
                result_summary: "done".into(),
                envelope_sha256: Some(sha),
            },
        )
        .sign(&key("A"))
        .unwrap();
        assert_eq!(lounge.apply(&commit).err(), Some(Error::EnvelopeInvalid));
    }
}

#[test]
fn b3_delete_envelope_pre_and_post_commit_fails_closed() {
    let dir = scratch();
    let wt = scratch();
    fs::write(wt.join("spec.txt"), b"ok").unwrap();

    // Case 1: Pre-COMMIT DELETE FROM envelopes must fail closed in replay_check and COMMIT.
    {
        let d = dir.join("pre");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&d).unwrap();
        let p = d.join("room.db");
        let mut lounge = Lounge::open(&p, room()).unwrap();
        apply(&mut lounge, "A", 1, claim());
        let env = make_envelope(&wt, "T-1", 1, "R", SignerRole::Reviewer, &["spec.txt"]);
        lounge.store_envelope(&env, &wt, &key("R")).unwrap();

        let raw = Connection::open(&p).unwrap();
        raw.execute("DELETE FROM envelopes", []).unwrap();

        assert_eq!(
            lounge.replay_check().unwrap_err().error,
            Error::EnvelopeMissing
        );
        let commit_no_sha = event(
            &lounge,
            "A",
            1,
            Action::Commit {
                branch: "feat/x".into(),
                pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
                head_sha: "abcdef1".into(),
                result_summary: "done".into(),
                envelope_sha256: None,
            },
        )
        .sign(&key("A"))
        .unwrap();
        assert_eq!(
            lounge.apply(&commit_no_sha).err(),
            Some(Error::EnvelopeMissing)
        );
    }

    // Case 2: Post-COMMIT DELETE FROM envelopes must fail closed in replay_check.
    {
        let d = dir.join("post");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&d).unwrap();
        let p = d.join("room.db");
        let mut lounge = Lounge::open(&p, room()).unwrap();
        apply(&mut lounge, "A", 1, claim());
        let env = make_envelope(&wt, "T-1", 1, "R", SignerRole::Reviewer, &["spec.txt"]);
        let env_sha = lounge.store_envelope(&env, &wt, &key("R")).unwrap();
        let mut runner = MockRunner { exit_code: 0, calls: Vec::new() };
        let report = run_envelope_checks(&wt, &env, &mut runner, Duration::from_secs(5)).unwrap();
        let receipt = make_receipt("T-1", 1, &env_sha, "abcdef1", &wt, &report.check_digest, "R");
        lounge.record_envelope_check(&receipt, &wt).unwrap();

        let commit = event(
            &lounge,
            "A",
            1,
            Action::Commit {
                branch: "feat/x".into(),
                pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
                head_sha: "abcdef1".into(),
                result_summary: "done".into(),
                envelope_sha256: Some(env_sha),
            },
        )
        .sign(&key("A"))
        .unwrap();
        assert_eq!(lounge.apply(&commit).unwrap().status, Status::InReview);
        assert_eq!(lounge.replay_check(), Ok(3));

        let raw = Connection::open(&p).unwrap();
        // Clearing check receipt after COMMIT must also fail closed in replay_check.
        raw.execute(
            "UPDATE envelopes SET passed=0, check_digest='', head_sha='', check_receipt=NULL",
            [],
        )
        .unwrap();
        assert_eq!(
            lounge.replay_check().unwrap_err().error,
            Error::EnvelopeCheckFailed
        );

        // Deleting the envelopes row after COMMIT must fail closed in replay_check.
        raw.execute("DELETE FROM envelopes", []).unwrap();
        assert_eq!(
            lounge.replay_check().unwrap_err().error,
            Error::EnvelopeMissing
        );
    }
}

#[test]
fn s6_worktree_path_bound_in_receipt_and_rejects_empty_or_redirected() {
    let dir = scratch();
    let wt = scratch();
    let other_wt = scratch();
    fs::write(wt.join("spec.txt"), b"ok").unwrap();
    fs::write(other_wt.join("spec.txt"), b"ok").unwrap();

    let d = dir.join("s6");
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(&d).unwrap();
    let p = d.join("room.db");
    let mut lounge = Lounge::open(&p, room()).unwrap();
    apply(&mut lounge, "A", 1, claim());
    let env = make_envelope(&wt, "T-1", 1, "R", SignerRole::Reviewer, &["spec.txt"]);
    let env_sha = lounge.store_envelope(&env, &wt, &key("R")).unwrap();
    let mut runner = MockRunner { exit_code: 0, calls: Vec::new() };
    let report = run_envelope_checks(&wt, &env, &mut runner, Duration::from_secs(5)).unwrap();

    // Receipt signed for a different worktree_path is rejected by record_envelope_check.
    let wrong_wt_receipt = make_receipt(
        "T-1",
        1,
        &env_sha,
        "abcdef1",
        &other_wt,
        &report.check_digest,
        "R",
    );
    assert_eq!(
        lounge.record_envelope_check(&wrong_wt_receipt, &wt).err(),
        Some(Error::EnvelopeMismatch)
    );

    // Valid receipt recorded for wt.
    let receipt = make_receipt("T-1", 1, &env_sha, "abcdef1", &wt, &report.check_digest, "R");
    lounge.record_envelope_check(&receipt, &wt).unwrap();

    let commit = event(
        &lounge,
        "A",
        1,
        Action::Commit {
            branch: "feat/x".into(),
            pr_url: "https://github.com/example-org/example-repo/pull/9".into(),
            head_sha: "abcdef1".into(),
            result_summary: "done".into(),
            envelope_sha256: Some(env_sha),
        },
    )
    .sign(&key("A"))
    .unwrap();

    // Probe 1: clearing worktree_path to '' fails closed at replay_check and COMMIT.
    let raw = Connection::open(&p).unwrap();
    raw.execute(
        "UPDATE envelopes SET worktree_path='' WHERE task='T-1' AND fence_token=1",
        [],
    )
    .unwrap();
    assert_eq!(
        lounge.replay_check().unwrap_err().error,
        Error::EnvelopeInvalid
    );
    assert_eq!(lounge.apply(&commit).err(), Some(Error::EnvelopeInvalid));

    // Probe 2: redirecting worktree_path to another dir fails closed (mismatch against signed receipt).
    let other_str = other_wt.canonicalize().unwrap().to_str().unwrap().to_owned();
    raw.execute(
        "UPDATE envelopes SET worktree_path=? WHERE task='T-1' AND fence_token=1",
        params![other_str],
    )
    .unwrap();
    assert_eq!(
        lounge.replay_check().unwrap_err().error,
        Error::EnvelopeMismatch
    );
    assert_eq!(lounge.apply(&commit).err(), Some(Error::EnvelopeMismatch));
}

#[test]
fn s7_reassignment_and_fence_bump_preserve_envelope_gate() {
    let mut db = fresh();
    apply(&mut db, "A", 1, claim());

    let wt = scratch();
    fs::write(wt.join("spec.txt"), b"ok").unwrap();
    let env1 = make_envelope(&wt, "T-1", 1, "R", SignerRole::Reviewer, &["spec.txt"]);
    let sha1 = db.store_envelope(&env1, &wt, &key("R")).unwrap();
    let mut runner = MockRunner { exit_code: 0, calls: Vec::new() };
    let rep1 = run_envelope_checks(&wt, &env1, &mut runner, Duration::from_secs(5)).unwrap();
    let rcpt1 = make_receipt("T-1", 1, &sha1, "abcdef1", &wt, &rep1.check_digest, "R");
    db.record_envelope_check(&rcpt1, &wt).unwrap();

    // Owner reassigns T-1 from A to B (bumping fence 1 -> 2).
    apply(
        &mut db,
        "O",
        2,
        Action::Claim {
            reassign_to: Some("B".into()),
        },
    );

    // Builder B attempting COMMIT at fence 2 without envelope_sha256 MUST fail closed (S7).
    let commit_no_env = event(
        &db,
        "B",
        2,
        Action::Commit {
            branch: "feat/b".into(),
            pr_url: "https://github.com/example-org/example-repo/pull/10".into(),
            head_sha: "beef123".into(),
            result_summary: "done".into(),
            envelope_sha256: None,
        },
    )
    .sign(&key("B"))
    .unwrap();
    assert_eq!(db.apply(&commit_no_env).err(), Some(Error::EnvelopeMissing));

    // Reviewer seals, stores, and runs an envelope for fence 2 -> B's COMMIT succeeds.
    let env2 = make_envelope(&wt, "T-1", 2, "R", SignerRole::Reviewer, &["spec.txt"]);
    let sha2 = db.store_envelope(&env2, &wt, &key("R")).unwrap();
    let rep2 = run_envelope_checks(&wt, &env2, &mut runner, Duration::from_secs(5)).unwrap();
    let rcpt2 = make_receipt("T-1", 2, &sha2, "beef123", &wt, &rep2.check_digest, "R");
    db.record_envelope_check(&rcpt2, &wt).unwrap();

    let commit_b = event(
        &db,
        "B",
        2,
        Action::Commit {
            branch: "feat/b".into(),
            pr_url: "https://github.com/example-org/example-repo/pull/10".into(),
            head_sha: "beef123".into(),
            result_summary: "done".into(),
            envelope_sha256: Some(sha2),
        },
    )
    .sign(&key("B"))
    .unwrap();
    assert_eq!(db.apply(&commit_b).unwrap().status, Status::InReview);
    assert_eq!(db.replay_check(), Ok(5));
}

#[test]
fn b1_cli_store_envelope_gates_commit_end_to_end() {
    let dir = scratch();
    let home = scratch();
    let keys = home.join(".qorhub-keys");
    fs::create_dir(&keys).unwrap();
    fs::write(dir.join("room.json"), canonical(&room()).unwrap()).unwrap();
    for seat in ["a", "r"] {
        let p = keys.join(format!("{seat}.key"));
        fs::write(&p, key(&seat.to_ascii_uppercase()).to_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    let bin = env!("CARGO_BIN_EXE_qorlounge-d");
    let run_cli = |args: &[&str], stdin_bytes: Option<&[u8]>| {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(input) = stdin_bytes {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(input).unwrap();
        }
        child.wait_with_output().unwrap()
    };

    let room_str = dir.to_str().unwrap();
    assert!(run_cli(&["init", room_str], None).status.success());

    // Builder A claims T-1 at fence 0 -> fence 1 (seq 1).
    let claim_out = run_cli(
        &["run-once", room_str, "sign", "T-1", "A", "0", "0"],
        Some(br#"{"kind":"CLAIM"}"#),
    );
    assert!(claim_out.status.success());

    // Create worktree and seal an envelope with reviewer R.
    let wt = scratch();
    fs::write(wt.join("check.txt"), b"sealed-content").unwrap();
    let wt_str = wt.to_str().unwrap();
    let seal_out = run_cli(
        &[
            "seal-envelope",
            room_str,
            "T-1",
            "1",
            "R",
            "reviewer",
            wt_str,
            "--file",
            "check.txt",
            "--",
            "true",
        ],
        None,
    );
    assert!(seal_out.status.success(), "seal stderr: {}", String::from_utf8_lossy(&seal_out.stderr));
    let env_file = scratch().join("env.json");
    fs::write(&env_file, &seal_out.stdout).unwrap();
    let env_file_str = env_file.to_str().unwrap();
    let env: Envelope = Envelope::decode_strict(&seal_out.stdout).unwrap();
    let env_sha = env.sha256_hex().unwrap();

    // Store envelope without running checks yet (appends RegisterEnvelope card -> seq 2).
    let store_out = run_cli(&["store-envelope", room_str, env_file_str, wt_str], None);
    assert!(store_out.status.success(), "store stderr: {}", String::from_utf8_lossy(&store_out.stderr));

    // COMMIT without envelope_sha256 is rejected (EnvelopeMissing).
    let commit_no_sha = run_cli(
        &["run-once", room_str, "sign", "T-1", "A", "1", "2"],
        Some(br#"{"kind":"COMMIT","branch":"feat/x","pr_url":"https://github.com/example-org/example-repo/pull/58","head_sha":"abcdef1","result_summary":"ok"}"#),
    );
    assert!(!commit_no_sha.status.success());
    assert!(
        String::from_utf8_lossy(&commit_no_sha.stderr).contains("EnvelopeMissing"),
        "stderr={}",
        String::from_utf8_lossy(&commit_no_sha.stderr)
    );

    // COMMIT with envelope_sha256 before checks pass is rejected (EnvelopeCheckFailed).
    let commit_body = format!(
        r#"{{"kind":"COMMIT","branch":"feat/x","pr_url":"https://github.com/example-org/example-repo/pull/58","head_sha":"abcdef1","result_summary":"ok","envelope_sha256":"{env_sha}"}}"#
    );
    let commit_pre = run_cli(
        &["run-once", room_str, "sign", "T-1", "A", "1", "2"],
        Some(commit_body.as_bytes()),
    );
    assert!(!commit_pre.status.success());
    assert!(
        String::from_utf8_lossy(&commit_pre.stderr).contains("EnvelopeCheckFailed"),
        "stderr={}",
        String::from_utf8_lossy(&commit_pre.stderr)
    );

    // Run checks and record signed check receipt via store-envelope --run.
    let run_out = run_cli(
        &["store-envelope", room_str, env_file_str, wt_str, "--run", "abcdef1"],
        None,
    );
    assert!(run_out.status.success(), "run stderr: {}", String::from_utf8_lossy(&run_out.stderr));

    // COMMIT with wrong head_sha is rejected (EnvelopeMismatch).
    let commit_bad_head = format!(
        r#"{{"kind":"COMMIT","branch":"feat/x","pr_url":"https://github.com/example-org/example-repo/pull/58","head_sha":"1234567","result_summary":"ok","envelope_sha256":"{env_sha}"}}"#
    );
    let bad_head_out = run_cli(
        &["run-once", room_str, "sign", "T-1", "A", "1", "2"],
        Some(commit_bad_head.as_bytes()),
    );
    assert!(!bad_head_out.status.success());
    assert!(
        String::from_utf8_lossy(&bad_head_out.stderr).contains("EnvelopeMismatch"),
        "stderr={}",
        String::from_utf8_lossy(&bad_head_out.stderr)
    );

    // COMMIT after passing check receipt succeeds -> IN_REVIEW.
    let commit_ok = run_cli(
        &["run-once", room_str, "sign", "T-1", "A", "1", "2"],
        Some(commit_body.as_bytes()),
    );
    assert!(commit_ok.status.success(), "commit stderr: {}", String::from_utf8_lossy(&commit_ok.stderr));
    assert!(String::from_utf8_lossy(&commit_ok.stdout).contains("IN_REVIEW"));

    // replay-check succeeds.
    let replay_out = run_cli(&["replay-check", room_str], None);
    assert!(replay_out.status.success());
}

#[cfg(unix)]
#[test]
fn s5_rejects_fifo_and_symlink_for_envelope_and_room_json() {
    use std::ffi::CString;
    let dir = scratch();
    let fifo = dir.join("env.fifo");
    let c_fifo = CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path with 0o600 mode.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    // Reading FIFO via read_regular_file returns immediately with error (no hang).
    assert_eq!(
        qorlounge_d::read_regular_file(&fifo, 65_536, Error::EnvelopeInvalid).err(),
        Some(Error::EnvelopeInvalid)
    );

    // Symlink to regular file is also rejected by read_regular_file.
    let real_file = dir.join("real.json");
    fs::write(&real_file, b"{}").unwrap();
    let link = dir.join("link.json");
    std::os::unix::fs::symlink(&real_file, &link).unwrap();
    assert_eq!(
        qorlounge_d::read_regular_file(&link, 65_536, Error::Identity).err(),
        Some(Error::Identity)
    );
}
