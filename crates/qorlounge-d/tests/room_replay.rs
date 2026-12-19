//! Local regression: three real worker processes, simulated actors, no hosted sync.
//! Only the public roster and synthetic records are persisted.

use ed25519_dalek::SigningKey;
use qorlounge_d::{blind_review::Score, card::*, store::Lounge, Error};
use serde_json::Value;
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const TASK: &str = "T-91001";

// A separate process per request also exercises reopening and replaying the room.
fn call(room: &Path, cmd: &str, args: &[&str], input: Option<&Signed>, err: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_qorlounge-d"))
        .arg(cmd)
        .arg(room)
        .args(args)
        .env("HOME", room)
        .env("USERPROFILE", room)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(s) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&canonical(s).unwrap())
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let msg = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        out.status.code(),
        Some(if err.is_empty() { 0 } else { 1 }),
        "{cmd} {msg}"
    );
    assert_eq!(msg.trim(), err);
    String::from_utf8(out.stdout).unwrap().trim().into()
}

fn state(dir: &Path) -> State {
    serde_json::from_str(&call(dir, "status", &[TASK], None, "")).unwrap()
}

fn commit(head: &str) -> Action {
    Action::Commit {
        branch: "trial/synthetic".into(),
        pr_url: "https://github.com/example/project/pull/1".into(),
        head_sha: head.into(),
        result_summary: "Synthetic change".into(),
        envelope_sha256: None,
    }
}

fn endorse(head: &str) -> Action {
    Action::Endorse {
        head_sha: head.into(),
        notes: "Synthetic check complete".into(),
    }
}

fn git(at: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(at)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_AUTHOR_NAME", "ConWan30")
        .env("GIT_COMMITTER_NAME", "ConWan30")
        .env(
            "GIT_AUTHOR_EMAIL",
            "218774523+ConWan30@users.noreply.github.com",
        )
        .env(
            "GIT_COMMITTER_EMAIL",
            "218774523+ConWan30@users.noreply.github.com",
        )
        .args(["-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().into()
}

// The test executable doubles as the trusted worker. A worker gets a detached
// checkout containing the fixture input and no answer from any prior seat.
fn write_answer(fence: &str) {
    assert!(Path::new(".git").is_file());
    assert!(std::env::var_os("QORHUB_TOKEN").is_none());
    let scores = fs::read_to_string("trial-input").unwrap();
    let values: Vec<u32> = scores
        .split_whitespace()
        .map(|x| x.parse().unwrap())
        .collect();
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open("answer")
        .unwrap();
    let answer = match fence {
        "1" => values[0] + values[1],
        "2" => values.iter().sum(),
        "3" => values
            .iter()
            .try_fold(0u32, |a, n| a.checked_add(*n))
            .unwrap(),
        _ => panic!("unexpected fence"),
    };
    write!(output, "{answer}").unwrap();
}

#[test]
fn offline_room() {
    // Cargo starts the parent in the crate directory. A child must never
    // recursively create a room if its input is missing.
    if !Path::new("Cargo.toml").is_file() {
        return write_answer(&std::env::var("QOR_FENCE_TOKEN").unwrap());
    }
    let names = ["Alpha", "Beta", "Gamma", "Referee", "Coordinator"];
    let keys = names.map(|_| {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).unwrap();
        SigningKey::from_bytes(&b)
    });
    let seat = |i: usize| Seat {
        name: names[i].into(),
        public_key: keys[i].verifying_key().to_bytes(),
    };
    let roster = Room {
        builders: vec![seat(0), seat(1), seat(2)],
        reviewer: seat(3),
        owner: seat(4),
    };
    let mut nonce = [0; 16];
    getrandom::getrandom(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!("ql-trial-{:x}", u128::from_le_bytes(nonce)));
    let mut private = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        private.mode(0o700);
    }
    private.recursive(false).create(&dir).unwrap();
    fs::write(dir.join("room.json"), canonical(&roster).unwrap()).unwrap();
    assert_eq!(call(&dir, "init", &[], None, ""), "rows=0 pending=0");
    assert_eq!(state(&dir).status, Status::Open);
    let make = |i: usize, fence, action| {
        let s = state(&dir);
        Card {
            task: TASK.into(),
            seat: names[i].into(),
            seq: s.seq + 1,
            previous: s.previous,
            fence_token: fence,
            action,
        }
        .sign(&keys[i])
        .unwrap()
    };
    let apply = |signed: &Signed, code: &str| {
        let before = state(&dir);
        let replay = || call(&dir, "replay-check", &[], None, "");
        let old = replay();
        call(&dir, "run-once", &["accept"], Some(signed), code);
        let after = state(&dir);
        if code.is_empty() {
            assert_eq!(after.seq, before.seq + 1);
            assert_ne!(after.previous, before.previous);
            println!(
                "card={} fence={} actor={} builder={} {:?}",
                after.seq, after.fence_token, signed.card.seat, after.builder, after.status
            );
        } else {
            assert!(before == after);
            assert_eq!(replay(), old);
            println!("rejected {code} unchanged");
        }
    };
    let assign = |i: usize| Action::Claim {
        reassign_to: Some(names[i].into()),
    };

    let repo = dir.join("fixture");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    fs::write(repo.join("trial-input"), "4 6 9").unwrap();
    git(&repo, &["add", "trial-input"]);
    git(&repo, &["commit", "-qm", "synthetic score inputs"]);
    let work = |i: usize| {
        use qorlounge_d::seat::{Cycle, Portable, Subprocess, Work};
        let root = dir.join("workers");
        let mut worker = Subprocess {
            repo: repo.clone(),
            root: root.clone(),
            program: std::env::current_exe().unwrap(),
            args: vec!["--exact".into(), "offline_room".into()],
            tree: Portable,
        };
        let fence = i as u64 + 1;
        let req = Work {
            task: TASK,
            seat: names[i],
            fence,
            slot: i as u16 + 1,
            ttl: std::time::Duration::from_secs(30),
        };
        let mut db = Lounge::open_existing(&dir.join("room.db"), roster.clone()).unwrap();
        assert!(matches!(
            db.step(&req, &mut worker, &keys[i]).unwrap(),
            Cycle::Success
        ));
        let tree = root.join(qor_verify_core::sha256_hex(
            format!("{}:{}:{}", TASK, names[i], fence).as_bytes(),
        ));
        assert!(!repo.join("answer").exists());
        git(&tree, &["add", "answer"]);
        git(
            &tree,
            &["commit", "-qm", &format!("synthetic worker {fence}")],
        );
        let head = git(&tree, &["rev-parse", "HEAD"]);
        assert_eq!(
            git(&tree, &["show", "-s", "--format=%ae"]),
            "218774523+ConWan30@users.noreply.github.com"
        );
        println!(
            "isolated worker {} answer={} head={}",
            names[i],
            git(&repo, &["show", &format!("{head}:answer")]),
            &head[..9]
        );
        head
    };

    let first = make(0, 1, Action::Claim { reassign_to: None });
    apply(&first, "");
    apply(&first, "error=Sequence");
    let a = &work(0);
    assert_eq!(git(&repo, &["show", &format!("{a}:answer")]), "10");
    apply(&make(0, 1, commit(a)), "");
    apply(&make(0, 1, endorse(a)), "error=Role");
    apply(
        &make(
            3,
            1,
            Action::Challenge {
                head_sha: a.clone(),
                notes: "Sum all three inputs".into(),
            },
        ),
        "",
    );
    assert_eq!(state(&dir).status, Status::ChangesRequested);

    // Beta computes the right value but loses the assignment before submission.
    apply(&make(4, 2, assign(1)), "");
    let b = &work(1);
    assert_eq!(git(&repo, &["show", &format!("{b}:answer")]), "19");
    let late = make(1, 2, commit(b));
    apply(&make(4, 3, assign(2)), "");
    apply(&late, "error=StaleFence");
    let c = &work(2);
    assert_eq!(fs::read_dir(dir.join("workers")).unwrap().count(), 3);
    apply(&make(2, 3, commit(c)), "");
    apply(&make(3, 3, endorse(a)), "error=Head");
    assert_eq!(state(&dir).status, Status::InReview);

    let pack = || call(&dir, "blind-pack", &[TASK, "--head-sha", c], None, "");
    let packet = pack();
    assert_eq!(packet, pack());
    assert_eq!(git(&repo, &["show", &format!("{c}:answer")]), "19");
    for name in names {
        assert!(!packet.contains(name));
    }
    assert!(!packet.contains("github.com") && !packet.contains("Synthetic change"));
    let p: Value = serde_json::from_str(&packet).unwrap();
    let digest = p["packet_sha256"].as_str().unwrap();
    println!("blind packet stable; names, URL and summary absent");
    apply(&make(3, 3, endorse(c)), "");
    let score = || Score {
        verdict: "APPROVE".into(),
        block_count: 0,
        should_count: 0,
        nit_count: 0,
        head_sha: c.clone(),
        packet_sha256: digest.into(),
    };
    let db = Lounge::open_existing(&dir.join("room.db"), roster).unwrap();
    assert_eq!(
        db.record_blind_score(TASK, digest, score(), &keys[2]),
        Err(Error::Role)
    );
    assert_eq!(
        db.record_blind_score(TASK, digest, score(), &keys[3]),
        Ok(())
    );
    assert_eq!(
        db.record_blind_score(TASK, digest, score(), &keys[3]),
        Err(Error::Store)
    );
    drop(db);
    println!("review score accepted once; builder and duplicate rejected");
    let end = state(&dir);
    assert_eq!(end.status, Status::ReadyForOwner);
    assert_eq!(end.builder, names[2]);
    assert_eq!(end.seq, 7);
    assert_eq!(end.fence_token, 3);
    assert_eq!(end.head_sha.as_deref(), Some(c.as_str()));
    let result = call(&dir, "replay-check", &[], None, "");
    assert_eq!(result, "rows=7 pending=7");
    println!("restarted {result} head={c} READY_FOR_OWNER");
}
