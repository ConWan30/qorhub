mod common;
use common::*;
use qorlounge_d::{
    card::{Action, Status},
    seat::{ports, Cycle, Mock, Work},
    Error,
};
use std::{collections::HashSet, time::Duration};

fn work() -> Work<'static> {
    Work { task: "T-1", seat: "A", fence: 1, slot: 1, ttl: Duration::from_secs(2) }
}

fn failed(error: &str, tree: &str) -> Cycle {
    Cycle::Failed { error: error.into(), tree: tree.into() }
}

#[test]
fn stall() {
    let mut db = fresh();
    let k = key("A");
    apply(&mut db, "A", 1, claim());
    let mut mock = Mock([
        failed("e", "x"), failed("e","x"), failed("e","y"), failed("e","y"),
        failed("no file","y"), failed("no file","y"), Cycle::Success,
        failed("no file","y"), failed(" NO \tFILE\n","y"), failed("No file","y"),
        Cycle::Success,
    ].into());
    for _ in 0..9 {
        assert!(!matches!(db.step(&work(), &mut mock, &k).unwrap(), Cycle::Escalated));
        assert_eq!(db.state("T-1").unwrap().status, Status::Claimed);
    }
    assert!(matches!(db.step(&work(), &mut mock, &k).unwrap(), Cycle::Escalated));
    assert_eq!(db.state("T-1").unwrap().status, Status::Escalated);
    assert_eq!(db.pending(), Ok(1));
    assert_eq!(db.replay_check(), Ok(2));
    assert_eq!(db.step(&work(), &mut mock, &k).err(), Some(Error::Transition));
    assert_eq!(mock.0.len(), 1);
}

#[test]
fn admission() {
    let mut db = fresh();
    let before = apply(&mut db,"A",1,claim());
    let mut mock = Mock([Cycle::Escalated, Cycle::TimedOut].into());
    for (request, signer, code) in [
        (Work { fence: 0, ..work() }, "A", Error::StaleFence),
        (Work { fence: 2, ..work() }, "A", Error::Fence),
        (Work { seat: "B", ..work() }, "B", Error::Role),
        (work(), "B", Error::Role),
        (Work { slot: 245, ..work() }, "A", Error::Slot),
        (Work { ttl: Duration::ZERO, ..work() }, "A", Error::Lease),
    ] {
        assert_eq!(db.step(&request, &mut mock, &key(signer)).err(), Some(code));
        assert_eq!(mock.0.len(), 2);
        assert!(db.state("T-1").unwrap() == before);
    }
    assert_eq!(db.step(&work(), &mut mock, &key("A")).err(), Some(Error::Process));
    assert!(matches!(db.step(&work(), &mut mock, &key("A")).unwrap(), Cycle::Escalated));
    assert_eq!(db.state("T-1").unwrap().status, Status::Escalated);
}

#[test]
fn all_slots() {
    let mut allocated = HashSet::new();
    for slot in 0..245 {
        let range = ports(slot).unwrap();
        assert_eq!(*range.start(), 41000 + slot * 100);
        assert_eq!(range.clone().count(), 100);
        for port in range { assert!(allocated.insert(port)); }
    }
    assert_eq!(ports(245), Err(Error::Slot));
    assert_eq!(ports(u16::MAX), Err(Error::Slot));
}

#[cfg(unix)]
#[test]
fn subprocess() {
    use qorlounge_d::seat::{Portable, Subprocess};
    use std::{fs, process::Command, time::Instant};
    let dir = scratch();
    let repo = dir.join("repo");
    let root = dir.join("trees");
    fs::create_dir(&repo).unwrap();
    for args in [vec!["init", "-q"], vec![
        "-c", "user.name=ConWan30", "-c", "user.email=218774523+ConWan30@users.noreply.github.com",
        "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "fixture",
    ]] {
        assert!(Command::new("git").args(args).current_dir(&repo).status().unwrap().success());
    }
    let mut db = fresh();
    apply(&mut db, "A", 1, claim());
    let mut runner = Subprocess {
        repo: repo.clone(), root: root.clone(), program: "/bin/sh".into(), tree: Portable,
        args: vec!["-c".into(),
            r#"test "$QOR_PORT_BASE" = 41100 && test "$QOR_FENCE_TOKEN" = 1 && test -z "$HOME" && echo ok > worker"#.into()],
    };
    let a = key("A");
    let stale = Work { fence: 0, ..work() };
    assert_eq!(db.step(&stale, &mut runner, &a).err(), Some(Error::StaleFence));
    assert!(!root.exists());
    assert!(matches!(db.step(&work(), &mut runner, &a).unwrap(), Cycle::Success));
    assert!(!repo.join("worker").exists());
    let first = fs::read_dir(&root).unwrap().next().unwrap().unwrap().path();
    assert_eq!(fs::read_to_string(first.join("worker")).unwrap(), "ok\n");
    runner.args[1] = "echo failure >&2; exit 2".into();
    let failure = db.step(&work(), &mut runner, &a).unwrap();
    let Cycle::Failed { error, .. } = failure else { panic!("expected failure"); };
    assert!(!error.contains("failure"));
    let actual = runner.root.clone();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&actual, &link).unwrap();
    runner.root = link;
    assert_eq!(db.step(&work(), &mut runner, &a).err(), Some(Error::Tree));
    runner.root = actual;
    runner.program = "sh".into();
    assert_eq!(db.step(&work(), &mut runner, &a).err(), Some(Error::Usage));
    runner.program = "/bin/sh".into();
    apply(&mut db, "O", 2, Action::Claim { reassign_to: Some("B".into()) });
    assert_eq!(db.step(&work(), &mut runner, &a).err(), Some(Error::StaleFence));
    let second = Work { fence: 2, seat: "B", ttl: Duration::from_millis(120), ..work() };
    runner.args[1] = "test ! -f worker || exit 3; sleep 8 & wait".into();
    let start = Instant::now();
    assert!(matches!(db.step(&second, &mut runner, &key("B")).unwrap(), Cycle::Escalated));
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
    assert_eq!(fs::read_to_string(first.join("worker")).unwrap(), "ok\n");
    assert_eq!(db.replay_check(), Ok(3));
}
