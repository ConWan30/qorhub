mod common;
use common::*;
use qorlounge_d::{
    bridge::Token, card::{canonical, local_signer, Status},
    ipc::{serve_one, LocalIpc}, Error, Result,
};
use std::{
    cell::RefCell, fs, io::{Cursor, Read, Write}, process::{Command, Output, Stdio}, rc::Rc,
};

struct Memory {
    input: Cursor<Vec<u8>>,
    output: Rc<RefCell<Vec<u8>>>,
}

impl Read for Memory {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { self.input.read(buf) }
}
impl Write for Memory {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.borrow_mut().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
impl LocalIpc for Memory {
    type Stream = Self;
    fn accept(&self) -> Result<Self> {
        Ok(Self { input: self.input.clone(), output: self.output.clone() })
    }
}

#[test]
fn local_frames() {
    let mut db = fresh();
    let signed = event(&db, "A", 1, claim()).sign(&key("A")).unwrap();
    let mut bytes = canonical(&signed).unwrap();
    bytes.extend_from_slice(b"\nignored\n");
    let mut socket = Memory { input: Cursor::new(bytes), output: Rc::default() };
    serve_one(&socket, &mut db).unwrap();
    assert_eq!(*socket.output.borrow(), b"\"CLAIMED\"\n");
    socket.output = Rc::default();
    socket.input = Cursor::new(vec![b'x'; 65537]);
    serve_one(&socket, &mut db).unwrap();
    assert_eq!(*socket.output.borrow(), b"ERR Card\n");
    assert_eq!(db.replay_check(), Ok(1));
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(qorlounge_d::ipc::Local::bind(&dir).err(), Some(Error::Ipc));
    }
}

#[test]
fn lookup() {
    let dir = scratch();
    assert_eq!(Token::lookup(&dir, "../A", |_| None).err(), Some(Error::Identity));
    assert_eq!(Token::lookup(&dir, "A", |_| None).err(), Some(Error::Secret));
    assert!(Token::lookup(&dir, "a-b", |var| match var {
        "QORHUB_TOKEN_A_B" => Some("ok".into()),
        _ => Some("invalid\nvalue".into()),
    }).is_ok());
    assert!(Token::lookup(&dir, "A", |var| {
        (var == "QORHUB_TOKEN").then(|| "fallback".into())
    }).is_ok());
    for s in ["\n", "bad\nvalue", &"x".repeat(4097)] {
        assert_eq!(Token::lookup(&dir, "A", |_| Some(s.into())).err(), Some(Error::Secret));
    }
    let path = dir.join("a-b.token");
    fs::write(&path, b"fixture\n").unwrap();
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(Token::lookup(&dir, "A_B", |_| None).is_ok());
    fs::write(dir.join("large.token"), [b'a'; 4097]).unwrap();
    assert_eq!(Token::lookup(&dir, "large", |_| None).err(), Some(Error::Secret));
    fs::write(dir.join("a.key"), b"short").unwrap();
    assert_eq!(local_signer(&dir, "A").err(), Some(Error::Secret));
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        let linked = scratch().join("linked");
        std::os::unix::fs::symlink(&dir, &linked).unwrap();
        assert_eq!(Token::lookup(&linked, "A_B", |_| None).err(), Some(Error::Secret));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(Token::lookup(&dir, "A_B", |_| None).err(), Some(Error::Secret));
    }
}

#[test]
fn cli() {
    let dir = scratch();
    let keys = dir.join(".qorhub-keys");
    fs::create_dir(&keys).unwrap();
    fs::write(dir.join("room.json"), canonical(&room()).unwrap()).unwrap();
    let seed = key("A").to_bytes();
    let mut random = [0; 16];
    getrandom::getrandom(&mut random).unwrap();
    let marker = format!("{}{:x}", "qht_", u128::from_le_bytes(random));
    let path = keys.join("a.key");
    fs::write(&path, seed).unwrap();
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let check = |bytes: &[u8]| {
        for needle in [seed.as_slice(), marker.as_bytes()] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
    };
    let call = |command: &str, args: &[&str], input: &[u8], code: i32| -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_qorlounge-d"))
            .env("HOME",&dir).env("USERPROFILE",&dir).env("QORHUB_TOKEN_A",&marker)
            .arg(command).arg(&dir).args(args)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        check(&output.stderr);
        check(&output.stdout);
        assert_eq!(output.status.code(), Some(code));
        output
    };
    call("status", &["T-1"], b"", 1);
    call("init", &[], b"", 0);
    let claim_args = ["sign","T-1","A","0","0"];
    let data = canonical(&claim()).unwrap();
    call("run-once", &claim_args, &data, 0);
    let old = call("run-once", &claim_args, &data, 1);
    assert_eq!(old.stderr, b"error=StaleFence\n");
    let old_seq = call("run-once", &["sign","T-1","A","1","0"], &data, 1);
    assert_eq!(old_seq.stderr, b"error=Sequence\n");
    let payload = qorlounge_d::card::Action::Commit {
        branch: "work".into(), pr_url: "https://github.com/example/test/pull/1".into(),
        head_sha: "abc1234".into(), result_summary: marker.clone(),
        envelope_sha256: None,
    };
    let reject = call("run-once", &["sign","T-1","A","1","1"], &canonical(&payload).unwrap(), 1);
    assert_eq!(reject.stderr, b"error=Card\n");
    let bad = call("run-once", &["accept"], marker.as_bytes(), 1);
    assert_eq!(bad.stderr, b"error=Card\n");
    let status = call("status", &["T-1"], b"", 0);
    let state: qorlounge_d::card::State = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(state.status, Status::Claimed);
    assert_eq!(call("replay-check", &[], b"", 0).stdout, b"rows=1 pending=1\n");
    let mut db = qorlounge_d::store::Lounge::open(&dir.join("room.db"), room()).unwrap();
    apply(&mut db, "A", 1, qorlounge_d::card::Action::Escalate {
        reason: qorlounge_d::card::Reason::Human,
    });
    for file in fs::read_dir(&dir).unwrap() {
        let path = file.unwrap().path();
        if path.is_file() { check(&fs::read(path).unwrap()); }
    }
    let mut other = room();
    other.builders[0].public_key = seat("other").public_key;
    fs::write(dir.join("room.json"), canonical(&other).unwrap()).unwrap();
    let failure = call("replay-check", &[], b"", 1);
    assert_eq!(failure.stderr, b"row=1 error=Signature\nerror=Signature\n");
}

fn store_failure(dir: &std::path::Path, command: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_qorlounge-d"))
        .arg(command).arg(dir).arg("T-1").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stderr, b"error=Store\n");
    assert!(out.stdout.is_empty());
}

#[test]
fn linked_databases_and_sidecars() {
    use qorlounge_d::store::Lounge;

    for name in ["room.db", "room.db-wal", "room.db-shm", "room.db-journal"] {
        for kind in ["hard", "directory", #[cfg(unix)] "symbolic", #[cfg(unix)] "dangling"] {
            let room_dir = scratch();
            let db = room_dir.join("room.db");
            let entry = room_dir.join(name);
            fs::write(room_dir.join("room.json"), canonical(&room()).unwrap()).unwrap();
            if entry != db {
                drop(Lounge::open(&db, room()).unwrap());
            }
            let target = scratch().join("outside");
            if kind != "dangling" {
                drop(Lounge::open(&target, room()).unwrap());
            }
            let before = fs::read(&target).ok();
            match kind {
                "hard" => fs::hard_link(&target, &entry).unwrap(),
                "directory" => fs::create_dir(&entry).unwrap(),
                #[cfg(unix)]
                "symbolic" | "dangling" => std::os::unix::fs::symlink(&target, &entry).unwrap(),
                _ => unreachable!(),
            }
            assert_eq!(Lounge::open(&db, room()).err(), Some(Error::Store), "{kind} {name}");
            store_failure(&room_dir, "init");
            store_failure(&room_dir, "status");
            assert_eq!(fs::read(&target).ok(), before);
            assert!(entry.symlink_metadata().is_ok());
        }
    }
}

#[test]
fn creation_is_explicit() {
    use qorlounge_d::store::Lounge;

    let dir = scratch();
    let db = dir.join("room.db");
    fs::write(dir.join("room.json"), canonical(&room()).unwrap()).unwrap();
    store_failure(&dir, "status");
    assert!(!db.exists());
    // Never attach a leftover journal to a fresh database.
    drop(Lounge::open(&dir.join("room.db-wal"), room()).unwrap());
    store_failure(&dir, "init");
    assert!(!db.exists());
}

#[cfg(unix)]
#[test]
fn private_modes() {
    use qorlounge_d::store::Lounge;
    use std::os::unix::fs::PermissionsExt;

    let dir = scratch();
    let path = dir.join("room.db");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(Lounge::open(&path, room()).err(), Some(Error::Store));
    assert!(!path.exists());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut db = Lounge::open(&path, room()).unwrap();
    apply(&mut db, "A", 1, claim());
    for name in ["room.db", "room.db-wal", "room.db-shm"] {
        let file = dir.join(name);
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(Lounge::open_existing(&path, room()).err(), Some(Error::Store));
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let reader = Lounge::open_existing(&path, room()).unwrap();
    assert_eq!(reader.replay_check(), Ok(1));
}

#[test]
fn oversized_roster() {
    let dir = scratch();
    let mut roster = canonical(&room()).unwrap();
    roster.resize(65_537, b' ');
    fs::write(dir.join("room.json"), &roster).unwrap();
    let init = || Command::new(env!("CARGO_BIN_EXE_qorlounge-d"))
        .arg("init").arg(&dir).output().unwrap();
    let too_big = init();
    assert_eq!(too_big.status.code(), Some(1));
    assert_eq!(too_big.stderr, b"error=Card\n");
    assert!(!dir.join("room.db").exists());
    fs::write(dir.join("room.json"), &roster[..65_536]).unwrap();
    assert_eq!(init().status.code(), Some(0));
}
