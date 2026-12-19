mod common;
use common::*;
use qorlounge_d::{
    card::{canonical, Status},
    ipc::{serve_one, Client, Local},
    store::Lounge,
    Error,
};
use serde_json::{json, Value};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

const DAEMON: &str = env!("CARGO_BIN_EXE_qorlounge-d");

fn private_fixture(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn fixture() -> PathBuf {
    let dir = scratch();
    fs::write(dir.join("room.json"), canonical(&room()).unwrap()).unwrap();
    let keys = dir.join(".qorhub-keys");
    fs::create_dir(&keys).unwrap();
    private_fixture(&keys.join("a.key"), &key("A").to_bytes());
    Lounge::open(&dir.join("room.db"), room()).unwrap();
    dir
}

fn local(bin: &Path, home: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear();
    for name in [
        "PATH",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
    ] {
        if let Some(v) = env::var_os(name) {
            cmd.env(name, v);
        }
    }
    cmd.env("HOME", home).env("USERPROFILE", home);
    cmd
}

fn cli(dir: &Path, action: &str) -> Command {
    let mut cmd = local(Path::new(DAEMON), dir);
    cmd.arg(action).arg(dir);
    cmd
}

fn send(cmd: &mut Command, input: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn success(out: Output) -> Vec<u8> {
    assert!(out.status.success() && out.stderr.is_empty());
    out.stdout
}

fn rejected(out: Output, expected: Error) {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).lines().last(),
        Some(format!("error={expected:?}").as_str())
    );
}

#[test]
fn clients_use_only_ipc() {
    // No database or roster at the client path.
    let dir = scratch();
    let mut db = fresh();
    let signed = event(&db, "A", 1, claim()).sign(&key("A")).unwrap();

    let client = Client::new(&dir);
    let socket = Local::bind(&dir.join("ipc")).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..7 {
            serve_one(&socket, &mut db).unwrap();
        }
        assert_eq!(db.replay_check(), Ok(1));
    });
    assert_eq!(client.status().unwrap().outbox_pending, 0);
    let reply = success(send(
        &mut cli(&dir, "send-card"),
        &canonical(&signed).unwrap(),
    ));
    assert_eq!(reply, b"\"CLAIMED\"\n");
    assert_eq!(client.task_state("T-1").unwrap().status, Status::Claimed);
    assert_eq!(client.submit_card(&signed), Err(Error::Sequence));
    for args in [&[][..], &["T-1"][..]] {
        let data = success(cli(&dir, "ipc-status").args(args).output().unwrap());
        let value: Value = serde_json::from_slice(&data).unwrap();
        if args.is_empty() {
            assert_eq!(value["tasks"][0]["task"], "T-1");
        } else {
            assert_eq!(value["status"], "CLAIMED");
        }
    }
    assert_eq!(success(cli(&dir, "ping").output().unwrap()), b"ok\n");
    server.join().unwrap();
    assert_eq!(client.status().err(), Some(Error::Ipc));
    rejected(cli(&dir, "ping").output().unwrap(), Error::Ipc);
    assert!(!dir.join("room.db").exists());
}

#[cfg(unix)]
mod sockets {
    use super::*;
    use qorlounge_d::{
        card::{Action, Reason, MAX_JSON_BYTES},
        ipc::LocalIpc,
    };
    use std::{
        io::{BufRead, BufReader},
        net::Shutdown,
        os::unix::{fs::PermissionsExt, net::UnixStream},
    };

    fn raw(dir: &Path, bytes: &[u8]) -> Vec<u8> {
        let mut stream = UnixStream::connect(dir.join("room.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .unwrap();
        stream.write_all(bytes).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        BufReader::new(stream)
            .read_until(b'\n', &mut reply)
            .unwrap();
        reply
    }

    #[test]
    fn frames_and_stale_fence() {
        let dir = scratch();
        let socket = Local::bind(&dir).unwrap();
        let mut db = fresh();
        apply(&mut db, "A", 1, claim());
        let stale = event(
            &db,
            "A",
            0,
            Action::Escalate {
                reason: Reason::Human,
            },
        )
        .sign(&key("A"))
        .unwrap();
        let mut bytes = canonical(&stale).unwrap();
        bytes.push(b'\n');
        let valid = b"{\"op\":\"status\"}";
        let bad = [
            valid.to_vec(),
            b"{\n".to_vec(),
            b"{\"op\":\"status\",\"x\":0}\n".to_vec(),
            b"{\"op\": \"status\"}\n".to_vec(),
            b"{\"op\":\"status\",\"op\":\"status\"}\n".to_vec(),
            [vec![b'x'; MAX_JSON_BYTES], vec![b'\n']].concat(),
        ];
        let count = bad.len() + 2;
        let server = thread::spawn(move || {
            for _ in 0..count {
                serve_one(&socket, &mut db).unwrap();
            }
            assert_eq!(db.replay_check(), Ok(1));
        });
        for frame in bad {
            assert_eq!(raw(&dir, &frame), b"ERR Card\n");
        }
        assert_eq!(raw(&dir, &bytes), b"ERR StaleFence\n");
        let status: Value =
            serde_json::from_slice(&raw(&dir, b"{\"op\":\"status\"}\nignored\n")).unwrap();
        assert_eq!(status["tasks"][0]["status"], "CLAIMED");
        server.join().unwrap();
    }

    #[test]
    fn endpoint_permissions_and_stale_socket() {
        let home = scratch();
        let dir = home.join("ipc");
        let path = dir.join("room.sock");
        let socket = Local::bind(&dir).unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(Client::new(&home).status().err(), Some(Error::Ipc));
        assert_eq!(socket.accept().err(), Some(Error::Ipc));
        drop(socket);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(Local::bind(&dir).err(), Some(Error::Ipc));
        let other = scratch();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(Local::bind(&other).err(), Some(Error::Ipc));
    }

    #[test]
    fn silent_peer_times_out_and_server_continues() {
        let dir = scratch();
        let socket = Local::bind(&dir.join("ipc")).unwrap();
        let server = thread::spawn(move || {
            let mut db = fresh();
            serve_one(&socket, &mut db).unwrap();
            serve_one(&socket, &mut db).unwrap();
            serve_one(&socket, &mut db).unwrap();
        });
        let start = Instant::now();
        assert_eq!(raw(&dir.join("ipc"), b"{"), b"ERR Card\n");
        // Open a second connection and leave its write side open.
        let stream = UnixStream::connect(dir.join("ipc/room.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(9)))
            .unwrap();
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        assert_eq!(reply, "ERR Ipc\n");
        assert!(start.elapsed() >= Duration::from_secs(4));
        assert!(Client::new(&dir).status().is_ok());
        server.join().unwrap();
    }

    #[test]
    fn client_rejects_invalid_replies() {
        let home = scratch();
        let socket = Local::bind(&home.join("ipc")).unwrap();
        let responses = [
            b"{}\n".to_vec(),
            b"ERR Unknown\n".to_vec(),
            b"{\"outbox_pending\":0,\"seats\":[],\"tasks\":[]}\n".to_vec(),
            serde_json::to_vec(&fresh().status_summary().unwrap()).unwrap(),
            [vec![b' '; MAX_JSON_BYTES], vec![b'\n']].concat(),
        ];
        for reply in responses {
            thread::scope(|scope| {
                scope.spawn(|| {
                    let mut stream = socket.accept().unwrap();
                    BufReader::new(&mut stream)
                        .read_until(b'\n', &mut Vec::new())
                        .unwrap();
                    let _ = stream.write_all(&reply);
                });
                assert_eq!(Client::new(&home).status().err(), Some(Error::Ipc));
            });
        }
    }
}

#[test]
fn config_is_scoped_and_deterministic() {
    let dir = fixture();
    private_fixture(&dir.join(".qorhub-keys/a.token"), b"fixture-file");
    let exe = env::current_exe().unwrap();
    let config = || {
        let mut command = cli(&dir, "mcp-config");
        command
            .env("QORHUB_TOKEN_A", "qht_fixture")
            .env("GH_TOKEN", "fixture-gh");
        command
    };
    let mut first = None;
    for client in ["codex", "cursor", "agy", "devin"] {
        let data = success(
            config()
                .args(["--seat", "A", "--client", client, "--mcp-bin"])
                .arg(&exe)
                .output()
                .unwrap(),
        );
        assert_eq!(first.get_or_insert_with(|| data.clone()), &data);
        let text = std::str::from_utf8(&data).unwrap();
        assert!(!text.contains("qht_") && !text.contains("fixture-"));
        let bytes = key("A").to_bytes();
        assert!(!data.windows(32).any(|w| w == bytes));
        assert_eq!(
            serde_json::from_slice::<Value>(&data).unwrap(),
            json!({"mcpServers":{"qorlounge":{"command":exe.canonicalize().unwrap(),"args":[dir.canonicalize().unwrap(),"A"]}}})
        );
    }
    for bad in [
        vec!["--seat", "Z"],
        vec!["--seat", "A", "--client", "custom"],
        vec!["--seat", "A", "--client", "other"],
        vec!["--seat", "A", "--seat", "B"],
        vec!["--client", "agy"],
    ] {
        let out = config()
            .args(&bad)
            .arg("--mcp-bin")
            .arg(&exe)
            .output()
            .unwrap();
        rejected(
            out,
            if bad.contains(&"Z") {
                Error::Identity
            } else {
                Error::Usage
            },
        );
    }
    for bad in [PathBuf::from("relative"), dir.clone(), dir.join("missing")] {
        let out = config()
            .args(["--seat", "A", "--mcp-bin"])
            .arg(bad)
            .output()
            .unwrap();
        rejected(out, Error::Usage);
    }
}

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn stdio_bridge_against_daemon() {
    let mcp = Path::new(DAEMON).with_file_name(format!("qorlounge-mcp{}", env::consts::EXE_SUFFIX));
    // A single-package test run may not have built the sibling yet.
    if !mcp.is_file() {
        assert!(Command::new(env!("CARGO"))
            .args(["build", "--offline", "--locked", "-p", "qorlounge-mcp"])
            .status()
            .unwrap()
            .success());
    }
    let dir = fixture();
    let config = success(
        cli(&dir, "mcp-config")
            .args(["--seat", "A"])
            .output()
            .unwrap(),
    );
    let cfg: Value = serde_json::from_slice(&config).unwrap();
    let entry = &cfg["mcpServers"]["qorlounge"];
    let program = Path::new(entry["command"].as_str().unwrap());
    assert_eq!(program, mcp.canonicalize().unwrap());
    let mut daemon = Daemon(cli(&dir, "serve").stdout(Stdio::null()).spawn().unwrap());
    let client = Client::new(&dir);
    let start = Instant::now();
    while client.status().is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(10) && daemon.0.try_wait().unwrap().is_none()
        );
        thread::sleep(Duration::from_millis(10));
    }
    let mut input = Vec::new();
    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lounge_status","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lounge_claim","arguments":{"task":"T-1","fence_token":1}}}),
    ] {
        writeln!(input, "{req}").unwrap();
    }
    let output = success(send(
        local(program, &dir).args(
            entry["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap()),
        ),
        &input,
    ));
    let replies: Vec<Value> = std::str::from_utf8(&output)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(replies.len(), 4);
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], "qorlounge-mcp");
    let tools: Vec<_> = replies[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tools,
        [
            "lounge_status",
            "lounge_claim",
            "lounge_commit",
            "lounge_review",
            "lounge_escalate"
        ]
    );
    assert_eq!(
        replies[2]["result"]["structuredContent"]["outbox_pending"],
        0
    );
    assert_eq!(
        replies[3]["result"]["structuredContent"]["status"],
        "CLAIMED"
    );
    assert_eq!(client.task_state("T-1").unwrap().builder, "A");
}

fn repo(dir: &Path) -> PathBuf {
    let repo = dir.join("repo");
    fs::create_dir(&repo).unwrap();
    for args in [
        vec!["init", "-q"],
        vec![
            "-c",
            "user.name=ConWan30",
            "-c",
            "user.email=218774523+ConWan30@users.noreply.github.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--allow-empty",
            "-qm",
            "fixture",
        ],
    ] {
        assert!(local(Path::new("git"), dir)
            .current_dir(&repo)
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    repo
}

// Re-enter only this test in a child. Record argument boundaries, names of
// variables and comparison results. Never persist the credential itself.
#[test]
fn mock_worker() {
    let args: Vec<String> = env::args().skip(1).collect();
    if !args.starts_with(&["--exact".into(), "mock_worker".into(), "T-1".into()]) {
        return;
    }
    let names: Vec<_> = env::vars_os()
        .map(|(name, _)| name.to_string_lossy().to_ascii_uppercase())
        .collect();
    let token = env::var("QORHUB_TOKEN_A").unwrap();
    let record = json!({
        "cwd":env::current_dir().unwrap().canonicalize().unwrap(),
        "args":args,"names":names,"port":env::var("QOR_PORT_BASE").unwrap(),
        "fence":env::var("QOR_FENCE_TOKEN").unwrap(),
        "scoped":token=="fixture-scoped","file":token=="fixture-file",
    });
    fs::write("worker.json", serde_json::to_vec(&record).unwrap()).unwrap();
    if args.last().unwrap() == "sleep" {
        thread::sleep(Duration::from_secs(30));
    }
}

#[test]
fn seat_argv_environment_and_lease() {
    let dir = fixture();
    let repo = repo(&dir);
    let mut db = Lounge::open_existing(&dir.join("room.db"), room()).unwrap();
    apply(&mut db, "A", 1, claim());
    drop(db);
    let exe = env::current_exe().unwrap();
    let template = dir.join("profile.json");
    let mut profile = json!({"seat":"A","allowed_dir":exe.parent().unwrap(),"program":exe,
        "argv":["--exact","mock_worker","{task}","{seat}","{branch}","{note}"]});
    let save = |value: &Value| fs::write(&template, serde_json::to_vec(value).unwrap()).unwrap();
    save(&profile);
    let run = |fence: &str, note: &str, scoped: bool| {
        let mut cmd = cli(&dir, "run-once");
        let ttl = if note == "sleep" { "1" } else { "15" };
        cmd.args(["exec-seat", "T-1", "A", fence, "2", ttl])
            .arg(&repo)
            .arg("custom")
            .arg(&template)
            .args(["--branch", "feat/one", "--note", note]);
        for name in [
            "QORHUB_TOKEN_B",
            "QORHUB_TOKEN",
            "GITHUB_TOKEN",
            "GITHUB_TOKEN_ALT",
            "GH_TOKEN",
            "API_KEY",
            "OTHER_SECRET",
        ] {
            cmd.env(name, "fixture-blocked");
        }
        if scoped {
            cmd.env("QORHUB_TOKEN_A", "fixture-scoped");
        }
        let out = cmd.output().unwrap();
        for data in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(data).contains("fixture-"));
        }
        out
    };
    let trees = dir.join("trees");
    let stale = run("0", "note", true);
    rejected(stale, Error::StaleFence);
    assert!(!trees.exists());
    profile["extra"] = json!(true);
    save(&profile);
    rejected(run("1", "note", true), Error::Usage);
    profile.as_object_mut().unwrap().remove("extra");
    for bad in ["{unknown}", "prefix{task}", "{note}suffix"] {
        profile["argv"][5] = json!(bad);
        save(&profile);
        rejected(run("1", "note", true), Error::Usage);
    }
    profile["argv"][5] = json!("{note}");
    profile["seat"] = json!("B");
    save(&profile);
    rejected(run("1", "note", true), Error::Role);
    assert!(!trees.exists());
    profile["seat"] = json!("A");
    save(&profile);
    let missing = run("1", "note", false);
    rejected(missing, Error::Secret);
    rejected(run("1", "fixture-scoped", true), Error::Secret);
    let worker = trees.join(qor_verify_core::sha256_hex(b"T-1:A:1"));
    assert!(!worker.join("worker.json").exists());
    private_fixture(&dir.join(".qorhub-keys/a.token"), b"fixture-file");
    for scoped in [true, false] {
        let note = "two words; $(echo literal) & more";
        assert_eq!(success(run("1", note, scoped)), b"ok\n");
        let record: Value =
            serde_json::from_slice(&fs::read(worker.join("worker.json")).unwrap()).unwrap();
        assert_eq!(
            record["args"],
            json!(["--exact", "mock_worker", "T-1", "A", "feat/one", note])
        );
        assert_eq!(record["cwd"], json!(worker.canonicalize().unwrap()));
        assert_eq!(record["port"], "41200");
        assert_eq!(record["fence"], "1");
        assert_eq!(record["scoped"], scoped);
        assert_eq!(record["file"], !scoped);
        for name in record["names"].as_array().unwrap() {
            assert!(matches!(
                name.as_str().unwrap(),
                "PATH"
                    | "SYSTEMROOT"
                    | "WINDIR"
                    | "TEMP"
                    | "TMP"
                    | "TMPDIR"
                    | "LANG"
                    | "QOR_PORT_BASE"
                    | "QOR_FENCE_TOKEN"
                    | "QORHUB_TOKEN_A"
            ));
        }
    }
    assert!(!repo.join("worker.json").exists());
    let start = Instant::now();
    assert_eq!(success(run("1", "sleep", true)), b"escalated\n");
    assert!(start.elapsed() < Duration::from_secs(12));
    let db = Lounge::open_existing(&dir.join("room.db"), room()).unwrap();
    assert_eq!(db.replay_check(), Ok(2));
    assert_eq!(db.state("T-1").unwrap().status, Status::Escalated);
    let conn = rusqlite::Connection::open(dir.join("room.db")).unwrap();
    let data: Vec<u8> = conn
        .query_row("SELECT envelope FROM cards WHERE seq=2", [], |row| {
            row.get(0)
        })
        .unwrap();
    let event: Value = serde_json::from_slice(&data).unwrap();
    assert_eq!(event["card"]["action"]["reason"], "LEASE");
}

#[test]
fn concurrent_seat_lock() {
    let home = fixture();
    let other = fixture();
    let exe = env::current_exe().unwrap();
    let profile = home.join("local.json");
    fs::write(&profile,json!({"seat":"A","allowed_dir":exe.parent().unwrap(),"program":exe,"argv":["--exact","mock_worker","{task}","{note}"]}).to_string()).unwrap();
    for dir in [&home, &other] {
        repo(dir);
        let mut db = Lounge::open_existing(&dir.join("room.db"), room()).unwrap();
        apply(&mut db, "A", 1, claim());
    }
    let run = |dir: &Path, note: &str| {
        let mut cmd = local(Path::new(DAEMON), &home);
        cmd.arg("run-once")
            .arg(dir)
            .args(["exec-seat", "T-1", "A", "1", "5", "6"])
            .arg(dir.join("repo"))
            .arg("custom")
            .arg(&profile)
            .args(["--note", note])
            .env("QORHUB_TOKEN_A", "fixture-scoped");
        cmd
    };
    let marker = |dir: &Path| {
        dir.join("trees")
            .join(qor_verify_core::sha256_hex(b"T-1:A:1"))
            .join("worker.json")
    };
    let mut first = run(&home, "sleep")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !marker(&home).is_file() {
        assert!(start.elapsed() < Duration::from_secs(5) && first.try_wait().unwrap().is_none());
        thread::sleep(Duration::from_millis(20));
    }
    rejected(run(&other, "second").output().unwrap(), Error::Slot);
    assert!(!marker(&other).exists());
    assert_eq!(success(first.wait_with_output().unwrap()), b"escalated\n");
    assert_eq!(success(run(&other, "second").output().unwrap()), b"ok\n");
    assert!(marker(&other).is_file());
}

#[cfg(unix)]
#[test]
fn descendant_lease() {
    use qorlounge_d::seat::{Cycle, Portable, Subprocess, Work};
    for trap in ["", "trap '' TERM; "] {
        let dir = fixture();
        let mut db = fresh();
        apply(&mut db, "A", 1, claim());
        let pid = dir.join("pid");
        let mut runner = Subprocess {
            repo: repo(&dir),
            root: dir.join("trees"),
            program: "/bin/sh".into(),
            tree: Portable,
            args: vec![
                "-c".into(),
                format!("({trap}exec sleep 60) & echo $! > \"$1\"; wait").into(),
                "worker".into(),
                pid.clone().into(),
            ],
        };
        let w = Work {
            task: "T-1",
            seat: "A",
            fence: 1,
            slot: 5,
            ttl: Duration::from_secs(2),
        };
        assert!(matches!(
            db.step(&w, &mut runner, &key("A")).unwrap(),
            Cycle::Escalated
        ));
        let child: i32 = fs::read_to_string(pid).unwrap().trim().parse().unwrap();
        assert!(child > 1);
        let start = Instant::now();
        // SAFETY: signal zero checks existence without delivering a signal.
        while unsafe { libc::kill(child, 0) } == 0 {
            assert!(start.elapsed() < Duration::from_secs(3));
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }
}
