use ed25519_dalek::SigningKey;
use qorlounge_d::{
    card::{Room, Seat},
    store::Lounge,
};
use qorlounge_mcp::{DirectClient, McpServer, TOOL_NAMES};
use serde_json::{json, Value};
use std::io::Cursor;

fn fixture_key(name: &str) -> SigningKey {
    let digest = qor_verify_core::sha256_hex(name.as_bytes());
    SigningKey::from_bytes(digest.as_bytes()[..32].try_into().unwrap())
}

fn fixture_room() -> Room {
    let seat = |n: &str| Seat {
        name: n.into(),
        public_key: fixture_key(n).verifying_key().to_bytes(),
    };
    Room {
        builders: vec![seat("A"), seat("B")],
        reviewer: seat("R"),
        owner: seat("O"),
    }
}

fn fresh_server(seat: &str) -> McpServer<DirectClient> {
    let mut nonce = [0u8; 16];
    let dir = std::env::temp_dir().join(format!(
        "ql-mcp-{}-{}",
        std::process::id(),
        qor_verify_core::sha256_hex(
            format!("{:?}", std::time::SystemTime::now()).as_bytes()
        )[..12]
            .to_owned()
    ));
    let _ = &mut nonce;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&dir).unwrap();
    let lounge = Lounge::open(&dir.join("room.db"), fixture_room()).unwrap();
    McpServer::new(seat.into(), fixture_key(seat), DirectClient::new(lounge))
}

#[test]
fn initialize_and_tools_list_expose_exactly_five_tools() {
    let mut srv = fresh_server("A");
    let init = srv
        .handle_line(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string())
        .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "qorlounge-mcp");

    let list = srv
        .handle_line(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}).to_string())
        .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, TOOL_NAMES);
}

#[test]
fn full_stdio_lifecycle_and_fail_closed_errors() {
    let mut builder = fresh_server("A");

    // Claim via stdio framing
    let reqs = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lounge_claim","arguments":{"task":"T-1","fence_token":1}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lounge_commit","arguments":{"task":"T-1","fence_token":1,"branch":"feat/p2","pr_url":"https://github.com/example-org/example-repo/pull/58","head_sha":"abcdef1","result_summary":"all checks pass"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lounge_status","arguments":{}}})
    );
    let mut out = Vec::new();
    builder
        .serve_stdio(Cursor::new(reqs.into_bytes()), &mut out)
        .unwrap();
    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["structuredContent"]["status"], "CLAIMED");
    assert_eq!(lines[1]["result"]["structuredContent"]["status"], "IN_REVIEW");
    assert_eq!(lines[2]["result"]["structuredContent"]["outbox_pending"], 2);

    // Builder attempting lounge_review is rejected fail-closed (K_builder != K_reviewer).
    let bad_rev = builder
        .handle_line(&json!({
            "jsonrpc":"2.0","id":4,"method":"tools/call",
            "params":{"name":"lounge_review","arguments":{"task":"T-1","fence_token":1,"verdict":"ENDORSE","head_sha":"abcdef1","notes":"self"}}
        }).to_string())
        .unwrap();
    assert_eq!(bad_rev["error"]["code"], -32000);
    assert_eq!(bad_rev["error"]["message"], "builder_cannot_review");

    // Stale fence -> stale_fence error
    let stale = builder
        .handle_line(&json!({
            "jsonrpc":"2.0","id":5,"method":"tools/call",
            "params":{"name":"lounge_escalate","arguments":{"task":"T-1","fence_token":0,"reason":"HUMAN"}}
        }).to_string())
        .unwrap();
    assert_eq!(stale["error"]["code"], -32000);
    assert_eq!(stale["error"]["message"], "stale_fence");

    // Escalate with current fence -> ESCALATED
    let esc = builder
        .handle_line(&json!({
            "jsonrpc":"2.0","id":6,"method":"tools/call",
            "params":{"name":"lounge_escalate","arguments":{"task":"T-1","fence_token":1,"reason":"HUMAN"}}
        }).to_string())
        .unwrap();
    assert_eq!(esc["result"]["structuredContent"]["status"], "ESCALATED");

    // Unknown tool, malformed JSON, missing args -> structured JSON-RPC errors
    let unk = builder
        .handle_line(&json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"nope","arguments":{}}}).to_string())
        .unwrap();
    assert_eq!(unk["error"]["code"], -32601);

    let malformed = builder.handle_line("{bad json").unwrap();
    assert_eq!(malformed["error"]["code"], -32700);

    let missing = builder
        .handle_line(&json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"lounge_claim","arguments":{}}}).to_string())
        .unwrap();
    assert_eq!(missing["error"]["code"], -32602);
}

#[test]
fn s2_local_ipc_client_routes_status_and_state_strictly_over_ipc() {
    let dir = std::env::temp_dir().join(format!(
        "ql-mcp-ipc-{}-{}",
        std::process::id(),
        qor_verify_core::sha256_hex(
            format!("{:?}", std::time::SystemTime::now()).as_bytes()
        )[..12]
            .to_owned()
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&dir).unwrap();

    let room = fixture_room();
    let mut lounge = Lounge::open(&dir.join("room.db"), room.clone()).unwrap();

    // Daemon stopped: lounge_status MUST fail closed with ipc_error (no direct room.db read).
    let client = qorlounge_mcp::LocalIpcClient::new(dir.clone(), room.clone()).unwrap();
    let mut srv = McpServer::new("A".into(), fixture_key("A"), client);
    let stopped = srv
        .handle_line(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lounge_status","arguments":{}}})
                .to_string(),
        )
        .unwrap();
    assert_eq!(stopped["error"]["code"], -32000);
    assert_eq!(stopped["error"]["message"], "ipc_error");

    #[cfg(unix)]
    {
        let sock = qorlounge_d::ipc::Local::bind(&dir.join("ipc")).unwrap();
        let handle = std::thread::spawn(move || {
            // Serve 3 requests: status, task_state (inside claim), submit_card (inside claim).
            for _ in 0..3 {
                qorlounge_d::ipc::serve_one(&sock, &mut lounge).unwrap();
            }
        });

        let st = srv
            .handle_line(
                &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lounge_status","arguments":{}}})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(st["result"]["structuredContent"]["outbox_pending"], 0);

        let claim = srv
            .handle_line(
                &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lounge_claim","arguments":{"task":"T-9","fence_token":1}}})
                    .to_string(),
            )
            .unwrap();
        assert_eq!(claim["result"]["structuredContent"]["status"], "CLAIMED");

        handle.join().unwrap();
    }
}
