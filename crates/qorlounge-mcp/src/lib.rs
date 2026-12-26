#![forbid(unsafe_code)]

pub mod outbox_bridge;

use ed25519_dalek::SigningKey;
use qorlounge_d::{
    card::{Action, Card, Reason, Room, Signed, State, Status, MAX_JSON_BYTES},
    ipc::Client,
    store::{Lounge, LoungeStatus},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::{BufRead, Read, Write},
    path::PathBuf,
};

pub const PROTOCOL_VERSION: &str = "2024-11-05";
pub const SERVER_NAME: &str = "qorlounge-mcp";
pub const SERVER_VERSION: &str = "0.1.0";

pub const TOOL_NAMES: [&str; 5] = [
    "lounge_status",
    "lounge_claim",
    "lounge_commit",
    "lounge_review",
    "lounge_escalate",
];

pub trait LoungeClient {
    fn room(&self) -> &Room;
    fn status(&mut self) -> Result<LoungeStatus>;
    fn task_state(&mut self, task: &str) -> Result<State>;
    fn submit_card(&mut self, signed: &Signed) -> Result<Status>;
}

/// Local-only client that sends all reads and signed cards strictly over
/// qorlounge-d's local IPC socket/pipe (zero TCP, no direct room.db access).
pub struct LocalIpcClient {
    client: Client,
    room: Room,
}

impl LocalIpcClient {
    pub fn new(room_dir: PathBuf, room: Room) -> Result<Self> {
        room.validate()?;
        Ok(Self { client: Client::new(room_dir), room })
    }
}

impl LoungeClient for LocalIpcClient {
    fn room(&self) -> &Room {
        &self.room
    }

    fn status(&mut self) -> Result<LoungeStatus> {
        self.client.status()
    }

    fn task_state(&mut self, task: &str) -> Result<State> {
        self.client.task_state(task)
    }

    fn submit_card(&mut self, signed: &Signed) -> Result<Status> {
        self.client.submit_card(signed)
    }
}

/// Direct in-process client backed by a `Lounge` instance for deterministic tests.
pub struct DirectClient {
    lounge: Lounge,
    room: Room,
}

impl DirectClient {
    pub fn new(lounge: Lounge) -> Self {
        let room = lounge.room().clone();
        Self { lounge, room }
    }

    pub fn lounge_mut(&mut self) -> &mut Lounge {
        &mut self.lounge
    }
}

impl LoungeClient for DirectClient {
    fn room(&self) -> &Room {
        &self.room
    }

    fn status(&mut self) -> Result<LoungeStatus> {
        self.lounge.status_summary()
    }

    fn task_state(&mut self, task: &str) -> Result<State> {
        self.lounge.state(task)
    }

    fn submit_card(&mut self, signed: &Signed) -> Result<Status> {
        Ok(self.lounge.apply(signed)?.status)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct RpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcError>,
}

#[derive(Serialize)]
struct RpcError {
    code: i32,
    message: String,
}

impl RpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

pub struct McpServer<C: LoungeClient> {
    seat: String,
    signer: SigningKey,
    client: C,
}

impl<C: LoungeClient> McpServer<C> {
    pub fn new(seat: String, signer: SigningKey, client: C) -> Self {
        Self {
            seat,
            signer,
            client,
        }
    }

    pub fn client_mut(&mut self) -> &mut C {
        &mut self.client
    }

    pub fn serve_stdio<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> Result<()> {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let n = (&mut reader)
                .take(MAX_JSON_BYTES as u64 + 1)
                .read_until(b'\n', &mut buf)
                .map_err(|_| Error::Ipc)?;
            if n == 0 {
                break;
            }
            let trimmed = buf
                .iter()
                .copied()
                .skip_while(|b| b.is_ascii_whitespace())
                .collect::<Vec<_>>();
            if trimmed.is_empty() {
                continue;
            }
            if buf.len() > MAX_JSON_BYTES {
                let resp = RpcResponse::err(Value::Null, -32600, "request exceeds size limit");
                write_response(&mut writer, &resp)?;
                continue;
            }
            if let Some(resp) = self.handle_bytes(&buf) {
                write_response(&mut writer, &resp)?;
            }
        }
        Ok(())
    }

    pub fn handle_line(&mut self, line: &str) -> Option<Value> {
        self.handle_bytes(line.as_bytes())
            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
    }

    fn handle_bytes(&mut self, bytes: &[u8]) -> Option<RpcResponse> {
        let req: RpcRequest = match serde_json::from_slice(bytes) {
            Ok(r) => r,
            Err(_) => return Some(RpcResponse::err(Value::Null, -32700, "parse error")),
        };
        if req.jsonrpc != "2.0" {
            return Some(RpcResponse::err(
                req.id.unwrap_or(Value::Null),
                -32600,
                "invalid jsonrpc version",
            ));
        }
        if req.method == "notifications/initialized" {
            return None;
        }
        let id = req.id.unwrap_or(Value::Null);
        match req.method.as_str() {
            "initialize" => Some(RpcResponse::ok(
                id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
                    "capabilities": { "tools": {} }
                }),
            )),
            "tools/list" => Some(RpcResponse::ok(id, json!({ "tools": tool_definitions() }))),
            "tools/call" => Some(self.handle_tool_call(id, &req.params)),
            _ => Some(RpcResponse::err(id, -32601, "method not found")),
        }
    }

    fn handle_tool_call(&mut self, id: Value, params: &Value) -> RpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return RpcResponse::err(id, -32602, "missing tool name");
        };
        let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
        let outcome = match name {
            "lounge_status" => self.tool_status(),
            "lounge_claim" => self.tool_claim(&args),
            "lounge_commit" => self.tool_commit(&args),
            "lounge_review" => self.tool_review(&args),
            "lounge_escalate" => self.tool_escalate(&args),
            _ => return RpcResponse::err(id, -32601, "unknown tool"),
        };
        match outcome {
            Ok(val) => {
                let text = serde_json::to_string(&val).unwrap_or_else(|_| "{}".into());
                RpcResponse::ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": val
                    }),
                )
            }
            Err((code, msg)) => RpcResponse::err(id, code, msg),
        }
    }

    fn tool_status(&mut self) -> std::result::Result<Value, (i32, String)> {
        let summary = self.client.status().map_err(map_lounge_err)?;
        serde_json::to_value(summary).map_err(|_| (-32000, "status serialization error".into()))
    }

    fn tool_claim(&mut self, args: &Value) -> std::result::Result<Value, (i32, String)> {
        let task = req_str(args, "task")?;
        let fence_token = req_u64(args, "fence_token")?;
        let reassign_to = opt_str(args, "reassign_to")?;
        let state = self.client.task_state(task).map_err(map_lounge_err)?;
        if fence_token < state.fence_token {
            return Err((-32000, "stale_fence".into()));
        }
        let card = Card {
            task: task.to_owned(),
            seat: self.seat.clone(),
            seq: state.seq + 1,
            fence_token,
            previous: state.previous,
            action: Action::Claim { reassign_to },
        };
        let signed = card.sign(&self.signer).map_err(map_lounge_err)?;
        let status = self.client.submit_card(&signed).map_err(map_lounge_err)?;
        Ok(json!({ "task": task, "status": status, "fence_token": fence_token }))
    }

    fn tool_commit(&mut self, args: &Value) -> std::result::Result<Value, (i32, String)> {
        let task = req_str(args, "task")?;
        let fence_token = req_u64(args, "fence_token")?;
        let branch = req_str(args, "branch")?.to_owned();
        let pr_url = req_str(args, "pr_url")?.to_owned();
        let head_sha = req_str(args, "head_sha")?.to_owned();
        let result_summary = req_str(args, "result_summary")?.to_owned();
        let envelope_sha256 = opt_str(args, "envelope_sha256")?;
        let state = self.client.task_state(task).map_err(map_lounge_err)?;
        state.check_fence(fence_token).map_err(map_lounge_err)?;
        let card = Card {
            task: task.to_owned(),
            seat: self.seat.clone(),
            seq: state.seq + 1,
            fence_token,
            previous: state.previous,
            action: Action::Commit {
                branch,
                pr_url,
                head_sha: head_sha.clone(),
                result_summary,
                envelope_sha256,
            },
        };
        let signed = card.sign(&self.signer).map_err(map_lounge_err)?;
        let status = self.client.submit_card(&signed).map_err(map_lounge_err)?;
        Ok(json!({ "task": task, "status": status, "head_sha": head_sha }))
    }

    fn tool_review(&mut self, args: &Value) -> std::result::Result<Value, (i32, String)> {
        let task = req_str(args, "task")?;
        let fence_token = req_u64(args, "fence_token")?;
        let verdict = req_str(args, "verdict")?;
        let head_sha = req_str(args, "head_sha")?.to_owned();
        let notes = req_str(args, "notes")?.to_owned();
        let state = self.client.task_state(task).map_err(map_lounge_err)?;
        state.check_fence(fence_token).map_err(map_lounge_err)?;

        // Fail-closed key separation: K_builder != K_reviewer.
        let builder_key = self
            .client
            .room()
            .key(&state.builder)
            .map_err(map_lounge_err)?;
        if self.seat == state.builder
            || self.signer.verifying_key().as_bytes() == builder_key.as_bytes()
        {
            return Err((-32000, "builder_cannot_review".into()));
        }

        let action = match verdict {
            "CHALLENGE" => Action::Challenge {
                head_sha: head_sha.clone(),
                notes,
            },
            "ENDORSE" => Action::Endorse {
                head_sha: head_sha.clone(),
                notes,
            },
            _ => return Err((-32602, "verdict must be CHALLENGE or ENDORSE".into())),
        };
        let card = Card {
            task: task.to_owned(),
            seat: self.seat.clone(),
            seq: state.seq + 1,
            fence_token,
            previous: state.previous,
            action,
        };
        let signed = card.sign(&self.signer).map_err(map_lounge_err)?;
        let status = self.client.submit_card(&signed).map_err(map_lounge_err)?;
        Ok(json!({ "task": task, "status": status, "verdict": verdict, "head_sha": head_sha }))
    }

    fn tool_escalate(&mut self, args: &Value) -> std::result::Result<Value, (i32, String)> {
        let task = req_str(args, "task")?;
        let fence_token = req_u64(args, "fence_token")?;
        let reason_str = req_str(args, "reason")?;
        let reason = match reason_str {
            "STALL" => Reason::Stall,
            "LEASE" => Reason::Lease,
            "HUMAN" => Reason::Human,
            _ => return Err((-32602, "reason must be STALL, LEASE, or HUMAN".into())),
        };
        let state = self.client.task_state(task).map_err(map_lounge_err)?;
        state.check_fence(fence_token).map_err(map_lounge_err)?;
        let card = Card {
            task: task.to_owned(),
            seat: self.seat.clone(),
            seq: state.seq + 1,
            fence_token,
            previous: state.previous,
            action: Action::Escalate { reason },
        };
        let signed = card.sign(&self.signer).map_err(map_lounge_err)?;
        let status = self.client.submit_card(&signed).map_err(map_lounge_err)?;
        Ok(json!({ "task": task, "status": status, "reason": reason_str }))
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> std::result::Result<&'a str, (i32, String)> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (-32602, format!("missing or invalid parameter: {key}")))
}

fn opt_str(args: &Value, key: &str) -> std::result::Result<Option<String>, (i32, String)> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        _ => Err((-32602, format!("invalid parameter: {key}"))),
    }
}

fn req_u64(args: &Value, key: &str) -> std::result::Result<u64, (i32, String)> {
    args.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| (-32602, format!("missing or invalid integer parameter: {key}")))
}

fn map_lounge_err(err: Error) -> (i32, String) {
    let code_name = match err {
        Error::StaleFence => "stale_fence",
        Error::Fence => "fence_mismatch",
        Error::Role => "role_rejected",
        Error::Signature => "bad_signature",
        Error::Sequence => "bad_sequence",
        Error::Transition => "invalid_transition",
        Error::Head => "invalid_head_sha",
        Error::EnvelopeBuilderKeyRejected => "envelope_builder_key_rejected",
        Error::EnvelopeBadSig => "envelope_bad_sig",
        Error::EnvelopeHashMismatch => "envelope_hash_mismatch",
        Error::EnvelopeCheckFailed => "envelope_check_failed",
        Error::EnvelopeMissing => "envelope_missing",
        Error::EnvelopeMismatch => "envelope_mismatch",
        Error::EnvelopeInvalid => "envelope_invalid",
        Error::EnvelopeExists => "envelope_exists",
        Error::Card => "invalid_card",
        Error::Range => "out_of_range",
        Error::Identity => "invalid_identity",
        Error::Secret => "secret_unavailable",
        Error::Store => "store_error",
        Error::Ipc => "ipc_error",
        _ => "lounge_error",
    };
    (-32000, code_name.to_owned())
}

fn write_response<W: Write>(writer: &mut W, resp: &RpcResponse) -> Result<()> {
    let bytes = serde_json::to_vec(resp).map_err(|_| Error::Ipc)?;
    writer.write_all(&bytes).map_err(|_| Error::Ipc)?;
    writer.write_all(b"\n").map_err(|_| Error::Ipc)?;
    writer.flush().map_err(|_| Error::Ipc)?;
    Ok(())
}

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "lounge_status",
            "description": "Return seats, tasks, current fence per task, and outbox summary (secrets redacted).",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        },
        {
            "name": "lounge_claim",
            "description": "Submit a locally signed CLAIM card for the configured seat.",
            "inputSchema": {
                "type": "object",
                "required": ["task", "fence_token"],
                "properties": {
                    "task": { "type": "string" },
                    "fence_token": { "type": "integer", "minimum": 1 },
                    "reassign_to": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "lounge_commit",
            "description": "Submit a locally signed COMMIT card pinned to head_sha (with optional envelope_sha256).",
            "inputSchema": {
                "type": "object",
                "required": ["task", "fence_token", "branch", "pr_url", "head_sha", "result_summary"],
                "properties": {
                    "task": { "type": "string" },
                    "fence_token": { "type": "integer", "minimum": 1 },
                    "branch": { "type": "string" },
                    "pr_url": { "type": "string" },
                    "head_sha": { "type": "string" },
                    "result_summary": { "type": "string" },
                    "envelope_sha256": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "lounge_review",
            "description": "Submit a locally signed CHALLENGE or ENDORSE card pinned to head_sha (enforces K_builder != K_reviewer).",
            "inputSchema": {
                "type": "object",
                "required": ["task", "fence_token", "verdict", "head_sha", "notes"],
                "properties": {
                    "task": { "type": "string" },
                    "fence_token": { "type": "integer", "minimum": 1 },
                    "verdict": { "type": "string", "enum": ["CHALLENGE", "ENDORSE"] },
                    "head_sha": { "type": "string" },
                    "notes": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "lounge_escalate",
            "description": "Submit a locally signed ESCALATE card to wake the human owner.",
            "inputSchema": {
                "type": "object",
                "required": ["task", "fence_token", "reason"],
                "properties": {
                    "task": { "type": "string" },
                    "fence_token": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string", "enum": ["STALL", "LEASE", "HUMAN"] }
                },
                "additionalProperties": false
            }
        }
    ])
}
