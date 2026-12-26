//! Strictly Read-Only MCP JSON-RPC 2.0 Stdio Server for QorHub Inspector
//! (Phase 2A, Appendix C Rail 1).
//!
//! Zero write permissions: exposes ONLY read-only inspection tools with
//! `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
//! and `openWorldHint: false`. Performs zero filesystem writes, zero git/PR
//! mutations, and zero unrequested network egress.

use crate::inspector::byok::{ByokProvider, DisabledByokProvider};
use crate::inspector::engine::{
    explain_check_id, known_check_ids, InspectBundleRequest, QorHubInspector,
};
use crate::inspector::failure_class::FailureClassId;
use qor_verify_core::{canonicalize, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, Read, Write};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// MCP server name advertised during `initialize`.
pub const MCP_SERVER_NAME: &str = "qorhub-inspector";

/// Hard upper bound on a single newline-delimited JSON-RPC stdio frame (2 MiB).
///
/// Accommodates a 1 MiB `qor.bundle.v2` (`MAX_BUNDLE_V2_BYTES`) plus JSON
/// string escaping, policy document, and JSON-RPC 2.0 envelope framing while
/// preventing unbounded heap allocation on hostile or broken peers.
pub const MAX_STDIO_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Maximum decoded UTF-8 byte length for a single JSON string inside an MCP
/// transport frame (1.5 MiB, allowing full 1 MiB `bundle_json` payloads).
const MAX_FRAME_STRING_BYTES: usize = 1_572_864;

/// Maximum JSON nesting depth permitted in an MCP transport frame.
const MAX_FRAME_DEPTH: usize = 32;

/// Maximum object members permitted in one JSON object of an MCP frame.
const MAX_FRAME_OBJECT_MEMBERS: usize = 1024;

/// Maximum array items permitted in one JSON array of an MCP frame.
const MAX_FRAME_ARRAY_ITEMS: usize = 4096;

/// JSON-RPC 2.0 standard error codes.
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;

/// Read-only MCP stdio server wrapping `QorHubInspector`.
#[derive(Debug)]
pub struct InspectorMcpServer<P: ByokProvider = DisabledByokProvider> {
    inspector: QorHubInspector<P>,
}

impl InspectorMcpServer<DisabledByokProvider> {
    /// Create a 100% offline read-only MCP server (BYOK disabled, telemetry OFF).
    pub fn new_offline() -> Self {
        Self {
            inspector: QorHubInspector::new_offline(),
        }
    }

    /// Create an offline read-only MCP server with explicit telemetry opt-in.
    pub fn new_offline_with_telemetry(telemetry_opt_in: bool) -> Self {
        Self {
            inspector: QorHubInspector::with_provider(DisabledByokProvider, telemetry_opt_in),
        }
    }
}

impl<P: ByokProvider> InspectorMcpServer<P> {
    /// Create an MCP server wrapping an explicit `QorHubInspector`.
    pub fn new(inspector: QorHubInspector<P>) -> Self {
        Self { inspector }
    }

    /// Borrow the underlying inspector (e.g., to inspect anonymized telemetry in tests).
    pub fn inspector(&self) -> &QorHubInspector<P> {
        &self.inspector
    }

    /// Mutably borrow the underlying inspector.
    pub fn inspector_mut(&mut self) -> &mut QorHubInspector<P> {
        &mut self.inspector
    }

    /// Process a single newline-delimited JSON-RPC 2.0 request line.
    ///
    /// Returns `None` for notifications (requests without an `id` field) or blank lines.
    pub fn handle_line(&mut self, line: &str) -> Option<String> {
        if line.len() > MAX_STDIO_FRAME_BYTES {
            return Some(encode_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: stdio frame exceeded MAX_STDIO_FRAME_BYTES",
            ));
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        let req = match parse_mcp_frame(trimmed.as_bytes()) {
            Ok(v) => v,
            Err(_) => {
                return Some(encode_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    "Parse error",
                ));
            }
        };

        let Value::Object(_) = &req else {
            return Some(encode_error(
                Value::Null,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: expected JSON object",
            ));
        };

        let id_opt = req.get("id").cloned();
        if let Some(id_val) = &id_opt {
            // JSON-RPC 2.0 §4: id MUST be a String, Number, or Null (never Object/Array/Bool).
            if !matches!(id_val, Value::String(_) | Value::Int(_) | Value::Null) {
                return Some(encode_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: id must be string, number, or null",
                ));
            }
        }
        let is_notification = id_opt.is_none();
        let id = id_opt.unwrap_or(Value::Null);

        if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            if is_notification {
                return None;
            }
            return Some(encode_error(
                id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: jsonrpc must be 2.0",
            ));
        }

        let Some(method) = req.get("method").and_then(Value::as_str) else {
            if is_notification {
                return None;
            }
            return Some(encode_error(
                id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: missing method",
            ));
        };

        let params = req.get("params");

        if method == "notifications/initialized" {
            if is_notification {
                return None;
            }
            return Some(encode_error(
                id,
                JSONRPC_INVALID_REQUEST,
                "Invalid Request: notifications/initialized must not include an id",
            ));
        }

        let response = match method {
            "initialize" => Ok(build_initialize_result()),
            "ping" => Ok(Value::Object(Vec::new())),
            "tools/list" => Ok(build_tools_list_result()),
            "tools/call" => self.handle_tools_call(params),
            _ => Err((JSONRPC_METHOD_NOT_FOUND, "Method not found")),
        };

        if is_notification {
            return None;
        }

        match response {
            Ok(result) => Some(encode_result(id, result)),
            Err((code, msg)) => Some(encode_error(id, code, msg)),
        }
    }

    /// Run the bounded JSON-RPC 2.0 stdio loop until EOF on `reader`.
    ///
    /// Frames exceeding `MAX_STDIO_FRAME_BYTES` are drained without buffering
    /// and answered with a JSON-RPC `-32600` error. Invalid UTF-8 frames are
    /// answered with JSON-RPC `-32700` Parse error. In both cases the server
    /// stays alive to serve subsequent frames.
    pub fn run_stdio<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> io::Result<()> {
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let read = reader
                .by_ref()
                .take((MAX_STDIO_FRAME_BYTES + 1) as u64)
                .read_until(b'\n', &mut buf)?;
            if read == 0 {
                break;
            }

            let ended_with_nl = buf.last() == Some(&b'\n');
            if buf.len() > MAX_STDIO_FRAME_BYTES {
                if !ended_with_nl {
                    drain_until_newline(&mut reader)?;
                }
                let resp = encode_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Invalid Request: stdio frame exceeded MAX_STDIO_FRAME_BYTES",
                );
                writer.write_all(resp.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
                continue;
            }

            if ended_with_nl {
                buf.pop();
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }

            let line = match std::str::from_utf8(&buf) {
                Ok(s) => s,
                Err(_) => {
                    let resp = encode_error(Value::Null, JSONRPC_PARSE_ERROR, "Parse error");
                    writer.write_all(resp.as_bytes())?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                    continue;
                }
            };

            if let Some(resp) = self.handle_line(line) {
                writer.write_all(resp.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    fn handle_tools_call(
        &mut self,
        params: Option<&Value>,
    ) -> Result<Value, (i64, &'static str)> {
        let Some(params_val) = params else {
            return Err((JSONRPC_INVALID_PARAMS, "Missing params object"));
        };
        let Some(name) = params_val.get("name").and_then(Value::as_str) else {
            return Err((JSONRPC_INVALID_PARAMS, "Missing tool name"));
        };
        let arguments = params_val.get("arguments");

        let structured = match name {
            "inspect_bundle_v2" => self.call_inspect_bundle_v2(arguments)?,
            "explain_check_ids" => call_explain_check_ids(arguments)?,
            "list_failure_classes" => call_list_failure_classes(),
            _ => {
                return Err((
                    JSONRPC_METHOD_NOT_FOUND,
                    "Unknown tool: QorHub Inspector exposes strictly read-only inspection tools",
                ));
            }
        };

        let text = String::from_utf8(canonicalize(&structured))
            .unwrap_or_else(|_| String::from("{}"));

        Ok(Value::Object(vec![
            (
                String::from("content"),
                Value::Array(vec![Value::Object(vec![
                    (String::from("text"), Value::String(text)),
                    (String::from("type"), Value::String(String::from("text"))),
                ])]),
            ),
            (String::from("isError"), Value::Bool(false)),
            (String::from("structuredContent"), structured),
        ]))
    }

    fn call_inspect_bundle_v2(
        &mut self,
        arguments: Option<&Value>,
    ) -> Result<Value, (i64, &'static str)> {
        let Some(args) = arguments else {
            return Err((JSONRPC_INVALID_PARAMS, "Missing arguments object"));
        };
        let Some(bundle_json) = args.get("bundle_json").and_then(Value::as_str) else {
            return Err((JSONRPC_INVALID_PARAMS, "Missing string field bundle_json"));
        };
        let expected_head_sha = args
            .get("expected_head_sha")
            .and_then(Value::as_str)
            .unwrap_or("");
        let expected_tree_sha256 = args
            .get("expected_tree_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        let key_pin = args.get("key_pin").and_then(Value::as_str).unwrap_or("");
        let policy_json = args
            .get("policy_json")
            .and_then(Value::as_str)
            .unwrap_or("");
        let tenant_id = args.get("tenant_id").and_then(Value::as_str);

        let report = self.inspector.inspect_bundle_v2(&InspectBundleRequest {
            bundle_json,
            expected_head_sha,
            expected_tree_sha256,
            key_pin,
            policy_json,
            tenant_id,
        });
        Ok(report.to_value())
    }
}

fn drain_until_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(());
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let n = avail.len();
        reader.consume(n);
    }
}

/// Bounded RFC 8259 JSON parser for outer MCP JSON-RPC 2.0 transport frames.
///
/// Allows string arguments up to `MAX_FRAME_STRING_BYTES` (1.5 MiB) so valid
/// `qor.bundle.v2` documents up to `MAX_BUNDLE_V2_BYTES` (1 MiB) pass cleanly
/// into `qor_verify_core::verify_bundle_v2`, while strictly enforcing depth,
/// object-member, array-length, and duplicate-key bounds.
struct FrameParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> FrameParser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, ()> {
        if depth > MAX_FRAME_DEPTH {
            return Err(());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", Value::Null),
            Some(b't') => self.parse_literal(b"true", Value::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", Value::Bool(false)),
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            _ => Err(()),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: Value) -> Result<Value, ()> {
        if self.src.len().saturating_sub(self.pos) < lit.len() {
            return Err(());
        }
        if &self.src[self.pos..self.pos + lit.len()] != lit {
            return Err(());
        }
        self.pos += lit.len();
        Ok(val)
    }

    fn parse_int(&mut self) -> Result<Value, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(());
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        // Reject floats / exponents in JSON-RPC frame integers.
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(());
        }
        let s = std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| ())?;
        if s == "-0" {
            return Err(());
        }
        let n = s.parse::<i64>().map_err(|_| ())?;
        Ok(Value::Int(n))
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        if self.src.len().saturating_sub(self.pos) < 4 {
            return Err(());
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.src[self.pos];
            self.pos += 1;
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(()),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err(());
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xd800..=0xdbff).contains(&code) {
                            if self.src.len().saturating_sub(self.pos) < 2
                                || self.src[self.pos] != b'\\'
                                || self.src[self.pos + 1] != b'u'
                            {
                                return Err(());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return Err(());
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xd800) << 10)
                                + (u32::from(low) - 0xdc00);
                            let ch = char::from_u32(combined).ok_or(())?;
                            out.push(ch);
                        } else if (0xdc00..=0xdfff).contains(&code) {
                            return Err(());
                        } else {
                            let ch = char::from_u32(u32::from(code)).ok_or(())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(()),
                }
                if out.len() > MAX_FRAME_STRING_BYTES {
                    return Err(());
                }
                continue;
            }
            if b < 0x20 {
                return Err(());
            }
            // Fast path: consume contiguous unescaped UTF-8 run until '"', '\\', or control byte.
            let run_start = self.pos;
            while self.pos < self.src.len() {
                let c = self.src[self.pos];
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            let chunk = std::str::from_utf8(&self.src[run_start..self.pos]).map_err(|_| ())?;
            if out.len().saturating_add(chunk.len()) > MAX_FRAME_STRING_BYTES {
                return Err(());
            }
            out.push_str(chunk);
        }
        Err(())
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, ()> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            if items.len() >= MAX_FRAME_ARRAY_ITEMS {
                return Err(());
            }
            let v = self.parse_value(depth)?;
            items.push(v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, ()> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(rows));
        }
        loop {
            if rows.len() >= MAX_FRAME_OBJECT_MEMBERS {
                return Err(());
            }
            self.skip_ws();
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            rows.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(rows));
                }
                _ => return Err(()),
            }
        }
    }
}

fn parse_mcp_frame(raw: &[u8]) -> Result<Value, ()> {
    if raw.len() > MAX_STDIO_FRAME_BYTES {
        return Err(());
    }
    let mut parser = FrameParser::new(raw);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != raw.len() {
        return Err(());
    }
    Ok(val)
}

fn call_explain_check_ids(arguments: Option<&Value>) -> Result<Value, (i64, &'static str)> {
    let mut explanations = Vec::new();
    let mut unknown = Vec::new();

    match arguments.and_then(|a| a.get("check_ids")) {
        None => {
            for entry in known_check_ids() {
                explanations.push(entry.to_value());
            }
        }
        Some(Value::Array(ids)) => {
            for item in ids {
                let Some(id) = item.as_str() else {
                    return Err((
                        JSONRPC_INVALID_PARAMS,
                        "check_ids entries must be strings",
                    ));
                };
                if let Some(entry) = explain_check_id(id) {
                    explanations.push(entry.to_value());
                } else {
                    unknown.push(Value::String(String::from(id)));
                }
            }
        }
        Some(_) => {
            return Err((
                JSONRPC_INVALID_PARAMS,
                "check_ids must be an array of strings",
            ));
        }
    }

    Ok(Value::Object(vec![
        (String::from("authoritative"), Value::Bool(true)),
        (String::from("explanations"), Value::Array(explanations)),
        (String::from("unknown_check_ids"), Value::Array(unknown)),
    ]))
}

fn call_list_failure_classes() -> Value {
    let classes = FailureClassId::ALL
        .iter()
        .map(|fc| {
            Value::Object(vec![
                (
                    String::from("description"),
                    Value::String(String::from(fc.description())),
                ),
                (String::from("id"), Value::String(String::from(fc.id()))),
            ])
        })
        .collect();

    Value::Object(vec![
        (String::from("authoritative"), Value::Bool(true)),
        (String::from("failure_classes"), Value::Array(classes)),
    ])
}

fn read_only_annotations() -> Value {
    Value::Object(vec![
        (String::from("destructiveHint"), Value::Bool(false)),
        (String::from("idempotentHint"), Value::Bool(true)),
        (String::from("openWorldHint"), Value::Bool(false)),
        (String::from("readOnlyHint"), Value::Bool(true)),
    ])
}

fn string_prop(desc: &str) -> Value {
    Value::Object(vec![
        (String::from("description"), Value::String(String::from(desc))),
        (String::from("type"), Value::String(String::from("string"))),
    ])
}

fn build_tools_list_result() -> Value {
    let inspect_tool = Value::Object(vec![
        (String::from("annotations"), read_only_annotations()),
        (
            String::from("description"),
            Value::String(String::from(
                "Run deterministic qor-verify-core checks on a qor.bundle.v2 JSON document and return an authoritative header plus optional NON-AUTHORITATIVE BYOK commentary.",
            )),
        ),
        (
            String::from("inputSchema"),
            Value::Object(vec![
                (
                    String::from("properties"),
                    Value::Object(vec![
                        (
                            String::from("bundle_json"),
                            string_prop("Canonical qor.bundle.v2 JSON string (up to 1 MiB)."),
                        ),
                        (
                            String::from("expected_head_sha"),
                            string_prop("Expected 40-hex commit head_sha pin."),
                        ),
                        (
                            String::from("expected_tree_sha256"),
                            string_prop("Expected 64-hex tree_sha256 pin."),
                        ),
                        (
                            String::from("key_pin"),
                            string_prop("Optional pinned session keyid."),
                        ),
                        (
                            String::from("policy_json"),
                            string_prop("Caller-supplied qor.sod_policy.v1 JSON trust root."),
                        ),
                        (
                            String::from("tenant_id"),
                            string_prop("Optional caller tenant identifier; unconditionally stripped and never stored or emitted in telemetry."),
                        ),
                    ]),
                ),
                (
                    String::from("required"),
                    Value::Array(vec![Value::String(String::from("bundle_json"))]),
                ),
                (String::from("type"), Value::String(String::from("object"))),
            ]),
        ),
        (
            String::from("name"),
            Value::String(String::from("inspect_bundle_v2")),
        ),
    ]);

    let explain_tool = Value::Object(vec![
        (String::from("annotations"), read_only_annotations()),
        (
            String::from("description"),
            Value::String(String::from(
                "Return deterministic explanations and closed FailureClassId mappings for qor.bundle.v2 check_ids.",
            )),
        ),
        (
            String::from("inputSchema"),
            Value::Object(vec![
                (
                    String::from("properties"),
                    Value::Object(vec![(
                        String::from("check_ids"),
                        Value::Object(vec![
                            (
                                String::from("description"),
                                Value::String(String::from(
                                    "Optional list of check_id strings; omit to list all known check_ids.",
                                )),
                            ),
                            (
                                String::from("items"),
                                Value::Object(vec![(
                                    String::from("type"),
                                    Value::String(String::from("string")),
                                )]),
                            ),
                            (String::from("type"), Value::String(String::from("array"))),
                        ]),
                    )]),
                ),
                (String::from("type"), Value::String(String::from("object"))),
            ]),
        ),
        (
            String::from("name"),
            Value::String(String::from("explain_check_ids")),
        ),
    ]);

    let list_fc_tool = Value::Object(vec![
        (String::from("annotations"), read_only_annotations()),
        (
            String::from("description"),
            Value::String(String::from(
                "List the compile-time closed FailureClassId telemetry allowlist.",
            )),
        ),
        (
            String::from("inputSchema"),
            Value::Object(vec![
                (String::from("properties"), Value::Object(Vec::new())),
                (String::from("type"), Value::String(String::from("object"))),
            ]),
        ),
        (
            String::from("name"),
            Value::String(String::from("list_failure_classes")),
        ),
    ]);

    Value::Object(vec![(
        String::from("tools"),
        Value::Array(vec![inspect_tool, explain_tool, list_fc_tool]),
    )])
}

fn build_initialize_result() -> Value {
    Value::Object(vec![
        (
            String::from("capabilities"),
            Value::Object(vec![(String::from("tools"), Value::Object(Vec::new()))]),
        ),
        (
            String::from("protocolVersion"),
            Value::String(String::from(MCP_PROTOCOL_VERSION)),
        ),
        (
            String::from("serverInfo"),
            Value::Object(vec![
                (
                    String::from("name"),
                    Value::String(String::from(MCP_SERVER_NAME)),
                ),
                (
                    String::from("version"),
                    Value::String(String::from(env!("CARGO_PKG_VERSION"))),
                ),
            ]),
        ),
    ])
}

fn encode_result(id: Value, result: Value) -> String {
    let msg = Value::Object(vec![
        (String::from("id"), id),
        (String::from("jsonrpc"), Value::String(String::from("2.0"))),
        (String::from("result"), result),
    ]);
    String::from_utf8(canonicalize(&msg)).unwrap_or_else(|_| String::from("{}"))
}

fn encode_error(id: Value, code: i64, message: &str) -> String {
    let msg = Value::Object(vec![
        (
            String::from("error"),
            Value::Object(vec![
                (String::from("code"), Value::Int(code)),
                (
                    String::from("message"),
                    Value::String(String::from(message)),
                ),
            ]),
        ),
        (String::from("id"), id),
        (String::from("jsonrpc"), Value::String(String::from("2.0"))),
    ]);
    String::from_utf8(canonicalize(&msg)).unwrap_or_else(|_| String::from("{}"))
}
