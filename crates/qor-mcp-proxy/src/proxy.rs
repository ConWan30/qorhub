//! The mediating proxy boundary (spec §3.4).
//!
//! [`McpProxy`] holds one MCP server session: it pins the first
//! `tools/list` (and re-verifies every later list through the same
//! single-source pin gate), requires every tool call to match a mandate
//! `mcp_pinned_tools` triple, ingests each response's `qor.taint.v1`
//! record after binding it to the pinned definition and payload, and
//! evaluates sink requests by joining argument provenance against the
//! mandate's Datalog policy.
//!
//! The local HTTP surface is loopback-only: [`check_bind_addr`] refuses
//! any non-loopback listen address and [`check_host_header`] refuses any
//! `Host` that is not a loopback literal on the bound port — the
//! DNS-rebinding defense.

use crate::oauth21::{check_downstream_headers, check_inbound_headers, Headers, Issuer};
use crate::taint::{check_record_binding, join_records};
use crate::tool_pin::PinnedToolSet;
use crate::ProxyError;
use qor_verify_core::Value;
use qor_witnessd::mandate::{eval_sink, SinkFacts};
use std::net::IpAddr;

/// Static per-server proxy configuration.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    /// The exact RFC 8707 `resource` audience URI for this MCP server.
    pub server_resource_uri: String,
    /// Authorization issuers keyed per `iss` (validated with their
    /// expected `resource` audience).
    pub issuers: Vec<Issuer>,
    /// Local loopback port the proxy's HTTP surface is bound to.
    pub bound_port: u16,
}

/// One MCP server session behind the proxy.
#[derive(Debug)]
pub struct McpProxy {
    pub config: ProxyConfig,
    pinned: Option<PinnedToolSet>,
    /// Validated `qor.taint.v1` records ingested this session, in order.
    records: Vec<Value>,
}

/// Spend-gate seam (spec §4.2): the proxy has no payment stack of its
/// own — a `qor.mandate.v1`-bound caller supplies the gate (e.g. a
/// `qor-anchor` x402 ledger adapter), keeping `qor-mcp-proxy` free of
/// any crate dependency on settlement code. Implementations MUST be
/// fail-closed: `Ok(false)` denies, `Err` aborts, and a denied check
/// must never consume session budget or record the nonce.
pub trait SpendGate {
    /// Decide one proposed payment. `Ok(true)` allows, `Ok(false)`
    /// denies within ceiling semantics, `Err` is malformed input.
    fn check_payment(&mut self, payment: &Value) -> Result<bool, ProxyError>;
}

/// Self-contained mandate spend gate for callers that do not need the
/// full x402 schema surface: enforces per-call and per-session atomic
/// ceilings plus idempotency-nonce replay, fail-closed, over the
/// payment's `accepts.amount_atomic` / `idempotency_nonce` members.
/// Committed spend advances only on an allowed check, so a denied or
/// malformed payment never leaks budget.
#[derive(Debug)]
pub struct MandateSpendGate {
    max_per_call_atomic: u64,
    max_session_atomic: u64,
    committed_atomic: u64,
    seen_nonces: Vec<String>,
}

impl MandateSpendGate {
    pub fn new(max_per_call_atomic: u64, max_session_atomic: u64) -> Self {
        Self {
            max_per_call_atomic,
            max_session_atomic,
            committed_atomic: 0,
            seen_nonces: Vec::new(),
        }
    }

    /// Committed session spend so far.
    pub fn committed_atomic(&self) -> u64 {
        self.committed_atomic
    }

    /// Canonical base-10 atomic amount (`0` or `[1-9][0-9]*`).
    fn amount(payment: &Value) -> Result<u64, ProxyError> {
        let s = payment
            .get("accepts")
            .and_then(|a| a.get("amount_atomic"))
            .and_then(|v| v.as_str())
            .ok_or(ProxyError::Schema("missing accepts.amount_atomic"))?;
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return Err(ProxyError::Schema("non-canonical amount_atomic"));
        }
        s.parse::<u64>()
            .map_err(|_| ProxyError::Schema("amount_atomic overflows u64"))
    }

    fn nonce(payment: &Value) -> Result<&str, ProxyError> {
        match payment.get("idempotency_nonce").and_then(|v| v.as_str()) {
            Some(n) if !n.is_empty() => Ok(n),
            _ => Err(ProxyError::Schema("missing idempotency_nonce")),
        }
    }
}

impl SpendGate for MandateSpendGate {
    fn check_payment(&mut self, payment: &Value) -> Result<bool, ProxyError> {
        let amount = Self::amount(payment)?;
        let nonce = Self::nonce(payment)?.to_string();
        if amount > self.max_per_call_atomic {
            return Ok(false);
        }
        if self
            .committed_atomic
            .checked_add(amount)
            .ok_or(ProxyError::Schema("session spend overflow"))?
            > self.max_session_atomic
        {
            return Ok(false);
        }
        if self.seen_nonces.contains(&nonce) {
            return Ok(false);
        }
        self.committed_atomic += amount;
        self.seen_nonces.push(nonce);
        Ok(true)
    }
}

/// Loopback-only listen check: the proxy's local HTTP surface may bind
/// only an IPv4/IPv6 **loopback literal** (`127.0.0.0/8`, `::1`), with or
/// without a numeric port. `0.0.0.0`, LAN/WAN addresses, and hostname
/// binds all reject — a name resolved at bind time is a rebinding hole.
pub fn check_bind_addr(addr: &str) -> Result<(), ProxyError> {
    fn bad_port() -> ProxyError {
        ProxyError::Rebinding("bad port in bind address")
    }
    let host: &str = if let Some(rest) = addr.strip_prefix('[') {
        // `[v6]` or `[v6]:port` only.
        let (v6, tail) = rest.split_once(']').ok_or(ProxyError::Rebinding("unclosed bracket"))?;
        if !tail.is_empty() {
            match tail.strip_prefix(':') {
                Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {}
                _ => return Err(bad_port()),
            }
        }
        v6
    } else if addr.matches(':').count() > 1 {
        // Bare IPv6 literal — a port cannot be expressed unbracketed.
        addr
    } else {
        let (h, p) = addr.split_once(':').map(|(h, p)| (h, Some(p))).unwrap_or((addr, None));
        if let Some(p) = p {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
                return Err(bad_port());
            }
        }
        h
    };
    let ip: IpAddr = host
        .parse()
        .map_err(|_| ProxyError::Rebinding("bind address not an IP literal"))?;
    if ip.is_loopback() {
        Ok(())
    } else {
        Err(ProxyError::Rebinding("bind address not loopback"))
    }
}

/// Strict `Host` validation against DNS rebinding: the authority must be
/// `localhost` or a loopback IP literal, optionally with the bound port.
/// Any other hostname — including loopback-suffixed lookalikes
/// (`*.127.0.0.1.nip.io`), non-loopback literals, numeric encodings, and
/// bracketed non-loopback v6 — fails closed.
pub fn check_host_header(host: &str, bound_port: u16) -> Result<(), ProxyError> {
    if host.is_empty() {
        return Err(ProxyError::Rebinding("empty Host header"));
    }
    // Split authority into name + optional port. Bracketed v6 may carry
    // `]:port`; a bare multi-colon name is a malformed authority.
    let (name, port) = if let Some(rest) = host.strip_prefix('[') {
        let (v6, tail) = rest
            .split_once(']')
            .ok_or(ProxyError::Rebinding("unclosed bracket in Host"))?;
        match tail {
            "" => (v6, None),
            _ if tail.starts_with(':') => (v6, Some(&tail[1..])),
            _ => return Err(ProxyError::Rebinding("garbage after bracketed host")),
        }
    } else if host.matches(':').count() == 1 {
        let (n, p) = host.split_once(':').unwrap();
        (n, Some(p))
    } else if host.matches(':').count() == 0 {
        (host, None)
    } else {
        return Err(ProxyError::Rebinding("bare IPv6 authority without brackets"));
    };
    if let Some(p) = port {
        let ok = !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
        if !ok || p.parse::<u16>().map(|n| n != bound_port).unwrap_or(true) {
            return Err(ProxyError::Rebinding("Host port != bound port"));
        }
    }
    if name.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }
    match name.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => Ok(()),
        _ => Err(ProxyError::Rebinding("Host not localhost/loopback literal")),
    }
}

impl McpProxy {
    pub fn new(config: ProxyConfig) -> Self {
        McpProxy {
            config,
            pinned: None,
            records: Vec::new(),
        }
    }

    /// Header hygiene for one inbound request: loopback `Host` on the
    /// bound port and no legacy session header. Runs before anything
    /// else touches the request.
    pub fn check_inbound_request(&self, headers: &Headers) -> Result<(), ProxyError> {
        let host = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
            .ok_or(ProxyError::Rebinding("missing Host header"))?;
        check_host_header(host, self.config.bound_port)?;
        check_inbound_headers(headers)
    }

    /// Header hygiene for one downstream leg: zero token passthrough.
    pub fn check_downstream_request(&self, headers: &Headers) -> Result<(), ProxyError> {
        check_downstream_headers(headers)
    }

    /// First `tools/list` pins; every later list is re-verified and any
    /// divergence halts `FAIL_MCP_TOOL_RUGPULL`.
    pub fn pin_or_verify_tools(&mut self, tools_list: &Value) -> Result<(), ProxyError> {
        match &self.pinned {
            None => {
                self.pinned = Some(PinnedToolSet::pin(tools_list)?);
                Ok(())
            }
            Some(p) => p.verify(tools_list),
        }
    }

    /// The pinned tool set (after the first `tools/list`).
    pub fn pinned(&self) -> Option<&PinnedToolSet> {
        self.pinned.as_ref()
    }

    /// Gate one `tools/call`: the tool must be pinned *and* its live pin
    /// explicitly allowed by the mandate's `mcp_pinned_tools` for this
    /// server's resource URI.
    pub fn check_tool_call(
        &self,
        tool_name: &str,
        mandate_pinned_tools: &[String],
    ) -> Result<(), ProxyError> {
        self.pinned
            .as_ref()
            .ok_or(ProxyError::Schema("tools/list not pinned yet"))?
            .check_mandate_pin(&self.config.server_resource_uri, tool_name, mandate_pinned_tools)
    }

    /// Enforce `PinnedToolSet::verify` + `check_mandate_pin` on a live MCP
    /// `tools/call` BEFORE execution: re-verifies the server's live
    /// `tools/list` snapshot against the session pin so any mid-session
    /// schema/description/annotation mutation halts fail-closed with
    /// `ProxyError::Rugpull` (`VerdictCode::FailMcpToolRugpull`).
    pub fn verify_live_tool_call(
        &self,
        live_tools_list: &Value,
        tool_name: &str,
        mandate_pinned_tools: &[String],
    ) -> Result<(), ProxyError> {
        let pinned = self
            .pinned
            .as_ref()
            .ok_or(ProxyError::Schema("tools/list not pinned yet"))?;
        pinned.verify(live_tools_list)?;
        pinned.check_mandate_pin(
            &self.config.server_resource_uri,
            tool_name,
            mandate_pinned_tools,
        )
    }

    /// Execute `execute` for a live MCP `tools/call` ONLY after
    /// `verify_live_tool_call` passes. If the server mutated `tools/list`
    /// mid-session or the tool is not mandate-pinned, fails closed with
    /// `ProxyError::Rugpull` (`FailMcpToolRugpull`) and `execute` is NEVER
    /// invoked.
    pub fn dispatch_live_tool_call<F, R>(
        &self,
        live_tools_list: &Value,
        tool_name: &str,
        mandate_pinned_tools: &[String],
        execute: F,
    ) -> Result<R, ProxyError>
    where
        F: FnOnce() -> Result<R, ProxyError>,
    {
        self.verify_live_tool_call(live_tools_list, tool_name, mandate_pinned_tools)?;
        execute()
    }

    /// Gate one paid live `tools/call` BEFORE execution: enforces live
    /// `tools/list` re-verification + mandate pin + `SpendGate`.
    pub fn check_paid_live_tool_call(
        &self,
        live_tools_list: &Value,
        tool_name: &str,
        mandate_pinned_tools: &[String],
        payment: &Value,
        gate: &mut dyn SpendGate,
    ) -> Result<bool, ProxyError> {
        self.verify_live_tool_call(live_tools_list, tool_name, mandate_pinned_tools)?;
        match gate.check_payment(payment)? {
            true => Ok(true),
            false => Err(ProxyError::Schema("spend gate denied payment")),
        }
    }

    /// Ingest one tool response: the supplied `qor.taint.v1` record must
    /// bind the actual response payload and the tool's *pinned*
    /// definition digest. Returns the record's session index (the
    /// provenance handle a later sink request cites).
    pub fn ingest_response(
        &mut self,
        tool_name: &str,
        record: Value,
        response: &Value,
    ) -> Result<usize, ProxyError> {
        let pinned_sha = self
            .pinned
            .as_ref()
            .and_then(|p| p.pinned_sha(tool_name))
            .ok_or(ProxyError::Schema("tool not pinned"))?
            .to_string();
        check_record_binding(&record, response, &pinned_sha)?;
        self.records.push(record);
        Ok(self.records.len() - 1)
    }

    /// The validated session records, in ingest order.
    pub fn records(&self) -> &[Value] {
        &self.records
    }

    /// Gate one paid `tools/call` BEFORE execution (spec §4.2 x402 v2):
    /// the tool must be pinned and mandate-allowed, and the supplied
    /// [`SpendGate`] must allow the payment — any denial fails the call
    /// closed and must not consume budget.
    pub fn check_paid_tool_call(
        &self,
        tool_name: &str,
        mandate_pinned_tools: &[String],
        payment: &Value,
        gate: &mut dyn SpendGate,
    ) -> Result<bool, ProxyError> {
        self.check_tool_call(tool_name, mandate_pinned_tools)?;
        match gate.check_payment(payment)? {
            true => Ok(true),
            false => Err(ProxyError::Schema("spend gate denied payment")),
        }
    }

    /// Evaluate one side-effecting sink request: join the cited
    /// provenance records (argument taint), then run the mandate's
    /// Datalog `taint_sink_policy_datalog` over the resulting
    /// `SinkFacts`. Returns `true` to allow, `false` to deny — the
    /// engine is fail-closed, and a provenance index that does not
    /// resolve fails the request outright.
    pub fn eval_sink_request(
        &self,
        provenance: &[usize],
        sink: &str,
        target_host: &str,
        taint_sink_policy_datalog: &[String],
        mandate_valid: bool,
        within_budget: bool,
    ) -> Result<bool, ProxyError> {
        let mut refs: Vec<&Value> = Vec::with_capacity(provenance.len());
        for &i in provenance {
            refs.push(
                self.records
                    .get(i)
                    .ok_or(ProxyError::Taint("provenance index out of range"))?,
            );
        }
        let (level_name, readers) = if refs.is_empty() {
            (String::new(), Vec::new())
        } else {
            let j = join_records(&refs)?;
            let r: Vec<String> = j.allowed_readers.iter().cloned().collect();
            (j.level_name, r)
        };
        let facts = SinkFacts {
            mandate_valid,
            within_budget,
            allowed_readers: &readers,
            target_host,
            sink,
            taint_level_name: &level_name,
        };
        Ok(eval_sink(taint_sink_policy_datalog, &facts)?)
    }
}
