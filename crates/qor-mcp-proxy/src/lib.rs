//! `qor-mcp-proxy` — the mediating MCP boundary for QorWitness v1
//! (QorHub Layer 2, spec §3.4).
//!
//! All stdio and Streamable-HTTP MCP traffic terminates here on the
//! privileged side of the OS boundary. Before any tool is exposed to the
//! sandboxed model, the complete canonicalized `tools/list` definition is
//! pinned (`Qor-JCS-v2` + SHA-256); any unapproved mid-session mutation —
//! a rug pull — halts fail-closed with `FAIL_MCP_TOOL_RUGPULL`
//! ([`tool_pin`]). Transport and auth enforce MCP `2026-07-28`: OAuth 2.1
//! with PKCE `S256` only, mandatory RFC 8707 `resource` audience binding
//! keyed per `iss` issuer, zero downstream token passthrough, zero legacy
//! `Mcp-Session-Id` headers, and loopback-only local HTTP binding with
//! strict `Host` validation against DNS rebinding ([`oauth21`],
//! [`proxy`]). Every tool response is stamped with a witness-signed
//! `qor.taint.v1` record on the five-level CaMeL lattice, and sink
//! requests are evaluated against the mandate's Datalog policy
//! ([`taint`]) — reusing the pinned `qor-witnessd::mandate` engine so the
//! lattice, join, and sink semantics exist exactly once.

pub mod inspector;
pub mod oauth21;
pub mod proxy;
pub mod taint;
pub mod tool_pin;

// zkTLS web proofs are an opt-in tier; TLSNotary's testing-only
// crypto-elision flag must never ship. Any build configured with
// `--cfg tlsn_insecure` fails here, at compile time.
#[cfg(tlsn_insecure)]
compile_error!("tlsn_insecure is forbidden in production builds");

use qor_verify_core::VerifyError;
use qor_witnessd::WitnessError;
use std::fmt;

/// `qor.verdict.v2` code for an unapproved `tools/list` mutation.
pub const FAIL_MCP_TOOL_RUGPULL: &str = "FAIL_MCP_TOOL_RUGPULL";

/// Uniform error type for the proxy boundary. Every failure aborts the
/// requested call — there is no warn-and-forward path.
#[derive(Debug)]
pub enum ProxyError {
    /// Wire/schema violation (missing field, wrong type, bad shape).
    Schema(&'static str),
    /// `tools/list` content diverged from the pinned canonical digest —
    /// rug pull. Verdict `FAIL_MCP_TOOL_RUGPULL`.
    Rugpull,
    /// OAuth 2.1 / RFC 8707 / `iss` / client-id metadata violation.
    OAuth(&'static str),
    /// Non-loopback bind or `Host` header failing the DNS-rebinding
    /// check.
    Rebinding(&'static str),
    /// `qor.taint.v1` record malformed or binding the wrong tool
    /// definition.
    Taint(&'static str),
    /// Mandate engine failure (policy parse, schema, rollback).
    Witness(WitnessError),
    /// Kernel primitive failure (canonicalize/parse).
    Kernel(VerifyError),
}

impl ProxyError {
    /// Typed `qor.verdict.v2::VerdictCode` for this failure, when mapped.
    pub fn verdict_code(&self) -> Option<qor_verify_core::VerdictCode> {
        match self {
            Self::Rugpull => Some(qor_verify_core::VerdictCode::FailMcpToolRugpull),
            _ => None,
        }
    }

    /// `qor.verdict.v2`-style machine code for this failure.
    pub fn verdict(&self) -> &'static str {
        match self {
            Self::Schema(_) => "FAIL_MCP_SCHEMA",
            Self::Rugpull => FAIL_MCP_TOOL_RUGPULL,
            Self::OAuth(_) => "FAIL_MCP_OAUTH21",
            Self::Rebinding(_) => "FAIL_MCP_HOST_VALIDATION",
            Self::Taint(_) => "FAIL_TAINT_RECORD",
            Self::Witness(_) => "FAIL_MANDATE_ENGINE",
            Self::Kernel(_) => "FAIL_KERNEL",
        }
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema(m) => write!(f, "mcp schema: {m}"),
            Self::Rugpull => write!(f, "{FAIL_MCP_TOOL_RUGPULL}: tools/list diverged from pin"),
            Self::OAuth(m) => write!(f, "oauth21: {m}"),
            Self::Rebinding(m) => write!(f, "rebinding: {m}"),
            Self::Taint(m) => write!(f, "taint: {m}"),
            Self::Witness(e) => write!(f, "mandate: {e}"),
            Self::Kernel(e) => write!(f, "kernel: {e:?}"),
        }
    }
}

impl std::error::Error for ProxyError {}

impl From<WitnessError> for ProxyError {
    fn from(e: WitnessError) -> Self {
        Self::Witness(e)
    }
}

impl From<VerifyError> for ProxyError {
    fn from(e: VerifyError) -> Self {
        Self::Kernel(e)
    }
}
