//! `qor-anchor` — QorHub v2 Layer-3 Rail A (§4.1): pluggable,
//! tokenless enterprise anchor clients for Rekor v2 `hashedrekord`,
//! SCRAPI SCITT (RFC 9943/9942/9995), RFC 3161 TSA tokens, and
//! OpenTimestamps Bitcoin proofs.
//!
//! Every client is driven over the mockable [`AnchorTransport`] trait:
//! the library performs all parsing and all cryptographic verification
//! locally (via `qor-verify-core::anchor_v2` and `pq::verify`), so the
//! transport is a dumb byte pipe — a mock in tests, [`UreqTransport`]
//! (HTTPS-only, no redirects, no proxy) in production. Anchor
//! evaluation always goes through
//! `qor_verify_core::anchor_v2::evaluate_anchor_policy` — the
//! cryptographic quorum path — never the structural corpus helper.

pub mod outbox_anchor;
pub mod policy;
pub mod rail_b_iotex;
pub mod rekor_v2;
pub mod rfc3161_ots;
pub mod scitt_scrapi;
pub mod x402_v2;

use qor_verify_core::VerifyError;
use std::time::Duration;

/// Errors surfaced by Rail A clients. Verification failures from the
/// kernel pass through as [`AnchorError::Verify`] so callers can map
/// them to honest `FAIL_*` verdicts — a bad anchor is never a success.
#[derive(Debug)]
pub enum AnchorError {
    /// Transport-level failure (DNS, TLS, timeout).
    Transport,
    /// Unexpected HTTP status code.
    Http(u16),
    /// Wire/JSON/CBOR/DER bytes malformed or truncated.
    Malformed,
    /// A kernel verification or schema check failed.
    Verify(VerifyError),
    /// Policy document failed fail-closed parsing.
    Policy,
    /// SCRAPI polling exhausted its attempt bound.
    Pending,
    /// TSA signer certificate revoked as of `genTime`.
    Revoked,
    /// Cryptographic algorithm not supported by this client.
    UnsupportedAlg,
    /// A required response header or body member was absent.
    Missing(&'static str),
}

impl core::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport => write!(f, "transport failure"),
            Self::Http(c) => write!(f, "unexpected HTTP {c}"),
            Self::Malformed => write!(f, "malformed wire bytes"),
            Self::Verify(e) => write!(f, "verify error: {e:?}"),
            Self::Policy => write!(f, "anchor policy rejected"),
            Self::Pending => write!(f, "SCRAPI registration still pending"),
            Self::Revoked => write!(f, "signer revoked at genTime"),
            Self::UnsupportedAlg => write!(f, "unsupported algorithm"),
            Self::Missing(m) => write!(f, "missing {m}"),
        }
    }
}

impl std::error::Error for AnchorError {}

impl From<VerifyError> for AnchorError {
    fn from(e: VerifyError) -> Self {
        Self::Verify(e)
    }
}

/// HTTP method for a transport request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Get,
    Post,
}

/// One transport request. `body` is raw bytes; `content_type` is sent
/// verbatim (e.g. `application/cose`).
#[derive(Clone, Debug)]
pub struct TransportRequest<'a> {
    pub method: Method,
    pub url: &'a str,
    pub content_type: Option<&'a str>,
    pub headers: Vec<(&'a str, &'a str)>,
    pub body: &'a [u8],
}

impl<'a> TransportRequest<'a> {
    pub fn get(url: &'a str) -> Self {
        Self { method: Method::Get, url, content_type: None, headers: Vec::new(), body: &[] }
    }
    pub fn post(url: &'a str, content_type: &'a str, body: &'a [u8]) -> Self {
        Self {
            method: Method::Post,
            url,
            content_type: Some(content_type),
            headers: Vec::new(),
            body,
        }
    }
}

/// One transport response (status + captured headers + raw body).
#[derive(Clone, Debug)]
pub struct TransportResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl TransportResponse {
    /// Case-insensitive single-header lookup (first match wins).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Pluggable byte-pipe for every Rail A client. Implementations make
/// exactly one HTTP exchange per call and must never follow redirects.
pub trait AnchorTransport {
    fn request(&mut self, req: &TransportRequest) -> Result<TransportResponse, AnchorError>;
}

/// Production HTTPS transport (`ureq`, native-tls): HTTPS-only, no
/// redirects, no proxy, 15 s global timeout, status codes surfaced
/// verbatim so clients can branch on `201`/`202`/`204`.
pub struct UreqTransport(ureq::Agent);

impl Default for UreqTransport {
    fn default() -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(15)))
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build();
        Self(config.into())
    }
}

impl AnchorTransport for UreqTransport {
    fn request(&mut self, req: &TransportRequest) -> Result<TransportResponse, AnchorError> {
        let mut r = match req.method {
            Method::Get => {
                let mut call = self.0.get(req.url);
                for (k, v) in &req.headers {
                    call = call.header(*k, *v);
                }
                call.call()
            }
            Method::Post => {
                let mut call = self.0.post(req.url);
                if let Some(ct) = req.content_type {
                    call = call.header("Content-Type", ct);
                }
                for (k, v) in &req.headers {
                    call = call.header(*k, *v);
                }
                call.send(req.body)
            }
        }
        .map_err(|_| AnchorError::Transport)?;
        let status = r.status().as_u16();
        let headers = r
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        let body = r
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| AnchorError::Transport)?;
        Ok(TransportResponse { status, headers, body })
    }
}

/// Deterministic, capture-recording scripted transport for tests and
/// embedders: each `request` pops the next scripted response and pushes
/// the request clone into `requests` for assertion.
#[derive(Default)]
pub struct QueueTransport {
    pub responses: std::collections::VecDeque<TransportResponse>,
    pub requests: Vec<(Method, String, Option<String>, Vec<u8>)>,
}

impl AnchorTransport for QueueTransport {
    fn request(&mut self, req: &TransportRequest) -> Result<TransportResponse, AnchorError> {
        self.requests.push((
            req.method,
            req.url.to_string(),
            req.content_type.map(str::to_string),
            req.body.to_vec(),
        ));
        self.responses.pop_front().ok_or(AnchorError::Transport)
    }
}
