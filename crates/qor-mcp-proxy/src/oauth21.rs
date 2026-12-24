//! MCP `2026-07-28` authorization enforcement (spec §3.4).
//!
//! Normative checks the proxy applies to every authorization request and
//! every forwarded HTTP leg:
//!
//! - OAuth 2.1 + PKCE **`S256` only** — `plain` (and anything else)
//!   rejects.
//! - **RFC 8707** `resource` parameter is mandatory and must equal the
//!   exact audience URI registered for the target MCP server — no
//!   absent, empty, or foreign audience is ever tokenized.
//! - `iss` authorization validation is keyed per issuer: an `iss` claim
//!   must match a registered issuer *and* its expected `resource`
//!   audience.
//! - Client IDs are `https://` **Client ID Metadata Document** URLs —
//!   deprecated Dynamic Client Registration credentials are not
//!   honored.
//! - Legacy `Mcp-Session-Id` headers are rejected outright (removed in
//!   `2026-07-28`).
//! - **Zero downstream token passthrough**: a client's upstream
//!   `Authorization` is never forwarded toward the MCP server or any
//!   downstream leg.

use crate::ProxyError;
use std::collections::BTreeMap;

/// The only PKCE `code_challenge_method` MCP `2026-07-28` permits.
pub const PKCE_S256: &str = "S256";

/// A registered authorization issuer keyed by its `iss` value, paired
/// with the exact `resource` audience its tokens must be bound to.
#[derive(Clone, Debug, PartialEq)]
pub struct Issuer {
    pub iss: String,
    pub resource: String,
}

/// Header bag for the inbound (client → proxy) and downstream
/// (proxy → MCP server) legs. Keys are compared case-insensitively per
/// HTTP semantics.
pub type Headers = BTreeMap<String, String>;

fn get_header<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// PKCE `code_challenge_method` gate — `S256` or fail.
pub fn check_pkce_method(method: &str) -> Result<(), ProxyError> {
    if method == PKCE_S256 {
        Ok(())
    } else {
        Err(ProxyError::OAuth("pkce method != S256"))
    }
}

/// RFC 8707 audience binding: `resource` must be present, non-empty, and
/// exactly equal to the target server's registered audience URI.
pub fn check_resource_binding(
    resource: Option<&str>,
    expected_audience: &str,
) -> Result<(), ProxyError> {
    match resource {
        Some(r) if !r.is_empty() && r == expected_audience => Ok(()),
        Some(_) => Err(ProxyError::OAuth("resource != server audience")),
        None => Err(ProxyError::OAuth("resource parameter missing (RFC 8707)")),
    }
}

/// `iss` validation keyed per issuer: the presented `iss` must match a
/// registered issuer and the `resource` must equal that issuer's
/// audience. Unknown issuers and issuer/audience confusion both fail.
pub fn check_issuer<'a>(
    iss: Option<&str>,
    resource: Option<&str>,
    issuers: &'a [Issuer],
) -> Result<&'a Issuer, ProxyError> {
    let iss = iss.ok_or(ProxyError::OAuth("iss missing"))?;
    let issuer = issuers
        .iter()
        .find(|i| i.iss == iss)
        .ok_or(ProxyError::OAuth("iss not a registered issuer"))?;
    check_resource_binding(resource, &issuer.resource)?;
    Ok(issuer)
}

/// Client ID gate: `2026-07-28` replaces Dynamic Client Registration
/// with Client ID Metadata Documents — the client_id must be an
/// `https://` URL dereferenceable to the client's metadata document.
/// Opaque DCR-issued IDs fail.
pub fn check_client_id_metadata(client_id: &str) -> Result<(), ProxyError> {
    if client_id.len() > 8 && client_id.starts_with("https://") {
        Ok(())
    } else {
        Err(ProxyError::OAuth("client_id not an https metadata-document URL"))
    }
}

/// Full authorization-request gate for one authorization request aimed
/// at `expected_audience`: PKCE `S256`, RFC 8707 `resource`, `iss`
/// keyed-per-issuer, and the client-id metadata form — all four must
/// pass.
pub fn validate_authorization<'a>(
    code_challenge_method: &str,
    resource: Option<&str>,
    iss: Option<&str>,
    client_id: &str,
    expected_audience: &str,
    issuers: &'a [Issuer],
) -> Result<&'a Issuer, ProxyError> {
    check_pkce_method(code_challenge_method)?;
    check_resource_binding(resource, expected_audience)?;
    let issuer = check_issuer(iss, resource, issuers)?;
    check_client_id_metadata(client_id)?;
    Ok(issuer)
}

/// Inbound request hygiene: the legacy `Mcp-Session-Id` header was
/// removed in `2026-07-28` — any presence rejects.
pub fn check_inbound_headers(headers: &Headers) -> Result<(), ProxyError> {
    if get_header(headers, "mcp-session-id").is_some() {
        return Err(ProxyError::OAuth("legacy Mcp-Session-Id header present"));
    }
    Ok(())
}

/// Downstream leg hygiene — **zero token passthrough**: no
/// `Authorization`/`Proxy-Authorization`/session header the client sent
/// upstream may be forwarded toward the MCP server.
pub fn check_downstream_headers(headers: &Headers) -> Result<(), ProxyError> {
    for h in ["authorization", "proxy-authorization", "mcp-session-id"] {
        if get_header(headers, h).is_some() {
            return Err(ProxyError::OAuth("forbidden downstream header (token passthrough)"));
        }
    }
    Ok(())
}
