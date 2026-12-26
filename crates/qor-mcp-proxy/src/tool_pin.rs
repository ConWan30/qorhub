//! `tools/list` pinning — the rug-pull gate (spec §3.4, T9).
//!
//! Before any tool is exposed to the sandboxed model, the *complete*
//! tool definition — `name`, natural-language `description`, JSON
//! `inputSchema`, and `annotations` — is canonicalized under `Qor-JCS-v2`
//! and hashed with SHA-256 (`tool_def_sha256`), the same digest form the
//! mandate's `mcp_pinned_tools` pins. On every subsequent `tools/list`
//! the set is re-verified byte-for-byte: a mutated description, a
//! widened schema, a changed annotation, an added tool, a removed tool,
//! or a rename all halt fail-closed with `FAIL_MCP_TOOL_RUGPULL`.
//!
//! The per-entry digest itself is the `qor-witnessd::mandate`
//! single-source primitive — pin semantics live in exactly one place.

use crate::ProxyError;
use qor_verify_core::Value;
use qor_witnessd::mandate::canonical_sha256_hex;
use std::collections::BTreeMap;

/// Canonical `tool_def_sha256` of one `tools/list` entry — `Qor-JCS-v2`
/// bytes over the *entire* entry object (every field is covered), then
/// SHA-256.
pub fn tool_def_sha256(entry: &Value) -> String {
    canonical_sha256_hex(entry)
}

/// The pinned `name → tool_def_sha256` set for one MCP server session.
#[derive(Clone, Debug, PartialEq)]
pub struct PinnedToolSet {
    pins: BTreeMap<String, String>,
}

/// Parse `{"tools":[ … ]}` and pin every entry. Fails closed on a
/// non-object entry, a missing/non-string `name`, or a duplicate tool
/// name.
fn pin_set(tools_list: &Value) -> Result<BTreeMap<String, String>, ProxyError> {
    let tools = tools_list
        .get("tools")
        .and_then(Value::as_array)
        .ok_or(ProxyError::Schema("tools/list.tools missing or not an array"))?;
    let mut pins = BTreeMap::new();
    for entry in tools {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .ok_or(ProxyError::Schema("tools[] entry missing name"))?;
        if pins.insert(name.to_string(), tool_def_sha256(entry)).is_some() {
            return Err(ProxyError::Schema("duplicate tool name in tools/list"));
        }
    }
    Ok(pins)
}

impl PinnedToolSet {
    /// Pin a fresh `tools/list` — called once, before the tools are first
    /// exposed to the model.
    pub fn pin(tools_list: &Value) -> Result<Self, ProxyError> {
        Ok(PinnedToolSet {
            pins: pin_set(tools_list)?,
        })
    }

    /// Re-verify a `tools/list` against the pinned set. **Any**
    /// divergence — mutated bytes under a kept name, a new tool, a
    /// removed tool, a rename — is a rug pull.
    pub fn verify(&self, tools_list: &Value) -> Result<(), ProxyError> {
        let fresh = pin_set(tools_list)?;
        if fresh.len() != self.pins.len() {
            return Err(ProxyError::Rugpull);
        }
        for (name, sha) in &fresh {
            match self.pins.get(name) {
                Some(p) if p == sha => {}
                _ => return Err(ProxyError::Rugpull),
            }
        }
        Ok(())
    }

    /// Number of pinned tools.
    pub fn pins_len(&self) -> usize {
        self.pins.len()
    }

    /// The pinned digest for `tool_name`, if the tool exists.
    pub fn pinned_sha(&self, tool_name: &str) -> Option<&str> {
        self.pins.get(tool_name).map(String::as_str)
    }

    /// Check that `tool_name`'s live pin is explicitly listed in the
    /// mandate's `mcp_pinned_tools` (`"resource_uri|tool_name|sha"`
    /// triples). Unlisted tools are never callable.
    pub fn check_mandate_pin(
        &self,
        server_resource_uri: &str,
        tool_name: &str,
        mandate_pinned_tools: &[String],
    ) -> Result<(), ProxyError> {
        if server_resource_uri.contains('|') || tool_name.contains('|') {
            return Err(ProxyError::Schema("'|' forbidden in mandate pin component"));
        }
        let sha = self
            .pinned_sha(tool_name)
            .ok_or(ProxyError::Rugpull)?;
        let want = format!("{server_resource_uri}|{tool_name}|{sha}");
        if mandate_pinned_tools.contains(&want) {
            Ok(())
        } else {
            Err(ProxyError::Rugpull)
        }
    }
}
