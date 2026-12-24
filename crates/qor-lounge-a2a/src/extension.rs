//! A2A v1.0 extension negotiation (§5.1).
//!
//! A governed agent advertising an extension with `"required": true`
//! fails a caller that does not support it with
//! `ExtensionSupportRequiredError`. Negotiation rides the
//! `A2A-Extensions` header: when the header set is supplied, every
//! required extension must also be present there, and negotiated URIs
//! are intersected to the header. Mirrors
//! `lounge_a2a_v1_ref.negotiate_extension` exactly.

use crate::{
    err, LoungeError, LoungeResult, EXTENSION_SUPPORT_REQUIRED, REJECT_LOUNGE_INVALID,
};
use qor_verify_core::Value;
use std::collections::BTreeSet;

/// Negotiate `AgentCard.capabilities.extensions[]` against a caller.
///
/// - `agent_card_extensions`: the `extensions` array member from the
///   advertised Agent Card.
/// - `caller_supported_uris`: URIs the caller supports (Agent Card /
///   message level).
/// - `header_uris`: when present, the parsed `A2A-Extensions` header
///   set; every required extension must also be present in it, and the
///   negotiated list is intersected to the header.
///
/// Returns the sorted negotiated extension URIs on success.
pub fn negotiate_extension(
    agent_card_extensions: &Value,
    caller_supported_uris: &[String],
    header_uris: Option<&[String]>,
) -> LoungeResult<Vec<String>> {
    let exts = agent_card_extensions.as_array().ok_or_else(|| {
        LoungeError::new(REJECT_LOUNGE_INVALID, "capabilities.extensions must be an array")
    })?;
    let supported: BTreeSet<&str> =
        caller_supported_uris.iter().map(String::as_str).collect();
    let mut negotiated: Vec<String> = Vec::new();
    for ext in exts {
        let uri = ext
            .get("uri")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                LoungeError::new(REJECT_LOUNGE_INVALID, "extension entries require a uri")
            })?;
        let required = match ext.get("required") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return err(
                    REJECT_LOUNGE_INVALID,
                    "extension required flag must be boolean",
                )
            }
        };
        if required && !supported.contains(uri) {
            return err(
                EXTENSION_SUPPORT_REQUIRED,
                format!("caller does not support required extension {uri}"),
            );
        }
        if supported.contains(uri) {
            negotiated.push(uri.to_string());
        }
    }
    if let Some(header) = header_uris {
        let header_set: BTreeSet<&str> = header.iter().map(String::as_str).collect();
        for ext in exts {
            let uri = ext.get("uri").and_then(Value::as_str).unwrap_or("");
            let required = matches!(ext.get("required"), Some(Value::Bool(true)));
            if required && !header_set.contains(uri) {
                return err(
                    EXTENSION_SUPPORT_REQUIRED,
                    format!(
                        "required extension {uri} absent from A2A-Extensions header"
                    ),
                );
            }
        }
        negotiated.retain(|u| header_set.contains(u.as_str()));
    }
    negotiated.sort();
    Ok(negotiated)
}

/// Convenience: whether an advertised extension set declares the
/// QorLounge governance URI as `required`.
pub fn advertises_required_governance(agent_card_extensions: &Value) -> bool {
    agent_card_extensions
        .as_array()
        .map(|exts| {
            exts.iter().any(|e| {
                e.get("uri").and_then(Value::as_str) == Some(crate::EXTENSION_URI)
                    && matches!(e.get("required"), Some(Value::Bool(true)))
            })
        })
        .unwrap_or(false)
}
