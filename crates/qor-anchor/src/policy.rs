//! `anchor-policy` loading: a pinned `qor.anchor_policy.v2` JSON doc is
//! the *only* trust input a Rail A evaluation takes — the kernel's
//! `parse_anchor_policy` enforces the closed schema, recomputes every
//! witness `key_id`, and pins both adverse actions to `REJECT`. Any
//! deviation fails closed.

use crate::AnchorError;
use qor_verify_core::anchor_v2::AnchorPolicy;
use qor_verify_core::jcs;

/// Parse pinned `qor.anchor_policy.v2` bytes (strict canonical JCS —
/// BOM/CR/duplicate keys/floats all reject upstream of the schema
/// checks). Fail closed: any parse or schema error is `Policy`.
pub fn load_policy_json(bytes: &[u8]) -> Result<AnchorPolicy, AnchorError> {
    let doc = jcs::parse_strict(bytes).map_err(|_| AnchorError::Policy)?;
    qor_verify_core::anchor_v2::parse_anchor_policy(&doc).map_err(|_| AnchorError::Policy)
}

/// Read and parse a pinned policy file from disk.
pub fn load_policy_file(path: &std::path::Path) -> Result<AnchorPolicy, AnchorError> {
    let bytes = std::fs::read(path).map_err(|_| AnchorError::Policy)?;
    load_policy_json(&bytes)
}
