#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bundle;
pub mod chain;
pub mod error;
pub mod hash_stamp;
pub mod jcs;
pub mod keys;
pub mod receipt;
pub mod sidecar;
pub mod vectors;

pub use bundle::{verify_bundle_v1, BundleSummary, BUNDLE_SCHEMA_V1};
pub use chain::{verify_log_chain, RoleKey};
pub use error::VerifyError;
pub use hash_stamp::{
    frame_domain_message, verify_hash_stamp_v1, HashStampSummary, HASH_STAMP_CLAIMS,
    HASH_STAMP_ID_LABEL, HASH_STAMP_SCHEMA_V1, HASH_STAMP_SIG_LABEL,
};
pub use jcs::{canonicalize, parse_strict, sha256_hex, validate_key_id, Value};
pub use keys::{parse_key_manifest_v1, KeyManifest, KEYS_MANIFEST_SCHEMA_V1};
pub use receipt::{verify_receipt_v0, ReceiptSummary, ReceiptVerdict};
pub use sidecar::{verify_sidecar_v1, SidecarSummary, SidecarVerdict};
