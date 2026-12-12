#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod chain;
pub mod error;
pub mod jcs;
pub mod receipt;
pub mod sidecar;
pub mod vectors;

pub use chain::{verify_log_chain, RoleKey};
pub use error::VerifyError;
pub use jcs::{canonicalize, parse_strict, sha256_hex, validate_key_id, Value};
pub use receipt::{verify_receipt_v0, ReceiptSummary, ReceiptVerdict};
pub use sidecar::{verify_sidecar_v1, SidecarSummary, SidecarVerdict};
