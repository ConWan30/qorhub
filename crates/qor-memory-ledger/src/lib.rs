//! Memory Ledger v0 — factory-neutral, offline-verifiable agent memory.
//!
//! The ledger is an append-only hash chain (`qor.memory.ledger.v1`). Each
//! entry stores a `content_digest` and provenance metadata; raw memory stays
//! in a local private store. The tip digest `memory_ledger_head` is the
//! value an Agent Passport or action receipt can carry instead of raw
//! memory.

#![forbid(unsafe_code)]

pub mod canon;
pub mod entry;
pub mod error;
pub mod hexutil;
pub mod ledger;
pub mod sign;
pub mod state;
pub mod store;
pub mod time;
pub mod verify;

pub use entry::{
    EXPORT_SCHEMA, HEAD_SCHEMA, SCHEMA, SOURCE_HUMAN, SOURCE_MCP, SOURCE_REPO, SOURCE_WEB,
};
pub use error::{LedgerError, Result};
pub use ledger::{
    verify_export_bytes, AppendRequest, ExportOptions, Ledger, RecallQuery, RecallResult,
    RecalledMemory, RollbackResult,
};
pub use sign::{parse_alg, pin_from_pk, PublicKeyPin, SignerKey, DEFAULT_ALG};
pub use state::{ActiveView, MemoryRecord};
pub use verify::{verify_chain_bytes, VerifiedLedger, VerifyOptions};

pub use qor_verify_core::AlgorithmId;
