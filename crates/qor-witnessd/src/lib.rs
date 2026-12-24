//! `qor-witnessd` core — QorWitness v1 (QorHub Layer 2).
//!
//! Control inversion for untrusted agents: the witness supervisor measures
//! workspace state with a pure-Rust direct-FD tree hasher (zero `git`/shell
//! subprocesses inside agent-writable directories), gates every requested
//! side effect against a human-signed `qor.mandate.v1` (UCAN attenuation +
//! CaMeL taint lattice + deterministic Datalog sink policy), and mints
//! RFC 10073 `qor.dsse.v2` `qor.witness.v1` receipts journaled to a
//! fsync-persisted monotonic log (`host_epoch`, `epoch_hop_seq`).

pub mod hardware;
pub mod journal;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "windows")]
pub mod windows;
pub mod mandate;
pub mod receipt;
pub mod tree_hash;

use qor_verify_core::VerifyError;
use std::fmt;
use std::io;

/// Uniform error type for the witness core. Every failure is fail-closed:
/// a malformed mandate, an escaping symlink, or a broken journal all abort
/// before the requested side effect executes.
#[derive(Debug)]
pub enum WitnessError {
    Io(io::Error),
    Kernel(VerifyError),
    /// Structural schema violation (field missing, wrong type, bad enum).
    Schema(&'static str),
    /// Path escapes the measured workspace root.
    SymlinkEscape,
    /// Journal monotonicity violated (backward epoch or skipped hop seq).
    MonotonicRollback,
    /// Datalog rule fails to parse.
    PolicyParse,
    /// Capability attenuation check failed (privilege widening).
    Attenuation(&'static str),
    /// MCP tool definition does not match its pinned hash.
    Rugpull,
    /// Receipt object violates `qor.witness.v1`.
    BadReceipt(&'static str),
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Kernel(e) => write!(f, "kernel: {e:?}"),
            Self::Schema(m) => write!(f, "schema: {m}"),
            Self::SymlinkEscape => write!(f, "symlink escape refused"),
            Self::MonotonicRollback => write!(f, "monotonic journal rollback"),
            Self::PolicyParse => write!(f, "datalog policy parse error"),
            Self::Attenuation(m) => write!(f, "attenuation: {m}"),
            Self::Rugpull => write!(f, "MCP tool definition rug-pull"),
            Self::BadReceipt(m) => write!(f, "receipt: {m}"),
        }
    }
}

impl std::error::Error for WitnessError {}

impl From<io::Error> for WitnessError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<VerifyError> for WitnessError {
    fn from(e: VerifyError) -> Self {
        Self::Kernel(e)
    }
}

pub(crate) fn hex_lower(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

pub(crate) fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
