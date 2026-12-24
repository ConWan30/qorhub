//! Hardware-rooted monotonic sealing for QorWitness v1 (spec §3.2, T2/T8).
//!
//! Three platform tiers, one fail-closed contract:
//!
//! - [`tpm_epoch`] — epoch-batched TPM 2.0 NV monotonic counters (Linux
//!   and managed Windows): one hardware NV increment per 100–500
//!   witnessed commands plus one per boot, with a bounded 1-step crash
//!   recovery window (`nv_counter == epoch` or `epoch + 1`) and hard
//!   `FAIL_ROLLBACK_DETECTED` on any backward gap or `> 1` mismatch.
//! - [`windows_cng`] — Windows 11 `TPM_E_COMMAND_BLOCKED` clean
//!   degradation: non-exportable signing keys stay hardware-bound in the
//!   CNG TPM KSP while anti-rollback finality delegates to online
//!   Layer-3 anchor checkpoints — receipts declare
//!   `monotonic_source: "software_journal_anchor_required"` and never
//!   claim offline hardware anti-rollback.
//! - [`eat_rfc9711`] — offline IETF EAT (RFC 9711) binding/verification
//!   hooks binding the ephemeral PQ witness public key into a
//!   hardware-signed cloud TEE report (Intel TDX / AMD SEV-SNP / AWS
//!   Nitro Enclaves).

pub mod eat_rfc9711;
pub mod tpm_epoch;
pub mod windows_cng;

use std::fmt;
use std::io;

/// `qor.verdict.v2` code for a detected hardware/journal rollback.
pub const FAIL_ROLLBACK_DETECTED: &str = "FAIL_ROLLBACK_DETECTED";

/// Uniform error type for the hardware sealing layer. Every failure
/// aborts the minted receipt — there is no warn-and-continue path.
#[derive(Debug)]
pub enum HardwareError {
    Io(io::Error),
    /// The NV counter disagrees with the last journaled epoch beyond the
    /// bounded 1-step recovery window — verdict `FAIL_ROLLBACK_DETECTED`.
    RollbackDetected { nv_counter: u64, journaled_epoch: u64 },
    /// Requested epoch batch outside the spec's 100–500 command window.
    BadEpochBatch(u64),
    /// The platform surface is not present here (e.g. CNG TPM KSP off
    /// Windows, or a missing TEE report). Never silently degrades.
    Unsupported(&'static str),
    /// A Windows CNG / NCrypt call failed (`tag`, HRESULT).
    Cng(&'static str, i32),
    /// The TEE report's user-data field does not bind the witness key.
    EatBinding,
}

impl HardwareError {
    /// `qor.verdict.v2`-style machine code for this failure.
    pub fn verdict(&self) -> &'static str {
        match self {
            Self::Io(_) => "FAIL_HARDWARE_IO",
            Self::RollbackDetected { .. } => FAIL_ROLLBACK_DETECTED,
            Self::BadEpochBatch(_) => "FAIL_EPOCH_BATCH_OUT_OF_RANGE",
            Self::Unsupported(_) => "FAIL_HARDWARE_UNSUPPORTED",
            Self::Cng(..) => "FAIL_CNG_PROVIDER",
            Self::EatBinding => "FAIL_EAT_BINDING",
        }
    }
}

impl fmt::Display for HardwareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "hardware io: {e}"),
            Self::RollbackDetected {
                nv_counter,
                journaled_epoch,
            } => write!(
                f,
                "{FAIL_ROLLBACK_DETECTED}: nv_counter {nv_counter} vs journaled epoch {journaled_epoch} (allowed: == epoch or epoch + 1)"
            ),
            Self::BadEpochBatch(b) => {
                write!(f, "epoch batch {b} outside 100–500")
            }
            Self::Unsupported(m) => write!(f, "hardware surface unavailable: {m}"),
            Self::Cng(tag, hr) => write!(f, "cng {tag}: HRESULT {hr:#010x}"),
            Self::EatBinding => write!(f, "EAT report_data does not bind witness key"),
        }
    }
}

impl std::error::Error for HardwareError {}

impl From<io::Error> for HardwareError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
