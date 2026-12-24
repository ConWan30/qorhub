//! Epoch-batched TPM 2.0 NV monotonic counter (spec §3.2.1, T2/T8).
//!
//! Naive per-command NV increments at 500 witnessed commands/day exhaust
//! a conservative 100k-cycle TPM in ~0.5 years and trip `TPM_RC_NV_RATE`
//! lockout throttling. QorWitness therefore batches hardware increments:
//! **one NV increment per 100–500 commands plus one per boot** (3–7
//! writes/day), extending modeled counter life 78×. Within an epoch the
//! individual hops chain in the fsync-persisted [`crate::journal`]
//! (`host_epoch`, `epoch_hop_seq`); the NV counter seals the epoch
//! boundary itself.
//!
//! Crash discipline: the NV increment is applied **before** the journal
//! epoch write, so power loss can only ever leave hardware *ahead* of
//! the journal — by at most one. Recovery enforces
//! `nv_counter == journaled_epoch || nv_counter == journaled_epoch + 1`;
//! any backward gap or forward jump `> 1` is `FAIL_ROLLBACK_DETECTED`.

use super::HardwareError;

/// Spec window for the epoch batch: 1 NV increment per 100–500 commands.
pub const MIN_EPOCH_BATCH: u64 = 100;
pub const MAX_EPOCH_BATCH: u64 = 500;

/// One provisioned TPM 2.0 NV monotonic counter.
///
/// Real backends wrap `TPM2_NV_ReadCounter` / `TPM2_NV_Increment` on a
/// provisioned `TPM_NV_COUNTER` index (Linux `tpmrm`/`tss2`, managed
/// Windows TBS). The counter is strictly `+1`-only — it can never be set
/// downward — which is what makes the bounded recovery check meaningful.
/// Tests drive [`MemNvBackend`].
pub trait NvCounterBackend {
    /// Current 64-bit NV counter value.
    fn nv_read(&mut self) -> Result<u64, HardwareError>;
    /// `TPM2_NV_Increment` — strictly `+1`.
    fn nv_increment(&mut self) -> Result<(), HardwareError>;
}

/// The bounded 1-step crash-recovery check — the single source of truth
/// for the rollback gate (spec §3.2). The NV counter may equal the last
/// journaled epoch or sit exactly one ahead (power loss landed between
/// the NV increment and the journal epoch write). **Any** other
/// relationship — a backward gap (`nv < epoch`) or a forward jump
/// (`nv > epoch + 1`) — fails closed with `FAIL_ROLLBACK_DETECTED`.
pub fn check_recovery(nv_counter: u64, journaled_epoch: u64) -> Result<(), HardwareError> {
    if nv_counter == journaled_epoch || nv_counter == journaled_epoch + 1 {
        Ok(())
    } else {
        Err(HardwareError::RollbackDetected {
            nv_counter,
            journaled_epoch,
        })
    }
}

/// Epoch-batched view over an [`NvCounterBackend`]. The owner feeds one
/// [`record_command`](Self::record_command) per witnessed command; every
/// `batch`-th command seals the epoch in hardware first, then the caller
/// advances the journal epoch (`Journal::set_epoch`).
#[derive(Debug)]
pub struct EpochCounter<B> {
    backend: B,
    batch: u64,
    /// Current epoch == the last NV counter value committed to disk.
    epoch: u64,
    /// Commands journaled inside the current epoch so far.
    hops_in_epoch: u64,
}

impl<B: NvCounterBackend> EpochCounter<B> {
    /// Boot-time recovery and epoch advance.
    ///
    /// `journaled_epoch` is the `host_epoch` recovered from the on-disk
    /// journal (`0` when no journal exists yet). The NV counter must sit
    /// inside the bounded window of [`check_recovery`]; then the
    /// per-boot increment is applied and the counter starts the fresh
    /// epoch. Fails closed: an out-of-window counter or a failed
    /// increment aborts before any command is witnessed.
    pub fn boot(
        mut backend: B,
        journaled_epoch: u64,
        batch: u64,
    ) -> Result<Self, HardwareError> {
        if !(MIN_EPOCH_BATCH..=MAX_EPOCH_BATCH).contains(&batch) {
            return Err(HardwareError::BadEpochBatch(batch));
        }
        check_recovery(backend.nv_read()?, journaled_epoch)?;
        // +1 per boot (spec): the NV increment precedes the journal
        // epoch write so a crash leaves hardware ahead by at most one.
        backend.nv_increment()?;
        let epoch = backend.nv_read()?;
        Ok(EpochCounter {
            backend,
            batch,
            epoch,
            hops_in_epoch: 0,
        })
    }

    /// Record one witnessed command. Returns `Ok(true)` exactly when the
    /// command sealed an epoch boundary — the NV increment has already
    /// committed, and the caller must persist `self.epoch()` into the
    /// journal (`Journal::set_epoch`) before journaling the next hop.
    pub fn record_command(&mut self) -> Result<bool, HardwareError> {
        self.hops_in_epoch += 1;
        if self.hops_in_epoch < self.batch {
            return Ok(false);
        }
        self.backend.nv_increment()?;
        self.epoch += 1;
        self.hops_in_epoch = 0;
        Ok(true)
    }

    /// Live read of the hardware counter (must equal `epoch` — a lower
    /// read means the platform rolled back underneath us).
    pub fn nv_now(&mut self) -> Result<u64, HardwareError> {
        self.backend.nv_read()
    }

    /// Current epoch (== last committed NV counter value).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Commands journaled in the current epoch.
    pub fn hops_in_epoch(&self) -> u64 {
        self.hops_in_epoch
    }

    /// Configured epoch batch (within [`MIN_EPOCH_BATCH`]..=[`MAX_EPOCH_BATCH`]).
    pub fn batch(&self) -> u64 {
        self.batch
    }

    /// Mutable access to the backend — lets tests/simulations inspect or
    /// corrupt the platform underneath the counter.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }
}

/// In-memory NV counter for tests and simulations. `nv_increment` stays
/// strictly `+1`; [`corrupt`](Self::corrupt) exists solely to simulate
/// platform rollback/jump attacks in tests.
#[derive(Debug, Default)]
pub struct MemNvBackend {
    value: u64,
}

impl MemNvBackend {
    pub fn new(value: u64) -> Self {
        MemNvBackend { value }
    }

    /// Force the stored value — simulates a platform whose NV counter
    /// no longer matches the epoch history the journal claims.
    pub fn corrupt(&mut self, value: u64) {
        self.value = value;
    }
}

impl NvCounterBackend for MemNvBackend {
    fn nv_read(&mut self) -> Result<u64, HardwareError> {
        Ok(self.value)
    }

    fn nv_increment(&mut self) -> Result<(), HardwareError> {
        self.value += 1;
        Ok(())
    }
}
