//! Windows 11 `TPM_E_COMMAND_BLOCKED` dual-tier fallback (spec §3.2.2, T8).
//!
//! Windows 11 TPM Base Services blocks non-elevated applications from
//! provisioning or incrementing raw TPM NV counters with
//! `TPM_E_COMMAND_BLOCKED`. On unmanaged Windows 11 the supervisor
//! therefore runs in **Dual-Tier Hardware Mode**: non-exportable signing
//! keys stay hardware-bound inside the Windows CNG TPM Key Storage
//! Provider while anti-rollback finality delegates to online Layer-3
//! QorAnchor checkpoints. Receipts minted in this mode declare
//! `monotonic_source: "software_journal_anchor_required"` — the label is
//! the contract: it can never claim offline hardware anti-rollback.

use super::HardwareError;

/// HRESULT from Windows 11 TBS when a non-elevated caller attempts raw
/// NV counter provisioning/increment (`0x80280400`).
pub const TPM_E_COMMAND_BLOCKED: i32 = 0x8028_0400u32 as i32;

/// `monotonic_source` receipt value for the degraded dual-tier mode.
/// Naming the software journal + required online anchor here — and never
/// a TPM claim — is what keeps fallback receipts honest.
pub const SOFTWARE_JOURNAL_ANCHOR_REQUIRED: &str = "software_journal_anchor_required";

/// `monotonic_source` receipt value when a hardware TPM NV counter is
/// sealing epochs (managed Windows / Linux tier).
pub const TPM_NV_COUNTER: &str = "tpm_nv_counter";

/// Which monotonic source seals receipts on this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonotonicSource {
    /// Hardware TPM 2.0 NV counter (offline anti-rollback).
    TpmNvCounter,
    /// Software journal + mandatory online Layer-3 anchor checkpoint
    /// (Windows 11 TBS-blocked fallback — no offline anti-rollback).
    SoftwareJournalAnchorRequired,
}

impl MonotonicSource {
    /// The exact `monotonic_source` string minted into receipts.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TpmNvCounter => TPM_NV_COUNTER,
            Self::SoftwareJournalAnchorRequired => SOFTWARE_JOURNAL_ANCHOR_REQUIRED,
        }
    }

    /// Whether this source may claim offline hardware anti-rollback.
    /// Only the NV-counter tier may; the fallback must never upgrade
    /// itself.
    pub fn claims_hardware_antirollback(&self) -> bool {
        matches!(self, Self::TpmNvCounter)
    }
}

/// Dual-tier selection from a raw NV-provisioning attempt (spec §3.2.2):
/// success keeps the hardware counter; `TPM_E_COMMAND_BLOCKED` selects
/// the CNG-KSP + software-journal tier. **Any other** provisioning error
/// fails closed — a TBS that errors for an unexpected reason must not be
/// silently downgraded into a weaker monotonic claim.
pub fn select_monotonic_source(
    nv_provision: Result<(), i32>,
) -> Result<MonotonicSource, HardwareError> {
    match nv_provision {
        Ok(()) => Ok(MonotonicSource::TpmNvCounter),
        Err(TPM_E_COMMAND_BLOCKED) => Ok(MonotonicSource::SoftwareJournalAnchorRequired),
        Err(hr) => Err(HardwareError::Cng("nv counter provisioning", hr)),
    }
}

#[cfg(target_os = "windows")]
mod ksp {
    //! Non-exportable signing key inside the Windows CNG TPM KSP
    //! (`Microsoft Platform Crypto Provider`). Persisted keys created
    //! with export policy `0` cannot be exported — the hardware binds
    //! the key even though the NV tier is TBS-blocked.

    use super::HardwareError;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptDeleteKey, NCryptFinalizeKey, NCryptFreeObject,
        NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
        MS_PLATFORM_KEY_STORAGE_PROVIDER, NCRYPT_ECDSA_P256_ALGORITHM,
        NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE,
    };

    /// `NTE_EXISTS` — a persisted key with this name already exists.
    const NTE_EXISTS: i32 = -2146893809; // 0x8009000F

    fn hr(status: i32, tag: &'static str) -> Result<(), HardwareError> {
        if status != 0 {
            Err(HardwareError::Cng(tag, status))
        } else {
            Ok(())
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// A persisted, non-exportable ECDSA_P256 key in the TPM-backed
    /// Platform KSP. `Drop` frees the handles; the key material stays
    /// inside the TPM until [`delete`](Self::delete) is called.
    #[derive(Debug)]
    pub struct CngTpmKey {
        prov: NCRYPT_PROV_HANDLE,
        key: NCRYPT_KEY_HANDLE,
    }

    // Owning KSP handles; moving the key across threads is the intended
    // supervisor pattern (sign on the receipt worker).
    unsafe impl Send for CngTpmKey {}

    impl CngTpmKey {
        /// Open the persisted key `name`, creating it non-exportable when
        /// absent. Fails closed on any provider error.
        pub fn open_or_create(name: &str) -> Result<Self, HardwareError> {
            unsafe {
                let mut prov: NCRYPT_PROV_HANDLE = 0;
                hr(
                    NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_KEY_STORAGE_PROVIDER, 0),
                    "NCryptOpenStorageProvider(platform)",
                )?;
                match open_or_create_key(prov, name) {
                    Ok(key) => Ok(CngTpmKey { prov, key }),
                    Err(e) => {
                        NCryptFreeObject(prov);
                        Err(e)
                    }
                }
            }
        }

        /// Sign a 32-byte digest with the TPM-resident key. Returns the
        /// raw ECDSA P-256 `r || s` signature (64 bytes).
        pub fn sign_sha256(&self, hash: &[u8; 32]) -> Result<Vec<u8>, HardwareError> {
            unsafe {
                let mut need = 0u32;
                hr(
                    NCryptSignHash(
                        self.key,
                        core::ptr::null(),
                        hash.as_ptr(),
                        32,
                        core::ptr::null_mut(),
                        0,
                        &mut need,
                        0,
                    ),
                    "NCryptSignHash(size)",
                )?;
                let mut sig = vec![0u8; need as usize];
                hr(
                    NCryptSignHash(
                        self.key,
                        core::ptr::null(),
                        hash.as_ptr(),
                        32,
                        sig.as_mut_ptr(),
                        need,
                        &mut need,
                        0,
                    ),
                    "NCryptSignHash",
                )?;
                sig.truncate(need as usize);
                Ok(sig)
            }
        }

        /// Permanently delete the persisted key from the TPM KSP.
        pub fn delete(self) -> Result<(), HardwareError> {
            unsafe { hr(NCryptDeleteKey(self.key, 0), "NCryptDeleteKey") }
        }
    }

    /// Open `name` under `prov`, or create it persisted + non-exportable
    /// (export policy `0` set before finalize). The caller owns the
    /// provider handle either way.
    unsafe fn open_or_create_key(
        prov: NCRYPT_PROV_HANDLE,
        name: &str,
    ) -> Result<NCRYPT_KEY_HANDLE, HardwareError> {
        let name_w = wide(name);
        let mut key: NCRYPT_KEY_HANDLE = 0;
        if NCryptOpenKey(prov, &mut key, name_w.as_ptr(), 0, 0) == 0 {
            return Ok(key);
        }
        if let Err(e) = hr(
            NCryptCreatePersistedKey(
                prov,
                &mut key,
                NCRYPT_ECDSA_P256_ALGORITHM,
                name_w.as_ptr(),
                0,
                0,
            ),
            "NCryptCreatePersistedKey",
        ) {
            // Raced creation: open the winner's already-provisioned key
            // and skip the finalize path entirely.
            if matches!(e, HardwareError::Cng(_, NTE_EXISTS))
                && NCryptOpenKey(prov, &mut key, name_w.as_ptr(), 0, 0) == 0
            {
                return Ok(key);
            }
            return Err(e);
        }
        // Export policy 0 (never exportable) must be set before the key
        // is finalized.
        let export_policy: u32 = 0;
        if let Err(e) = hr(
            NCryptSetProperty(
                key as NCRYPT_HANDLE,
                NCRYPT_EXPORT_POLICY_PROPERTY,
                &export_policy as *const u32 as *const u8,
                4,
                0,
            ),
            "NCryptSetProperty(export policy)",
        )
        .and_then(|()| hr(NCryptFinalizeKey(key, 0), "NCryptFinalizeKey"))
        {
            NCryptDeleteKey(key, 0);
            return Err(e);
        }
        Ok(key)
    }

    impl Drop for CngTpmKey {
        fn drop(&mut self) {
            unsafe {
                // Release handles only — the persisted key material stays
                // inside the TPM until `delete()` is called explicitly.
                if self.key != 0 {
                    NCryptFreeObject(self.key);
                }
                if self.prov != 0 {
                    NCryptFreeObject(self.prov);
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod ksp {
    use super::HardwareError;

    /// Stub: the CNG TPM KSP exists only on Windows. Constructing one
    /// anywhere else fails closed — the caller must not mint hardware
    /// claims from a platform that has none.
    #[derive(Debug)]
    pub struct CngTpmKey;

    impl CngTpmKey {
        pub fn open_or_create(_name: &str) -> Result<Self, HardwareError> {
            Err(HardwareError::Unsupported("windows CNG TPM KSP"))
        }

        pub fn sign_sha256(&self, _hash: &[u8; 32]) -> Result<Vec<u8>, HardwareError> {
            Err(HardwareError::Unsupported("windows CNG TPM KSP"))
        }

        pub fn delete(self) -> Result<(), HardwareError> {
            Ok(())
        }
    }
}

pub use ksp::CngTpmKey;
