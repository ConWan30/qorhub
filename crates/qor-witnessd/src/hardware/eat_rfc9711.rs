//! Offline IETF EAT (RFC 9711) binding hooks for cloud TEEs (spec §3.2.3).
//!
//! When `qor-witnessd` runs inside a cloud TEE — Intel TDX, AMD SEV-SNP,
//! or AWS Nitro Enclaves — the platform's hardware-signed attestation
//! report carries a user-controlled field (`REPORTDATA` / `REPORT_DATA`
//! / `user_data`) that must commit to the witness's **ephemeral PQ
//! witness public key**. These hooks define that commitment layout and
//! verify it offline:
//!
//! `report_data = eat_nonce || 0x00…` where
//! `eat_nonce = SHA256("qor.eat.bind.v1" || platform || witness_pubkey)`
//! and the padding fills the platform's user-data capacity.
//!
//! Honest scope: these hooks verify the *key-binding commitment* inside
//! a report. Vendor signature/certificate-chain verification of the
//! report itself is a Layer-3 QorAnchor concern — these functions never
//! claim to establish enclave trust on their own.

use super::HardwareError;
use qor_verify_core::sha256_32;

/// Domain-separation tag for witness-key EAT bindings.
const BIND_TAG: &[u8] = b"qor.eat.bind.v1";

/// Cloud TEE platforms whose hardware attestation report carries a
/// user-controlled binding field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TeePlatform {
    /// Intel TDX — `TDREPORT.REPORTDATA`, 64 bytes.
    Tdx,
    /// AMD SEV-SNP — `REPORT_DATA`, 64 bytes.
    SevSnp,
    /// AWS Nitro Enclaves — attestation document `user_data`, ≤1024 bytes.
    Nitro,
}

impl TeePlatform {
    /// Stable wire label (`qor.witness.v1` `eat_platform` field).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tdx => "tdx",
            Self::SevSnp => "sev-snp",
            Self::Nitro => "nitro",
        }
    }

    /// Parse a wire label back into a platform; unknown labels reject.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tdx" => Some(Self::Tdx),
            "sev-snp" => Some(Self::SevSnp),
            "nitro" => Some(Self::Nitro),
            _ => None,
        }
    }

    /// Byte capacity of the signed report's user-controlled field — the
    /// exact length the binding layout must fill.
    pub fn report_data_capacity(&self) -> usize {
        match self {
            Self::Tdx | Self::SevSnp => 64,
            Self::Nitro => 1024,
        }
    }
}

/// The 32-byte `eat_nonce` binding a witness key to a platform:
/// `SHA256(tag || platform || witness_pubkey)`. Platform inside the hash
/// blocks cross-TEE replay of one binding.
pub fn eat_nonce(platform: TeePlatform, witness_pubkey: &[u8]) -> [u8; 32] {
    let mut m = Vec::with_capacity(BIND_TAG.len() + 8 + witness_pubkey.len());
    m.extend_from_slice(BIND_TAG);
    m.extend_from_slice(platform.as_str().as_bytes());
    m.extend_from_slice(witness_pubkey);
    sha256_32(&m)
}

/// The exact `report_data` bytes the enclave must embed to bind
/// `witness_pubkey`: `eat_nonce` followed by zero padding out to the
/// platform's user-data capacity.
pub fn expected_report_data(platform: TeePlatform, witness_pubkey: &[u8]) -> Vec<u8> {
    let nonce = eat_nonce(platform, witness_pubkey);
    let mut rd = vec![0u8; platform.report_data_capacity()];
    rd[..32].copy_from_slice(&nonce);
    rd
}

/// Offline verification hook: `report_data` lifted from a
/// hardware-signed TEE report must equal the expected commitment
/// byte-for-byte — proving the report binds *this* ephemeral PQ witness
/// key on *this* platform. Returns the verified `eat_nonce` (for the
/// receipt's `eat_nonce` field); any mismatch fails closed with
/// `EatBinding`.
pub fn verify_report_binding(
    platform: TeePlatform,
    witness_pubkey: &[u8],
    report_data: &[u8],
) -> Result<[u8; 32], HardwareError> {
    let expected = expected_report_data(platform, witness_pubkey);
    if report_data != expected.as_slice() {
        return Err(HardwareError::EatBinding);
    }
    Ok(eat_nonce(platform, witness_pubkey))
}
