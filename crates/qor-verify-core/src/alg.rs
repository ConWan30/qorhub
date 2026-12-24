//! `AlgorithmId` registry — QorHub v2 Standard §2.1.
//!
//! Every key and signature on the wire carries an explicit `u16` algorithm
//! identifier. Verifiers fail closed on unrecognized algorithms and never
//! silently downgrade a pinned hybrid/PQ key to a classical component.
//! `slh-dsa` suites are gated behind the `slh` Cargo feature (on in
//! `default`, off under `--no-default-features` for `qor-verify-rv64im`
//! `<= 40 KiB` builds).

use crate::error::VerifyError;

#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AlgorithmId {
    Ed25519Strict = 0x0001,          // Legacy v0.6 / fast hop tag
    MlDsa44 = 0x0101,                // FIPS 204 Cat 2 / C2SP 0x06 / COSE -48
    MlDsa65 = 0x0102,                // FIPS 204 Cat 3 / COSE -49 / IoTeX 0x64000B
    MlDsa87 = 0x0103,                // FIPS 204 Cat 5 / COSE -50 / CNSA 2.0
    MlDsa65Ed25519Rfc10073 = 0x0201, // RFC 10073 OID 1.3.6.1.5.5.7.6.48 (Default)
    SlhDsaSha2_128s = 0x0301,        // FIPS 205 Cat 1 (32B PK, 7856B sig)
    SlhDsaSha2_192s = 0x0302,        // FIPS 205 Cat 3 (48B PK, 16224B sig, IoTeX Root)
    SlhDsaSha2_256s = 0x0303,        // FIPS 205 Cat 5 (64B PK, 29792B sig)
}

impl AlgorithmId {
    /// All eight registered suites, in `u16` order.
    pub const ALL: [AlgorithmId; 8] = [
        Self::Ed25519Strict,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::MlDsa65Ed25519Rfc10073,
        Self::SlhDsaSha2_128s,
        Self::SlhDsaSha2_192s,
        Self::SlhDsaSha2_256s,
    ];

    pub const fn id(self) -> u16 { self as u16 }

    /// Map a wire `u16` to an `AlgorithmId`; unrecognized ids are `None`
    /// (callers MUST fail closed on `None`, never downgrade).
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x0001 => Some(Self::Ed25519Strict),
            0x0101 => Some(Self::MlDsa44),
            0x0102 => Some(Self::MlDsa65),
            0x0103 => Some(Self::MlDsa87),
            0x0201 => Some(Self::MlDsa65Ed25519Rfc10073),
            0x0301 => Some(Self::SlhDsaSha2_128s),
            0x0302 => Some(Self::SlhDsaSha2_192s),
            0x0303 => Some(Self::SlhDsaSha2_256s),
            _ => None,
        }
    }

    /// Map a wire `alg` name (per `qor.dsse.v2` / `qorhub.kel.v2` schemas).
    pub const fn from_name(name: &str) -> Option<Self> {
        let mut i = 0;
        while i < Self::ALL.len() {
            if const_str_eq(Self::ALL[i].name(), name) {
                return Some(Self::ALL[i]);
            }
            i += 1;
        }
        None
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519Strict => "ed25519-strict",
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
            Self::MlDsa65Ed25519Rfc10073 => "mldsa65-ed25519-sha512",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            Self::SlhDsaSha2_192s => "slh-dsa-sha2-192s",
            Self::SlhDsaSha2_256s => "slh-dsa-sha2-256s",
        }
    }

    /// Exact public-key byte length (§2.1 Table 3).
    pub const fn pk_len(self) -> usize {
        match self {
            Self::Ed25519Strict => 32,
            Self::MlDsa44 => 1_312,
            Self::MlDsa65 => 1_952,
            Self::MlDsa87 => 2_592,
            Self::MlDsa65Ed25519Rfc10073 => 1_984,
            Self::SlhDsaSha2_128s => 32,
            Self::SlhDsaSha2_192s => 48,
            Self::SlhDsaSha2_256s => 64,
        }
    }

    /// Exact signature byte length (§2.1 Table 3).
    pub const fn sig_len(self) -> usize {
        match self {
            Self::Ed25519Strict => 64,
            Self::MlDsa44 => 2_420,
            Self::MlDsa65 => 3_309,
            Self::MlDsa87 => 4_627,
            Self::MlDsa65Ed25519Rfc10073 => 3_373,
            Self::SlhDsaSha2_128s => 7_856,
            Self::SlhDsaSha2_192s => 16_224,
            Self::SlhDsaSha2_256s => 29_792,
        }
    }

    /// Exact private-key / seed byte length (§2.1 Table 3; ML-DSA uses
    /// 32-byte seeds per RFC 9964, composite uses 64 B, SLH-DSA uses 4n B).
    pub const fn seed_len(self) -> usize {
        match self {
            Self::Ed25519Strict => 32,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => 32,
            Self::MlDsa65Ed25519Rfc10073 => 64,
            Self::SlhDsaSha2_128s => 64,
            Self::SlhDsaSha2_192s => 96,
            Self::SlhDsaSha2_256s => 128,
        }
    }

    /// Whether this suite is compiled into the current build. SLH-DSA is
    /// absent under `--no-default-features` (`slh` feature off).
    pub const fn enabled(self) -> bool {
        match self {
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_192s | Self::SlhDsaSha2_256s => {
                cfg!(feature = "slh")
            }
            _ => true,
        }
    }

    /// Fail-closed check: unknown id, or suite compiled out.
    pub fn require_enabled(self) -> Result<Self, VerifyError> {
        if self.enabled() { Ok(self) } else { Err(VerifyError::SchemaError) }
    }
}

const fn const_str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}
