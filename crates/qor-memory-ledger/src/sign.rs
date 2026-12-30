use ed25519_dalek::{Signer as _, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use qor_verify_core::{key_thumbprint, m_prime, verify, AlgorithmId, RFC10073_LABEL};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{schema, LedgerError, Result};
use crate::hexutil::{hex_decode, hex_encode};

/// Domain separator prepended to canonical unsigned entry bytes.
pub const LEDGER_DOMAIN: &[u8] = b"qor.memory.ledger.v1\0";
/// Default suite: QorHub v2 Standard §2.1 hybrid.
pub const DEFAULT_ALG: AlgorithmId = AlgorithmId::MlDsa65Ed25519Rfc10073;

#[derive(Clone, Debug)]
pub struct PublicKeyPin {
    pub alg: AlgorithmId,
    pub pk: Vec<u8>,
    pub keyid: String,
}

#[derive(ZeroizeOnDrop)]
pub struct SignerKey {
    #[zeroize(skip)]
    alg: AlgorithmId,
    seed: Vec<u8>,
    #[zeroize(skip)]
    pk: Vec<u8>,
    #[zeroize(skip)]
    keyid: String,
}

impl SignerKey {
    pub fn alg(&self) -> AlgorithmId {
        self.alg
    }
    pub fn pk(&self) -> &[u8] {
        &self.pk
    }
    pub fn keyid(&self) -> &str {
        &self.keyid
    }
    pub fn pin(&self) -> PublicKeyPin {
        PublicKeyPin {
            alg: self.alg,
            pk: self.pk.clone(),
            keyid: self.keyid.clone(),
        }
    }
    pub fn seed_hex(&self) -> String {
        hex_encode(&self.seed)
    }

    pub fn from_seed(alg: AlgorithmId, seed: &[u8]) -> Result<Self> {
        require_ledger_alg(alg)?;
        if seed.len() != alg.seed_len() {
            return Err(schema(format!(
                "{} seed must be {} bytes",
                alg.name(),
                alg.seed_len()
            )));
        }
        let pk = derive_pk(alg, seed)?;
        let keyid = thumbprint_ascii(alg, &pk)?;
        Ok(Self {
            alg,
            seed: seed.to_vec(),
            pk,
            keyid,
        })
    }

    pub fn generate(alg: AlgorithmId) -> Result<Self> {
        require_ledger_alg(alg)?;
        let mut seed = vec![0u8; alg.seed_len()];
        getrandom_fill(&mut seed)?;
        let key = Self::from_seed(alg, &seed)?;
        seed.zeroize();
        Ok(key)
    }

    pub fn from_seed_hex(alg: AlgorithmId, seed_hex: &str) -> Result<Self> {
        let seed = hex_decode(seed_hex.trim()).ok_or_else(|| schema("seed hex is malformed"))?;
        Self::from_seed(alg, &seed)
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        sign_with_seed(self.alg, &self.seed, msg)
    }
}

pub fn require_ledger_alg(alg: AlgorithmId) -> Result<()> {
    match alg {
        AlgorithmId::MlDsa65 | AlgorithmId::MlDsa65Ed25519Rfc10073 => Ok(()),
        other => Err(LedgerError::new(
            "UNSUPPORTED_ALG",
            format!(
                "Memory Ledger v0 signs with ml-dsa-65 or mldsa65-ed25519-sha512, got {}",
                other.name()
            ),
        )),
    }
}

pub fn parse_alg(name: &str) -> Result<AlgorithmId> {
    let alg = AlgorithmId::from_name(name).ok_or_else(|| {
        LedgerError::new("UNSUPPORTED_ALG", format!("unknown algorithm {name}"))
    })?;
    require_ledger_alg(alg)?;
    Ok(alg)
}

pub fn thumbprint_ascii(alg: AlgorithmId, pk: &[u8]) -> Result<String> {
    let digest = key_thumbprint(alg, pk).map_err(|_| LedgerError::new("BAD_KEY", "public key"))?;
    Ok(format!("qorkey:sha256:{}", hex_encode(&digest)))
}

pub fn pin_from_pk(alg: AlgorithmId, pk: &[u8]) -> Result<PublicKeyPin> {
    require_ledger_alg(alg)?;
    if pk.len() != alg.pk_len() {
        return Err(LedgerError::new("BAD_KEY", "public key length"));
    }
    Ok(PublicKeyPin {
        alg,
        pk: pk.to_vec(),
        keyid: thumbprint_ascii(alg, pk)?,
    })
}

pub fn verify_sig(alg: AlgorithmId, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    verify(alg, pk, msg, b"", sig).map_err(|_| LedgerError::new("BAD_SIGNATURE", "entry signature"))
}

fn derive_pk(alg: AlgorithmId, seed: &[u8]) -> Result<Vec<u8>> {
    match alg {
        AlgorithmId::MlDsa65 => {
            let s: [u8; 32] = seed.try_into().map_err(|_| schema("ml-dsa-65 seed"))?;
            let (pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&s);
            Ok(pk.into_bytes().to_vec())
        }
        AlgorithmId::MlDsa65Ed25519Rfc10073 => {
            let ml: [u8; 32] = seed[..32].try_into().map_err(|_| schema("hybrid ml seed"))?;
            let ed: [u8; 32] = seed[32..64].try_into().map_err(|_| schema("hybrid ed seed"))?;
            let (ml_pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&ml);
            let ed_pk = SigningKey::from_bytes(&ed).verifying_key().to_bytes();
            let mut pk = ml_pk.into_bytes().to_vec();
            pk.extend_from_slice(&ed_pk);
            Ok(pk)
        }
        _ => Err(LedgerError::new("UNSUPPORTED_ALG", alg.name())),
    }
}

fn sign_with_seed(alg: AlgorithmId, seed: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    match alg {
        AlgorithmId::MlDsa65 => {
            let s: [u8; 32] = seed.try_into().map_err(|_| schema("ml-dsa-65 seed"))?;
            let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&s);
            let sig = sk
                .try_sign_with_seed(&s, msg, b"")
                .map_err(|e| LedgerError::new("SIGN_FAILED", e.to_string()))?;
            Ok(sig.to_vec())
        }
        AlgorithmId::MlDsa65Ed25519Rfc10073 => {
            let ml: [u8; 32] = seed[..32].try_into().map_err(|_| schema("hybrid ml seed"))?;
            let ed: [u8; 32] = seed[32..64].try_into().map_err(|_| schema("hybrid ed seed"))?;
            let mut mp = [0u8; 127];
            let n = m_prime(b"", msg, &mut mp)
                .map_err(|_| LedgerError::new("SIGN_FAILED", "m_prime"))?;
            let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&ml);
            let ml_sig = sk
                .try_sign_with_seed(&ml, &mp[..n], RFC10073_LABEL)
                .map_err(|e| LedgerError::new("SIGN_FAILED", e.to_string()))?;
            let ed_sig = SigningKey::from_bytes(&ed).sign(&mp[..n]).to_bytes();
            let mut sig = ml_sig.to_vec();
            sig.extend_from_slice(&ed_sig);
            Ok(sig)
        }
        _ => Err(LedgerError::new("UNSUPPORTED_ALG", alg.name())),
    }
}

fn getrandom_fill(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|e| crate::error::io(e.to_string()))
}
