use qor_verify_core::Value;

use crate::canon::{optional_str, required_bool, required_int, required_str};
use crate::error::{schema, LedgerError, Result};
use crate::hexutil::is_hex64;
use crate::sign::{parse_alg, thumbprint_ascii};
use crate::time::validate_timestamp;

pub const SCHEMA: &str = "qor.memory.ledger.v1";
pub const HEAD_SCHEMA: &str = "qor.memory.ledger.head.v1";
pub const EXPORT_SCHEMA: &str = "qor.memory.ledger.export.v1";

pub const SOURCE_HUMAN: &str = "human-owner";
pub const SOURCE_REPO: &str = "verified-repo";
pub const SOURCE_WEB: &str = "untrusted-web";
pub const SOURCE_MCP: &str = "untrusted-mcp";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Op {
    Genesis,
    Add,
    Update,
    Revoke,
    Quarantine,
}

impl Op {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Genesis => "genesis",
            Self::Add => "add",
            Self::Update => "update",
            Self::Revoke => "revoke",
            Self::Quarantine => "quarantine",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "genesis" => Ok(Self::Genesis),
            "add" => Ok(Self::Add),
            "update" => Ok(Self::Update),
            "revoke" => Ok(Self::Revoke),
            "quarantine" => Ok(Self::Quarantine),
            other => Err(schema(format!("unknown op {other}"))),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedEntry {
    pub seq: i64,
    pub op: Op,
    pub ledger_id: String,
    pub entry_id: Option<String>,
    pub prev_hash: Option<String>,
    pub content_digest: Option<String>,
    pub source: Option<String>,
    pub taint: bool,
    pub taint_label: Option<String>,
    pub privacy: Option<String>,
    pub signer: String,
    pub timestamp: String,
    pub alg: String,
    pub target_entry_id: Option<String>,
    pub target_seq: Option<i64>,
    pub reason: Option<String>,
}

pub fn source_is_untrusted(source: &str) -> bool {
    matches!(source, SOURCE_WEB | SOURCE_MCP) || source.starts_with("untrusted-")
}

pub fn default_taint_for_source(source: &str) -> bool {
    source_is_untrusted(source)
}

pub fn taint_label_for(source: &str, taint: bool) -> &'static str {
    if !taint {
        if source == SOURCE_HUMAN {
            "TRUSTED_OPERATOR"
        } else {
            "USER_DIRECT"
        }
    } else {
        "UNTRUSTED_EXTERNAL"
    }
}

pub fn validate_source(source: &str) -> Result<()> {
    if source.is_empty()
        || !source
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(schema("source must be lowercase token"));
    }
    Ok(())
}

pub fn validate_privacy(privacy: &str) -> Result<()> {
    match privacy {
        "private" | "exportable" => Ok(()),
        _ => Err(schema("privacy must be private or exportable")),
    }
}

pub fn default_privacy(source: &str) -> &'static str {
    if source == SOURCE_HUMAN {
        "private"
    } else {
        "exportable"
    }
}

/// Structural checks that do not require a caller pin. Signature and
/// thumbprint binding run in the verifier.
pub fn parse_entry(value: &Value) -> Result<ParsedEntry> {
    if required_str(value, "schema")? != SCHEMA {
        return Err(schema("schema must be qor.memory.ledger.v1"));
    }
    let seq = required_int(value, "seq")?;
    if seq < 0 {
        return Err(schema("seq must be >= 0"));
    }
    let op = Op::parse(required_str(value, "op")?)?;
    let ledger_id = required_str(value, "ledger_id")?.to_string();
    if ledger_id.is_empty() {
        return Err(schema("ledger_id empty"));
    }
    let timestamp = required_str(value, "timestamp")?.to_string();
    validate_timestamp(&timestamp)?;
    let signer = required_str(value, "signer")?.to_string();
    if !signer.starts_with("qorkey:sha256:") || signer.len() != 78 {
        return Err(LedgerError::new("BAD_KEY", "signer thumbprint"));
    }
    let alg_name = required_str(value, "alg")?;
    let alg = parse_alg(alg_name)?;
    let alg_id = required_int(value, "alg_id")?;
    if alg_id != i64::from(alg.id()) {
        return Err(schema("alg_id does not match alg"));
    }
    let pk_hex = required_str(value, "pk")?;
    let pk = crate::hexutil::hex_decode(pk_hex).ok_or_else(|| schema("pk hex"))?;
    if pk.len() != alg.pk_len() {
        return Err(LedgerError::new("BAD_KEY", "pk length"));
    }
    let expected = thumbprint_ascii(alg, &pk)?;
    if expected != signer {
        return Err(LedgerError::new(
            "FORGED_SIGNER",
            "signer thumbprint does not match alg||pk",
        ));
    }
    let sig_hex = required_str(value, "sig")?;
    if crate::hexutil::hex_decode(sig_hex).is_none() || sig_hex.len() != alg.sig_len() * 2 {
        return Err(LedgerError::new("BAD_SIGNATURE", "sig hex length"));
    }

    let prev_hash = match value.get("prev_hash") {
        Some(Value::Null) => None,
        Some(Value::String(h)) if is_hex64(h) => Some(h.clone()),
        _ => return Err(schema("prev_hash must be null or 64 hex")),
    };

    let taint = required_bool(value, "taint")?;
    let parsed = ParsedEntry {
        seq,
        op,
        ledger_id,
        entry_id: optional_str(value, "entry_id")?.map(str::to_string),
        prev_hash,
        content_digest: match optional_str(value, "content_digest")? {
            Some(d) if is_hex64(d) => Some(d.to_string()),
            Some(_) => return Err(schema("content_digest must be 64 hex")),
            None => None,
        },
        source: optional_str(value, "source")?.map(str::to_string),
        taint,
        taint_label: optional_str(value, "taint_label")?.map(str::to_string),
        privacy: optional_str(value, "privacy")?.map(str::to_string),
        signer,
        timestamp,
        alg: alg_name.to_string(),
        target_entry_id: optional_str(value, "target_entry_id")?.map(str::to_string),
        target_seq: match value.get("target_seq") {
            None | Some(Value::Null) => None,
            Some(Value::Int(n)) if *n >= 0 => Some(*n),
            _ => return Err(schema("target_seq must be integer or null")),
        },
        reason: optional_str(value, "reason")?.map(str::to_string),
    };
    validate_op_fields(&parsed)?;
    Ok(parsed)
}

fn validate_op_fields(e: &ParsedEntry) -> Result<()> {
    match e.op {
        Op::Genesis => {
            if e.seq != 0 {
                return Err(schema("genesis seq must be 0"));
            }
            if e.prev_hash.is_some() {
                return Err(schema("genesis prev_hash must be null"));
            }
        }
        Op::Add | Op::Update => {
            if e.seq == 0 {
                return Err(schema("non-genesis seq must be > 0"));
            }
            if e.prev_hash.is_none() {
                return Err(schema("prev_hash required"));
            }
            let entry_id = e.entry_id.as_deref().ok_or_else(|| schema("entry_id required"))?;
            if entry_id.is_empty() {
                return Err(schema("entry_id empty"));
            }
            if e.content_digest.is_none() {
                return Err(schema("content_digest required"));
            }
            let source = e.source.as_deref().ok_or_else(|| schema("source required"))?;
            validate_source(source)?;
            if default_taint_for_source(source) && !e.taint {
                return Err(LedgerError::new(
                    "TAINT_REQUIRED",
                    "untrusted source must be tainted at birth",
                ));
            }
            let privacy = e.privacy.as_deref().ok_or_else(|| schema("privacy required"))?;
            validate_privacy(privacy)?;
        }
        Op::Revoke => {
            if e.prev_hash.is_none() {
                return Err(schema("prev_hash required"));
            }
            if e.entry_id.as_deref().unwrap_or("").is_empty()
                && e.target_entry_id.as_deref().unwrap_or("").is_empty()
            {
                return Err(schema("revoke requires entry_id"));
            }
        }
        Op::Quarantine => {
            if e.prev_hash.is_none() {
                return Err(schema("prev_hash required"));
            }
            if e.target_entry_id.as_deref().unwrap_or("").is_empty() && e.target_seq.is_none() {
                return Err(schema("quarantine requires target_entry_id or target_seq"));
            }
        }
    }
    Ok(())
}

pub fn revoke_target(e: &ParsedEntry) -> Option<&str> {
    e.target_entry_id
        .as_deref()
        .or(e.entry_id.as_deref())
}
