use std::collections::BTreeMap;
use std::path::Path;

use qor_verify_core::Value;

use crate::canon::{canonical_bytes, content_digest, entry_hash, parse_entry_line, unsigned_message};
use crate::entry::{parse_entry, ParsedEntry, SCHEMA};
use crate::error::{schema, LedgerError, Result};
use crate::hexutil::hex_decode;
use crate::sign::{parse_alg, verify_sig, PublicKeyPin};
use crate::state::ActiveView;

#[derive(Clone, Debug)]
pub struct VerifiedLedger {
    pub ledger_id: String,
    pub entries: Vec<ParsedEntry>,
    pub canonical_lines: Vec<Vec<u8>>,
    pub hashes: Vec<String>,
    pub memory_ledger_head: String,
    pub view: ActiveView,
}

#[derive(Clone, Debug)]
pub struct VerifyOptions<'a> {
    pub pins: &'a [PublicKeyPin],
    pub expected_head: Option<&'a str>,
    pub payload_dir: Option<&'a Path>,
}

pub fn verify_chain_bytes(log: &[u8], opts: &VerifyOptions<'_>) -> Result<VerifiedLedger> {
    if opts.pins.is_empty() {
        return Err(LedgerError::new("NO_PINNED_KEY", "caller must pin at least one signer"));
    }
    if log.is_empty() {
        return Err(LedgerError::new("EMPTY_LEDGER", "ledger has no entries"));
    }
    if !log.ends_with(b"\n") {
        return Err(LedgerError::new("TRUNCATED_LEDGER", "missing trailing LF"));
    }
    let lines: Vec<&[u8]> = log[..log.len() - 1].split(|b| *b == b'\n').collect();
    if lines.iter().any(|l| l.is_empty()) {
        return Err(schema("empty ledger line"));
    }

    let mut parsed = Vec::with_capacity(lines.len());
    let mut canonical_lines = Vec::with_capacity(lines.len());
    let mut hashes = Vec::with_capacity(lines.len());
    let mut previous: Option<String> = None;
    let mut ledger_id: Option<String> = None;
    let mut last_ts: Option<String> = None;

    for (index, line) in lines.iter().enumerate() {
        let value = parse_entry_line(line)?;
        let entry = parse_entry(&value)?;
        if entry.seq != index as i64 {
            return Err(LedgerError::new(
                "SEQ_GAP",
                format!("expected seq {index}, got {}", entry.seq),
            ));
        }
        match (index, &entry.prev_hash, &previous) {
            (0, None, None) => {}
            (0, _, _) => {
                return Err(LedgerError::new(
                    "PREV_HASH_MISMATCH",
                    "genesis prev_hash must be null",
                ))
            }
            (_, Some(prev), Some(expected)) if prev == expected => {}
            _ => {
                return Err(LedgerError::new(
                    "PREV_HASH_MISMATCH",
                    format!("broken link at seq {index}"),
                ))
            }
        }
        if let Some(id) = &ledger_id {
            if id != &entry.ledger_id {
                return Err(schema("ledger_id changed mid-chain"));
            }
        } else {
            ledger_id = Some(entry.ledger_id.clone());
        }
        if let Some(prev_ts) = &last_ts {
            if entry.timestamp < *prev_ts {
                return Err(LedgerError::new(
                    "TIMESTAMP_REGRESSION",
                    format!("timestamp went backwards at seq {index}"),
                ));
            }
        }
        last_ts = Some(entry.timestamp.clone());

        verify_entry_signature(&value, &entry, opts.pins)?;

        if let (Some(dir), Some(digest)) = (opts.payload_dir, entry.content_digest.as_deref()) {
            if matches!(entry.op, crate::entry::Op::Add | crate::entry::Op::Update) {
                check_payload(dir, digest)?;
            }
        }

        let hash = entry_hash(line);
        previous = Some(hash.clone());
        hashes.push(hash);
        parsed.push(entry);
        canonical_lines.push(line.to_vec());
    }

    let head = hashes
        .last()
        .cloned()
        .ok_or_else(|| LedgerError::new("EMPTY_LEDGER", "no tip"))?;
    if let Some(expected) = opts.expected_head {
        if expected != head {
            return Err(LedgerError::new(
                "HEAD_MISMATCH",
                "memory_ledger_head does not match chain tip",
            ));
        }
    }
    let view = ActiveView::replay(&parsed);
    Ok(VerifiedLedger {
        ledger_id: ledger_id.unwrap_or_default(),
        entries: parsed,
        canonical_lines,
        hashes,
        memory_ledger_head: head,
        view,
    })
}

fn verify_entry_signature(value: &Value, entry: &ParsedEntry, pins: &[PublicKeyPin]) -> Result<()> {
    let alg = parse_alg(&entry.alg)?;
    let pk_hex = value
        .get("pk")
        .and_then(Value::as_str)
        .ok_or_else(|| schema("pk"))?;
    let pk = hex_decode(pk_hex).ok_or_else(|| LedgerError::new("BAD_KEY", "pk hex"))?;
    let pin = pins.iter().find(|p| p.keyid == entry.signer && p.alg == alg);
    let Some(pin) = pin else {
        return Err(LedgerError::new(
            "FORGED_SIGNER",
            format!("signer {} is not caller-pinned", entry.signer),
        ));
    };
    if pin.pk != pk {
        return Err(LedgerError::new(
            "FORGED_SIGNER",
            "pinned key bytes do not match entry pk",
        ));
    }
    let sig_hex = value
        .get("sig")
        .and_then(Value::as_str)
        .ok_or_else(|| schema("sig"))?;
    let sig = hex_decode(sig_hex).ok_or_else(|| LedgerError::new("BAD_SIGNATURE", "sig hex"))?;
    let msg = unsigned_message(value)?;
    verify_sig(alg, &pk, &msg, &sig)?;
    let _ = canonical_bytes(value);
    let _ = SCHEMA;
    Ok(())
}

fn check_payload(dir: &Path, digest: &str) -> Result<()> {
    let path = dir.join(digest);
    let bytes = std::fs::read(&path).map_err(|_| {
        LedgerError::new(
            "PAYLOAD_MISSING",
            format!("private payload {digest} is absent"),
        )
    })?;
    let got = content_digest(&bytes);
    if got != digest {
        return Err(LedgerError::new(
            "PAYLOAD_DIGEST_MISMATCH",
            format!("payload {digest} does not match content"),
        ));
    }
    Ok(())
}

pub fn payloads_by_digest(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    if !dir.exists() {
        return Ok(out);
    }
    for ent in std::fs::read_dir(dir).map_err(|e| crate::error::io(e.to_string()))? {
        let ent = ent.map_err(|e| crate::error::io(e.to_string()))?;
        if ent.file_type().map(|t| t.is_file()).unwrap_or(false) {
            let name = ent.file_name().to_string_lossy().into_owned();
            let bytes = std::fs::read(ent.path()).map_err(|e| crate::error::io(e.to_string()))?;
            out.insert(name, bytes);
        }
    }
    Ok(out)
}
