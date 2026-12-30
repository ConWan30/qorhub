use std::path::Path;

use qor_verify_core::{sha256_hex, Value};

use crate::canon::{
    canonical_bytes, content_digest, obj, parse_json_value, s, unsigned_message,
};
use crate::entry::{
    default_privacy, default_taint_for_source, parse_entry, taint_label_for, validate_privacy,
    validate_source, Op, EXPORT_SCHEMA, HEAD_SCHEMA, SCHEMA, SOURCE_HUMAN, SOURCE_REPO,
};
use crate::error::{schema, LedgerError, Result};
use crate::hexutil::{hex_decode, hex_encode};
use crate::sign::{pin_from_pk, PublicKeyPin, SignerKey, DEFAULT_ALG};
use crate::state::MemoryRecord;
use crate::store::{append_line, ensure_dir, write_atomic, write_secret, LedgerPaths};
use crate::time::now_rfc3339;
use crate::verify::{verify_chain_bytes, VerifiedLedger, VerifyOptions};

#[derive(Clone, Debug)]
pub struct AppendRequest {
    pub op: Op,
    pub entry_id: Option<String>,
    pub payload: Option<Vec<u8>>,
    pub source: Option<String>,
    pub taint: Option<bool>,
    pub privacy: Option<String>,
    pub target_entry_id: Option<String>,
    pub target_seq: Option<i64>,
    pub reason: Option<String>,
    pub timestamp: Option<String>,
}

#[derive(Clone, Debug)]
pub struct RecallQuery {
    pub entry_ids: Vec<String>,
    pub query: Option<String>,
    pub include_content: bool,
}

#[derive(Clone, Debug)]
pub struct RecalledMemory {
    pub record: MemoryRecord,
    pub content: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct RecallResult {
    pub memory_ledger_head: String,
    pub entries: Vec<RecalledMemory>,
    pub tainted: bool,
    pub taint_source_digests: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RollbackResult {
    pub poison_seq: i64,
    pub rollback_head: String,
    pub rollback_seq: i64,
    pub quarantined_seqs: Vec<i64>,
    pub memory_ledger_head: String,
}

#[derive(Clone, Debug)]
pub struct ExportOptions {
    pub sources: Vec<String>,
    pub include_private: bool,
    pub include_payloads: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            sources: vec![SOURCE_HUMAN.to_string(), SOURCE_REPO.to_string()],
            include_private: false,
            include_payloads: false,
        }
    }
}

pub struct Ledger {
    pub paths: LedgerPaths,
}

impl Ledger {
    pub fn init(dir: impl AsRef<Path>, signer: &SignerKey, ledger_id: Option<&str>) -> Result<Self> {
        let paths = LedgerPaths::new(dir);
        if paths.log.exists() {
            return Err(LedgerError::new("LEDGER_EXISTS", "ledger.jsonl already exists"));
        }
        ensure_dir(&paths.root)?;
        ensure_dir(&paths.private)?;
        let id = ledger_id
            .map(str::to_string)
            .unwrap_or_else(|| format!("memled-{}", &sha256_hex(signer.pk())[..16]));
        write_secret(&paths.seed, signer.seed_hex().as_bytes())?;
        let meta = obj(vec![
            ("alg", s(signer.alg().name())),
            ("keyid", s(signer.keyid())),
            ("ledger_id", s(&id)),
            ("pk", s(hex_encode(signer.pk()))),
            ("schema", s("qor.memory.ledger.meta.v1")),
        ]);
        write_atomic(&paths.meta, &canonical_bytes(&meta))?;
        let ledger = Self { paths };
        ledger.append_signed(
            signer,
            &id,
            0,
            None,
            Op::Genesis,
            AppendRequest {
                op: Op::Genesis,
                entry_id: Some(id.clone()),
                payload: None,
                source: Some(SOURCE_HUMAN.to_string()),
                taint: Some(false),
                privacy: Some("private".to_string()),
                target_entry_id: None,
                target_seq: None,
                reason: Some("ledger genesis".to_string()),
                timestamp: None,
            },
        )?;
        Ok(ledger)
    }

    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let paths = LedgerPaths::new(dir);
        if !paths.log.exists() {
            return Err(LedgerError::new("LEDGER_MISSING", "ledger.jsonl not found"));
        }
        Ok(Self { paths })
    }

    pub fn load_signer(&self) -> Result<SignerKey> {
        let meta = self.meta()?;
        let alg_name = meta
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| schema("meta.alg"))?;
        let alg = crate::sign::parse_alg(alg_name)?;
        let seed = std::fs::read_to_string(&self.paths.seed).map_err(|e| crate::error::io(e.to_string()))?;
        SignerKey::from_seed_hex(alg, seed.trim())
    }

    pub fn pin_from_meta(&self) -> Result<PublicKeyPin> {
        let meta = self.meta()?;
        let alg_name = meta
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| schema("meta.alg"))?;
        let alg = crate::sign::parse_alg(alg_name)?;
        let pk_hex = meta
            .get("pk")
            .and_then(Value::as_str)
            .ok_or_else(|| schema("meta.pk"))?;
        let pk = hex_decode(pk_hex).ok_or_else(|| schema("meta.pk hex"))?;
        pin_from_pk(alg, &pk)
    }

    pub fn verify(&self, pins: &[PublicKeyPin], check_payloads: bool) -> Result<VerifiedLedger> {
        let log = std::fs::read(&self.paths.log).map_err(|e| crate::error::io(e.to_string()))?;
        let payload_dir = if check_payloads {
            Some(self.paths.private.as_path())
        } else {
            None
        };
        verify_chain_bytes(
            &log,
            &VerifyOptions {
                pins,
                expected_head: None,
                payload_dir,
            },
        )
    }

    pub fn verify_default(&self, check_payloads: bool) -> Result<VerifiedLedger> {
        let pin = self.pin_from_meta()?;
        self.verify(&[pin], check_payloads)
    }

    pub fn append(&self, signer: &SignerKey, req: AppendRequest) -> Result<VerifiedLedger> {
        if matches!(req.op, Op::Genesis) {
            return Err(schema("genesis is created by init"));
        }
        let verified = self.verify_default(false)?;
        self.append_signed(
            signer,
            &verified.ledger_id,
            verified.entries.len() as i64,
            Some(verified.memory_ledger_head.clone()),
            req.op,
            req,
        )?;
        self.verify_default(false)
    }

    pub fn add(
        &self,
        signer: &SignerKey,
        entry_id: &str,
        payload: &[u8],
        source: &str,
        privacy: Option<&str>,
        taint: Option<bool>,
    ) -> Result<VerifiedLedger> {
        self.append(
            signer,
            AppendRequest {
                op: Op::Add,
                entry_id: Some(entry_id.to_string()),
                payload: Some(payload.to_vec()),
                source: Some(source.to_string()),
                taint,
                privacy: privacy.map(str::to_string),
                target_entry_id: None,
                target_seq: None,
                reason: None,
                timestamp: None,
            },
        )
    }

    pub fn update(
        &self,
        signer: &SignerKey,
        entry_id: &str,
        payload: &[u8],
        source: &str,
        privacy: Option<&str>,
        taint: Option<bool>,
    ) -> Result<VerifiedLedger> {
        self.append(
            signer,
            AppendRequest {
                op: Op::Update,
                entry_id: Some(entry_id.to_string()),
                payload: Some(payload.to_vec()),
                source: Some(source.to_string()),
                taint,
                privacy: privacy.map(str::to_string),
                target_entry_id: None,
                target_seq: None,
                reason: None,
                timestamp: None,
            },
        )
    }

    pub fn revoke(&self, signer: &SignerKey, entry_id: &str, reason: Option<&str>) -> Result<VerifiedLedger> {
        self.append(
            signer,
            AppendRequest {
                op: Op::Revoke,
                entry_id: Some(entry_id.to_string()),
                payload: None,
                source: None,
                taint: Some(false),
                privacy: None,
                target_entry_id: Some(entry_id.to_string()),
                target_seq: None,
                reason: reason.map(str::to_string),
                timestamp: None,
            },
        )
    }

    pub fn quarantine(
        &self,
        signer: &SignerKey,
        target_entry_id: Option<&str>,
        target_seq: Option<i64>,
        reason: Option<&str>,
    ) -> Result<VerifiedLedger> {
        self.append(
            signer,
            AppendRequest {
                op: Op::Quarantine,
                entry_id: target_entry_id.map(str::to_string),
                payload: None,
                source: None,
                taint: Some(true),
                privacy: None,
                target_entry_id: target_entry_id.map(str::to_string),
                target_seq,
                reason: reason.map(str::to_string),
                timestamp: None,
            },
        )
    }

    pub fn recall(&self, query: &RecallQuery) -> Result<RecallResult> {
        let verified = self.verify_default(false)?;
        let mut selected = Vec::new();
        let payloads = crate::verify::payloads_by_digest(&self.paths.private)?;
        for rec in verified.view.active.values() {
            let id_ok = query.entry_ids.is_empty() || query.entry_ids.iter().any(|id| id == &rec.entry_id);
            if !id_ok {
                continue;
            }
            let content = payloads.get(&rec.content_digest).cloned();
            if let Some(q) = &query.query {
                let hay = content
                    .as_ref()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default();
                if !hay.contains(q) && !rec.entry_id.contains(q) {
                    continue;
                }
            }
            selected.push(RecalledMemory {
                record: rec.clone(),
                content: if query.include_content { content } else { None },
            });
        }
        let mut taint_source_digests: Vec<String> = selected
            .iter()
            .filter(|m| m.record.taint)
            .map(|m| m.record.content_digest.clone())
            .collect();
        taint_source_digests.sort();
        taint_source_digests.dedup();
        Ok(RecallResult {
            memory_ledger_head: verified.memory_ledger_head,
            tainted: !taint_source_digests.is_empty(),
            taint_source_digests,
            entries: selected,
        })
    }

    pub fn rollback(
        &self,
        signer: &SignerKey,
        poison_entry_id: Option<&str>,
        poison_timestamp: Option<&str>,
        reason: Option<&str>,
    ) -> Result<RollbackResult> {
        let verified = self.verify_default(false)?;
        let poison_seq = find_poison_seq(&verified, poison_entry_id, poison_timestamp)?;
        if poison_seq == 0 {
            return Err(schema("cannot rollback genesis"));
        }
        let rollback_seq = poison_seq - 1;
        let rollback_head = verified.hashes[rollback_seq as usize].clone();
        let mut quarantined_seqs = Vec::new();
        let reason = reason.unwrap_or("rollback quarantine");
        for seq in poison_seq..verified.entries.len() as i64 {
            let target = &verified.entries[seq as usize];
            let target_id = target
                .entry_id
                .clone()
                .or(target.target_entry_id.clone());
            self.quarantine(
                signer,
                target_id.as_deref(),
                Some(seq),
                Some(reason),
            )?;
            quarantined_seqs.push(seq);
        }
        let after = self.verify_default(false)?;
        Ok(RollbackResult {
            poison_seq,
            rollback_head,
            rollback_seq,
            quarantined_seqs,
            memory_ledger_head: after.memory_ledger_head,
        })
    }

    pub fn export_bundle(&self, opts: &ExportOptions) -> Result<Vec<u8>> {
        let verified = self.verify_default(false)?;
        let mut exported = Vec::new();
        let mut payloads = Vec::new();
        let store = crate::verify::payloads_by_digest(&self.paths.private)?;
        for rec in verified.view.active.values() {
            if rec.taint {
                continue;
            }
            if !opts.sources.iter().any(|s| s == &rec.source) {
                continue;
            }
            if rec.privacy == "private" && !opts.include_private {
                continue;
            }
            exported.push(obj(vec![
                ("content_digest", s(&rec.content_digest)),
                ("entry_id", s(&rec.entry_id)),
                ("privacy", s(&rec.privacy)),
                ("source", s(&rec.source)),
                ("taint", Value::Bool(rec.taint)),
            ]));
            if opts.include_payloads {
                if let Some(bytes) = store.get(&rec.content_digest) {
                    payloads.push(obj(vec![
                        ("content_digest", s(&rec.content_digest)),
                        ("payload_utf8", s(String::from_utf8_lossy(bytes).into_owned())),
                    ]));
                }
            }
        }
        let chain: Vec<Value> = verified
            .canonical_lines
            .iter()
            .map(|line| parse_json_value(line))
            .collect::<Result<Vec<_>>>()?;
        let bundle = obj(vec![
            ("chain", Value::Array(chain)),
            ("exported", Value::Array(exported)),
            (
                "exported_payloads",
                if opts.include_payloads {
                    Value::Array(payloads)
                } else {
                    Value::Array(vec![])
                },
            ),
            ("ledger_id", s(&verified.ledger_id)),
            ("memory_ledger_head", s(&verified.memory_ledger_head)),
            ("schema", s(EXPORT_SCHEMA)),
        ]);
        Ok(canonical_bytes(&bundle))
    }

    fn meta(&self) -> Result<Value> {
        let raw = std::fs::read(&self.paths.meta).map_err(|e| crate::error::io(e.to_string()))?;
        parse_json_value(&raw)
    }

    fn append_signed(
        &self,
        signer: &SignerKey,
        ledger_id: &str,
        seq: i64,
        prev_hash: Option<String>,
        op: Op,
        req: AppendRequest,
    ) -> Result<()> {
        let timestamp = match req.timestamp {
            Some(ts) => {
                crate::time::validate_timestamp(&ts)?;
                ts
            }
            None => now_rfc3339()?,
        };
        if seq > 0 {
            let current = self.verify_default(false)?;
            if let Some(last) = current.entries.last() {
                if timestamp < last.timestamp {
                    return Err(LedgerError::new(
                        "TIMESTAMP_REGRESSION",
                        "new entry timestamp is earlier than tip",
                    ));
                }
            }
            match op {
                Op::Add => {
                    let id = req.entry_id.as_deref().unwrap_or("");
                    if current.view.active.contains_key(id) {
                        return Err(schema("add requires a fresh entry_id"));
                    }
                }
                Op::Update | Op::Revoke => {
                    let id = req
                        .entry_id
                        .as_deref()
                        .or(req.target_entry_id.as_deref())
                        .unwrap_or("");
                    if !current.view.is_active(id) {
                        return Err(LedgerError::new(
                            "ENTRY_NOT_ACTIVE",
                            format!("{id} is not in the active view"),
                        ));
                    }
                }
                _ => {}
            }
        }

        let mut content_digest_hex: Option<String> = None;
        if let Some(payload) = &req.payload {
            let digest = content_digest(payload);
            write_atomic(&self.paths.private.join(&digest), payload)?;
            content_digest_hex = Some(digest);
        }

        let source = req.source.clone();
        if let Some(src) = &source {
            validate_source(src)?;
        }
        let taint = match (op, source.as_deref(), req.taint) {
            (Op::Add | Op::Update, Some(src), Some(flag)) => {
                if default_taint_for_source(src) {
                    true
                } else {
                    flag
                }
            }
            (Op::Add | Op::Update, Some(src), None) => default_taint_for_source(src),
            (Op::Quarantine, _, _) => true,
            _ => req.taint.unwrap_or(false),
        };
        let privacy = match (op, source.as_deref(), req.privacy.as_deref()) {
            (Op::Add | Op::Update, Some(_), Some(p)) => {
                validate_privacy(p)?;
                p.to_string()
            }
            (Op::Add | Op::Update, Some(src), None) => default_privacy(src).to_string(),
            _ => "private".to_string(),
        };
        let taint_label = source
            .as_deref()
            .map(|src| taint_label_for(src, taint).to_string())
            .unwrap_or_else(|| {
                if taint {
                    "UNTRUSTED_EXTERNAL".to_string()
                } else {
                    "TRUSTED_OPERATOR".to_string()
                }
            });

        let mut fields = vec![
            ("alg", s(signer.alg().name())),
            ("alg_id", Value::Int(i64::from(signer.alg().id()))),
            ("ledger_id", s(ledger_id)),
            ("op", s(op.as_str())),
            ("pk", s(hex_encode(signer.pk()))),
            (
                "prev_hash",
                match prev_hash {
                    Some(h) => s(h),
                    None => Value::Null,
                },
            ),
            ("schema", s(SCHEMA)),
            ("seq", Value::Int(seq)),
            ("signer", s(signer.keyid())),
            ("taint", Value::Bool(taint)),
            ("taint_label", s(taint_label)),
            ("timestamp", s(timestamp)),
        ];
        if let Some(id) = &req.entry_id {
            fields.push(("entry_id", s(id)));
        }
        if let Some(d) = &content_digest_hex {
            fields.push(("content_digest", s(d)));
        }
        if let Some(src) = &source {
            fields.push(("source", s(src)));
        }
        if matches!(op, Op::Add | Op::Update | Op::Genesis) {
            fields.push(("privacy", s(privacy)));
        }
        if let Some(id) = &req.target_entry_id {
            fields.push(("target_entry_id", s(id)));
        }
        if let Some(seq) = req.target_seq {
            fields.push(("target_seq", Value::Int(seq)));
        }
        if let Some(reason) = &req.reason {
            fields.push(("reason", s(reason)));
        }

        let unsigned = obj(fields);
        let msg = unsigned_message(&unsigned)?;
        let sig = signer.sign(&msg)?;
        let mut signed_fields = match unsigned {
            Value::Object(rows) => rows,
            _ => unreachable!(),
        };
        signed_fields.push(("sig".to_string(), s(hex_encode(&sig))));
        let signed = Value::Object(signed_fields);
        parse_entry(&signed)?;
        let line = canonical_bytes(&signed);
        append_line(&self.paths.log, &line)?;
        self.write_head(ledger_id, seq, &crate::canon::entry_hash(&line), signer)?;
        Ok(())
    }

    fn write_head(&self, ledger_id: &str, seq: i64, head: &str, signer: &SignerKey) -> Result<()> {
        let doc = obj(vec![
            ("alg", s(signer.alg().name())),
            ("ledger_id", s(ledger_id)),
            ("memory_ledger_head", s(head)),
            ("schema", s(HEAD_SCHEMA)),
            ("seq", Value::Int(seq)),
            ("signer", s(signer.keyid())),
        ]);
        write_atomic(&self.paths.head, &canonical_bytes(&doc))
    }
}

fn find_poison_seq(
    verified: &VerifiedLedger,
    poison_entry_id: Option<&str>,
    poison_timestamp: Option<&str>,
) -> Result<i64> {
    if poison_entry_id.is_none() && poison_timestamp.is_none() {
        return Err(schema("rollback requires --entry-id or --timestamp"));
    }
    for entry in &verified.entries {
        if let Some(id) = poison_entry_id {
            if entry.entry_id.as_deref() == Some(id) || entry.target_entry_id.as_deref() == Some(id)
            {
                return Ok(entry.seq);
            }
        }
        if let Some(ts) = poison_timestamp {
            crate::time::validate_timestamp(ts)?;
            if entry.timestamp.as_str() >= ts && entry.seq > 0 {
                return Ok(entry.seq);
            }
        }
    }
    Err(LedgerError::new(
        "POISON_NOT_FOUND",
        "no ledger entry matched the rollback target",
    ))
}

pub fn verify_export_bytes(bundle: &[u8], pins: &[PublicKeyPin], expected_head: Option<&str>) -> Result<VerifiedLedger> {
    let value = parse_json_value(bundle)?;
    let schema_name = value
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| schema("export schema"))?;
    if schema_name != EXPORT_SCHEMA {
        return Err(schema("schema must be qor.memory.ledger.export.v1"));
    }
    let head = value
        .get("memory_ledger_head")
        .and_then(Value::as_str)
        .ok_or_else(|| schema("memory_ledger_head"))?;
    if let Some(expected) = expected_head {
        if expected != head {
            return Err(LedgerError::new("HEAD_MISMATCH", "export head"));
        }
    }
    let chain = value
        .get("chain")
        .and_then(Value::as_array)
        .ok_or_else(|| schema("chain"))?;
    let mut log = Vec::new();
    for entry in chain {
        log.extend_from_slice(&canonical_bytes(entry));
        log.push(b'\n');
    }
    let verified = verify_chain_bytes(
        &log,
        &VerifyOptions {
            pins,
            expected_head: Some(head),
            payload_dir: None,
        },
    )?;
    let exported = value
        .get("exported")
        .and_then(Value::as_array)
        .ok_or_else(|| schema("exported"))?;
    for item in exported {
        let entry_id = item
            .get("entry_id")
            .and_then(Value::as_str)
            .ok_or_else(|| schema("exported.entry_id"))?;
        let digest = item
            .get("content_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| schema("exported.content_digest"))?;
        let source = item
            .get("source")
            .and_then(Value::as_str)
            .ok_or_else(|| schema("exported.source"))?;
        let privacy = item
            .get("privacy")
            .and_then(Value::as_str)
            .ok_or_else(|| schema("exported.privacy"))?;
        let taint = match item.get("taint") {
            Some(Value::Bool(v)) => *v,
            _ => return Err(schema("exported.taint")),
        };
        if taint {
            return Err(LedgerError::new(
                "EXPORT_POLICY",
                "exported set includes a tainted memory",
            ));
        }
        if privacy == "private" {
            return Err(LedgerError::new(
                "EXPORT_POLICY",
                "exported set includes a private memory",
            ));
        }
        if source != SOURCE_HUMAN && source != SOURCE_REPO {
            return Err(LedgerError::new(
                "EXPORT_POLICY",
                "exported source is outside the default portable set",
            ));
        }
        let Some(active) = verified.view.active.get(entry_id) else {
            return Err(LedgerError::new(
                "EXPORT_PROOF",
                format!("{entry_id} is not active at the exported head"),
            ));
        };
        if active.content_digest != digest || active.source != source {
            return Err(LedgerError::new(
                "EXPORT_PROOF",
                "exported metadata does not match the verified active view",
            ));
        }
    }
    if let Some(payloads) = value.get("exported_payloads").and_then(Value::as_array) {
        for item in payloads {
            let digest = item
                .get("content_digest")
                .and_then(Value::as_str)
                .ok_or_else(|| schema("payload digest"))?;
            let payload = item
                .get("payload_utf8")
                .and_then(Value::as_str)
                .ok_or_else(|| schema("payload_utf8"))?;
            if content_digest(payload.as_bytes()) != digest {
                return Err(LedgerError::new(
                    "PAYLOAD_DIGEST_MISMATCH",
                    "exported payload does not match digest",
                ));
            }
            if !exported.iter().any(|e| {
                e.get("content_digest").and_then(Value::as_str) == Some(digest)
            }) {
                return Err(LedgerError::new(
                    "EXPORT_POLICY",
                    "payload digest is not in the exported set",
                ));
            }
        }
    }
    Ok(verified)
}

pub fn default_alg() -> qor_verify_core::AlgorithmId {
    DEFAULT_ALG
}
