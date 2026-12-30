use std::collections::{BTreeMap, BTreeSet};

use crate::entry::{revoke_target, Op, ParsedEntry};

#[derive(Clone, Debug)]
pub struct MemoryRecord {
    pub entry_id: String,
    pub content_digest: String,
    pub source: String,
    pub taint: bool,
    pub taint_label: String,
    pub privacy: String,
    pub birth_seq: i64,
    pub last_seq: i64,
    pub signer: String,
    pub timestamp: String,
}

#[derive(Clone, Debug, Default)]
pub struct ActiveView {
    pub active: BTreeMap<String, MemoryRecord>,
    pub revoked: BTreeSet<String>,
    pub quarantined_ids: BTreeSet<String>,
    pub quarantined_seqs: BTreeSet<i64>,
}

impl ActiveView {
    pub fn replay(entries: &[ParsedEntry]) -> Self {
        let mut view = Self::default();
        for entry in entries {
            view.apply(entry);
        }
        view
    }

    pub fn apply(&mut self, entry: &ParsedEntry) {
        match entry.op {
            Op::Genesis => {}
            Op::Add | Op::Update => {
                let Some(entry_id) = entry.entry_id.clone() else {
                    return;
                };
                if self.revoked.contains(&entry_id) || self.is_quarantined_id(&entry_id) {
                    return;
                }
                let digest = entry.content_digest.clone().unwrap_or_default();
                let source = entry.source.clone().unwrap_or_default();
                let privacy = entry
                    .privacy
                    .clone()
                    .unwrap_or_else(|| "private".to_string());
                let label = entry
                    .taint_label
                    .clone()
                    .unwrap_or_else(|| "UNTRUSTED_EXTERNAL".to_string());
                let birth_seq = self
                    .active
                    .get(&entry_id)
                    .map(|r| r.birth_seq)
                    .unwrap_or(entry.seq);
                let inherited_taint = self
                    .active
                    .get(&entry_id)
                    .map(|r| r.taint)
                    .unwrap_or(false)
                    || entry.taint;
                self.active.insert(
                    entry_id.clone(),
                    MemoryRecord {
                        entry_id,
                        content_digest: digest,
                        source,
                        taint: inherited_taint,
                        taint_label: if inherited_taint {
                            "UNTRUSTED_EXTERNAL".to_string()
                        } else {
                            label
                        },
                        privacy,
                        birth_seq,
                        last_seq: entry.seq,
                        signer: entry.signer.clone(),
                        timestamp: entry.timestamp.clone(),
                    },
                );
            }
            Op::Revoke => {
                if let Some(id) = revoke_target(entry) {
                    self.active.remove(id);
                    self.revoked.insert(id.to_string());
                }
            }
            Op::Quarantine => {
                if let Some(seq) = entry.target_seq {
                    self.quarantined_seqs.insert(seq);
                    self.active.retain(|_, rec| rec.last_seq != seq && rec.birth_seq != seq);
                }
                if let Some(id) = entry.target_entry_id.clone().or(entry.entry_id.clone()) {
                    self.quarantined_ids.insert(id.clone());
                    self.active.remove(&id);
                }
            }
        }
        self.drop_quarantined();
    }

    fn is_quarantined_id(&self, id: &str) -> bool {
        self.quarantined_ids.contains(id)
    }

    fn drop_quarantined(&mut self) {
        let qseq = self.quarantined_seqs.clone();
        let qid = self.quarantined_ids.clone();
        self.active.retain(|id, rec| {
            !qid.contains(id) && !qseq.contains(&rec.birth_seq) && !qseq.contains(&rec.last_seq)
        });
    }

    pub fn is_active(&self, entry_id: &str) -> bool {
        self.active.contains_key(entry_id)
    }
}
