//! fsync-persisted monotonic local journal for `qor.witness.v1` receipts.
//!
//! Each appended receipt gets `(host_epoch, epoch_hop_seq)`: within an
//! epoch the hop seq chains `0,1,2,…`; advancing `host_epoch` resets the
//! seq to `0`. The epoch never moves backward and the seq never skips —
//! a violated load or append fails closed with `MonotonicRollback`,
//! matching the spec's bounded rollback check. Every append ends in
//! `fsync` (file data + metadata) so a power loss cannot silently drop a
//! witnessed record; a trailing partial line on load is corruption, not a
//! skip.

use crate::mandate::TAINT_LEVELS;
use crate::{hex_lower, WitnessError};
use qor_verify_core::sha256_32;
use qor_verify_core::{canonicalize, parse_strict, Value};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

/// One journaled hop: the monotonic coordinates plus the receipt digest.
#[derive(Clone, Debug, PartialEq)]
pub struct JournalEntry {
    pub host_epoch: u64,
    pub epoch_hop_seq: u64,
    pub receipt_sha256: String,
}

/// fsync-persisted append-only journal.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    host_epoch: u64,
    epoch_hop_seq: u64,
    entries: u64,
}

fn entry_line(e: &JournalEntry) -> Vec<u8> {
    let v = Value::Object(vec![
        ("epoch_hop_seq".into(), Value::Int(e.epoch_hop_seq as i64)),
        ("host_epoch".into(), Value::String(e.host_epoch.to_string())),
        (
            "receipt_sha256".into(),
            Value::String(e.receipt_sha256.clone()),
        ),
    ]);
    let mut b = canonicalize(&v);
    b.push(b'\n');
    b
}

fn parse_line(line: &[u8]) -> Result<JournalEntry, WitnessError> {
    let v = parse_strict(line).map_err(WitnessError::Kernel)?;
    // Stored lines must be canonical bytes exactly as written.
    if canonicalize(&v) != line {
        return Err(WitnessError::Schema("journal line not canonical"));
    }
    let epoch = v
        .get("host_epoch")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or(WitnessError::Schema("host_epoch"))?;
    let seq = v
        .get("epoch_hop_seq")
        .and_then(Value::as_int)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(WitnessError::Schema("epoch_hop_seq"))?;
    let sha = v
        .get("receipt_sha256")
        .and_then(Value::as_str)
        .ok_or(WitnessError::Schema("receipt_sha256"))?;
    if !crate::is_hex64(sha) {
        return Err(WitnessError::Schema("receipt_sha256 not hex64"));
    }
    Ok(JournalEntry {
        host_epoch: epoch,
        epoch_hop_seq: seq,
        receipt_sha256: sha.to_string(),
    })
}

impl Journal {
    /// Open (or create) a journal at `path`, verifying the stored chain is
    /// monotonic: `host_epoch` nondecreasing, `epoch_hop_seq` strictly +1
    /// within an epoch, `0` on epoch advance.
    pub fn open(path: impl AsRef<Path>, host_epoch: u64) -> Result<Self, WitnessError> {
        let path = path.as_ref().to_path_buf();
        let mut j = Journal {
            path,
            host_epoch: 0,
            epoch_hop_seq: 0,
            entries: 0,
        };
        if j.path.exists() {
            let f = File::open(&j.path)?;
            let reader = BufReader::new(f);
            let mut last: Option<JournalEntry> = None;
            for line in reader.split(b'\n') {
                let line = line?;
                if line.is_empty() {
                    continue;
                }
                let e = parse_line(&line)?;
                match &last {
                    Some(l) => {
                        let ok = (e.host_epoch == l.host_epoch
                            && e.epoch_hop_seq == l.epoch_hop_seq + 1)
                            || (e.host_epoch == l.host_epoch + 1
                                && e.epoch_hop_seq == 0);
                        if !ok {
                            return Err(WitnessError::MonotonicRollback);
                        }
                    }
                    None => {
                        if e.epoch_hop_seq != 0 {
                            return Err(WitnessError::MonotonicRollback);
                        }
                    }
                }
                last = Some(e);
            }
            if let Some(l) = last {
                j.host_epoch = l.host_epoch;
                j.epoch_hop_seq = l.epoch_hop_seq;
            } else {
                j.host_epoch = host_epoch;
                j.epoch_hop_seq = u64::MAX; // first append lands on seq 0
            }
        } else {
            j.host_epoch = host_epoch;
            j.epoch_hop_seq = u64::MAX;
        }
        Ok(j)
    }

    /// Advance `host_epoch` (TPM NV increment boundary). The next appended
    /// hop restarts at `epoch_hop_seq = 0`; epochs never move backward.
    pub fn set_epoch(&mut self, host_epoch: u64) -> Result<(), WitnessError> {
        if host_epoch <= self.host_epoch {
            return Err(WitnessError::MonotonicRollback);
        }
        self.host_epoch = host_epoch;
        self.epoch_hop_seq = u64::MAX;
        Ok(())
    }

    /// Append a receipt digest, persisting with `fsync` before returning
    /// the assigned `(host_epoch, epoch_hop_seq)`.
    pub fn append(&mut self, receipt_sha256: &str) -> Result<JournalEntry, WitnessError> {
        if !crate::is_hex64(receipt_sha256) {
            return Err(WitnessError::Schema("receipt_sha256 not hex64"));
        }
        let e = JournalEntry {
            host_epoch: self.host_epoch,
            epoch_hop_seq: self.epoch_hop_seq.wrapping_add(1),
            receipt_sha256: receipt_sha256.to_string(),
        };
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        f.write_all(&entry_line(&e))?;
        f.sync_all()?;
        // Miri supports syncing files but not directory descriptors.
        #[cfg(all(unix, not(miri)))]
        if let Some(dir) = self.path.parent() {
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
            }
        }
        self.epoch_hop_seq = e.epoch_hop_seq;
        self.entries += 1;
        Ok(e)
    }

    /// Appends a domain-separated taint-to-products binding digest to the
    /// monotonic fsync journal, locking `(receipt_sha256, products_root, max_taint_tier)`.
    pub fn append_taint_binding(
        &mut self,
        receipt_sha256: &str,
        products_root: &str,
        max_taint_tier: &str,
    ) -> Result<JournalEntry, WitnessError> {
        if !crate::is_hex64(receipt_sha256) {
            return Err(WitnessError::Schema("receipt_sha256 not hex64"));
        }
        if !crate::is_hex64(products_root) {
            return Err(WitnessError::Schema("products_root not hex64"));
        }
        if !TAINT_LEVELS.contains(&max_taint_tier) {
            return Err(WitnessError::Schema("unknown taint_tier"));
        }
        let mut preimage = Vec::with_capacity(
            32 + receipt_sha256.len() + products_root.len() + max_taint_tier.len(),
        );
        preimage.extend_from_slice(b"qor.witness.taint_bind.v1\0");
        preimage.extend_from_slice(receipt_sha256.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(products_root.as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(max_taint_tier.as_bytes());
        let bound_hex = hex_lower(&sha256_32(&preimage));
        self.append(&bound_hex)
    }

    /// Current `(host_epoch, epoch_hop_seq)` — `epoch_hop_seq` is `u64::MAX`
    /// when no hop has been journaled in the current epoch yet.
    pub fn cursor(&self) -> (u64, u64) {
        (self.host_epoch, self.epoch_hop_seq)
    }
}
