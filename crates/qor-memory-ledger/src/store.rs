use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{io, Result};

#[derive(Clone, Debug)]
pub struct LedgerPaths {
    pub root: PathBuf,
    pub log: PathBuf,
    pub head: PathBuf,
    pub meta: PathBuf,
    pub seed: PathBuf,
    pub private: PathBuf,
}

impl LedgerPaths {
    pub fn new(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self {
            log: root.join("ledger.jsonl"),
            head: root.join("head.json"),
            meta: root.join("meta.json"),
            seed: root.join("signer.seed"),
            private: root.join("private"),
            root,
        }
    }
}

pub fn ensure_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|e| io(e.to_string()))
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| io(e.to_string()))?;
        f.write_all(bytes).map_err(|e| io(e.to_string()))?;
        f.sync_all().map_err(|e| io(e.to_string()))?;
    }
    fs::rename(&tmp, path).map_err(|e| io(e.to_string()))?;
    Ok(())
}

pub fn append_line(path: &Path, line: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| io(e.to_string()))?;
    f.write_all(line).map_err(|e| io(e.to_string()))?;
    f.write_all(b"\n").map_err(|e| io(e.to_string()))?;
    f.sync_all().map_err(|e| io(e.to_string()))?;
    Ok(())
}

pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(e.to_string())),
    }
}

#[cfg(unix)]
pub fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io(e.to_string()))?;
    f.write_all(bytes).map_err(|e| io(e.to_string()))?;
    f.sync_all().map_err(|e| io(e.to_string()))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic(path, bytes)
}
