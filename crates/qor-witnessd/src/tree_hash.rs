//! Pure-Rust direct-FD content-addressed Merkle workspace hasher.
//!
//! Computes `tree:pre`, `tree:post`, and RFC 6962 `tree:products` roots by
//! reading directories and files through OS handles only — strictly zero
//! `git` or shell subprocesses inside agent-writable directories. That
//! makes the measurement immune to `.git/hooks`, `PATH`, and `LD_PRELOAD`
//! hijacking. Symlinks are refused outright (`WitnessError::SymlinkEscape`)
//! so a planted link can never smuggle host content into the digest.

use crate::{hex_lower, WitnessError};
use qor_verify_core::{merkle_root, sha256_32};
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};

/// Bounded work: refuse to measure adversarially huge trees.
pub const MAX_ENTRIES: u64 = 1_000_000;
/// Per-file content bound (kernel `sha256_32` is one-shot).
pub const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
const READ_CHUNK: usize = 64 * 1024;
const LEAF_DOMAIN: &[u8] = b"QOR-TREE-V1\0";

/// Result of hashing a workspace directory tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeRoot {
    /// RFC 6962 Merkle root over per-entry leaf digests.
    pub root: [u8; 32],
    /// Number of regular files measured.
    pub files: u64,
    /// Total content bytes measured.
    pub bytes: u64,
}

impl TreeRoot {
    /// Lowercase hex form of `root` for receipt fields.
    pub fn hex(&self) -> String {
        hex_lower(&self.root)
    }
}

/// Hash one file's content streaming through a direct file descriptor.
fn file_digest(path: &Path) -> Result<([u8; 32], u64), WitnessError> {
    let f = File::open(path)?;
    let mut r = BufReader::with_capacity(READ_CHUNK, f);
    let mut buf = vec![0u8; READ_CHUNK];
    let mut chunks: Vec<u8> = Vec::new();
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_FILE_BYTES {
            return Err(WitnessError::Schema("file byte bound exceeded"));
        }
        chunks.extend_from_slice(&buf[..n]);
    }
    Ok((sha256_32(&chunks), total))
}

/// Leaf digest for one measured entry: binds path, kind, and content hash.
fn leaf_digest(rel: &[u8], kind: u8, content: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(LEAF_DOMAIN.len() + 8 + rel.len() + 1 + 32);
    buf.extend_from_slice(LEAF_DOMAIN);
    buf.extend_from_slice(&(rel.len() as u64).to_le_bytes());
    buf.extend_from_slice(rel);
    buf.push(kind);
    buf.extend_from_slice(content);
    sha256_32(&buf)
}

/// Forward-slash relative path bytes (portable across Unix/Windows).
fn rel_bytes(root: &Path, p: &Path) -> Result<Vec<u8>, WitnessError> {
    let rel = p.strip_prefix(root).map_err(|_| WitnessError::SymlinkEscape)?;
    let mut out = Vec::new();
    for (i, c) in rel.components().enumerate() {
        let s = match c {
            Component::Normal(s) => s.to_str().ok_or(WitnessError::Schema("non-UTF8 path"))?,
            _ => return Err(WitnessError::Schema("unsafe path component")),
        };
        if i != 0 {
            out.push(b'/');
        }
        out.extend_from_slice(s.as_bytes());
    }
    if out.is_empty() {
        return Err(WitnessError::Schema("empty relative path"));
    }
    Ok(out)
}

fn walk(dir: &Path, root: &Path, entries: &mut Vec<(Vec<u8>, [u8; 32])>, files: &mut u64, bytes: &mut u64) -> Result<(), WitnessError> {
    // `read_dir` opens the directory through an OS handle — no subprocess.
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // `DirEntry::metadata` never follows links: symlinks, junctions,
        // and other reparse points are refused before any content is read.
        let md = entry.metadata()?;
        if md.file_type().is_symlink() || !md.file_type().is_file() && !md.file_type().is_dir() {
            return Err(WitnessError::SymlinkEscape);
        }
        if md.file_type().is_file() {
            *files += 1;
        }
        if *files > MAX_ENTRIES {
            return Err(WitnessError::Schema("entry bound exceeded"));
        }
        let path = entry.path();
        if md.file_type().is_dir() {
            walk(&path, root, entries, files, bytes)?;
        } else {
            let rel = rel_bytes(root, &path)?;
            let (digest, n) = file_digest(&path)?;
            *bytes += n;
            let leaf = leaf_digest(&rel, 0, &digest);
            entries.push((rel, leaf));
        }
    }
    Ok(())
}

/// Content-addressed Merkle root of a workspace directory (`tree:pre` /
/// `tree:post`). Any symlink or non-regular entry aborts the measurement.
pub fn tree_root(root: &Path) -> Result<TreeRoot, WitnessError> {
    let md = fs::symlink_metadata(root)?;
    if !md.is_dir() || md.file_type().is_symlink() {
        return Err(WitnessError::SymlinkEscape);
    }
    let mut entries = Vec::new();
    let mut files = 0u64;
    let mut bytes = 0u64;
    walk(root, root, &mut entries, &mut files, &mut bytes)?;
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let digests: Vec<[u8; 32]> = entries.iter().map(|(_, d)| *d).collect();
    Ok(TreeRoot {
        root: merkle_root(&digests)?,
        files,
        bytes,
    })
}

/// RFC 6962 `tree:products` root over explicitly named output files.
/// Each file must live under `root` (no escape via `..` or symlink).
pub fn products_root(root: &Path, product_paths: &[PathBuf]) -> Result<[u8; 32], WitnessError> {
    if product_paths.len() as u64 > MAX_ENTRIES {
        return Err(WitnessError::Schema("product bound exceeded"));
    }
    let mut digests = Vec::with_capacity(product_paths.len());
    for p in product_paths {
        let rel = rel_bytes(root, p)?;
        let md = fs::symlink_metadata(p)?;
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(WitnessError::SymlinkEscape);
        }
        let (content, _) = file_digest(p)?;
        digests.push(leaf_digest(&rel, 1, &content));
    }
    Ok(merkle_root(&digests)?)
}
