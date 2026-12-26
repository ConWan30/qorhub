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
use crate::mandate::TAINT_LEVELS;
use qor_verify_core::mandate::validate_canonical_rel_path;
use std::collections::{BTreeMap, BTreeSet};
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

/// Dual-pinned commit + canonical workspace tree measurement for
/// Wave W1 `qor.lounge.inbox.v1` outbox envelopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualPinnedTree {
    /// Lowercase hex Git commit SHA (40-hex SHA-1 or 64-hex SHA-256).
    pub head_sha: String,
    /// Pure-Rust canonical RFC 6962 workspace tree root hex.
    pub tree_sha256: String,
    /// Number of regular files measured.
    pub files: u64,
    /// Total regular file bytes measured.
    pub bytes: u64,
}

/// Validates a lowercase hex Git commit object ID (40-hex SHA-1 or 64-hex SHA-256).
pub fn is_valid_commit_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Computes a dual-pinned `(head_sha, tree_sha256)` binding over `root` using
/// the direct-FD `tree_root` hasher (zero `git` or shell subprocesses).
pub fn dual_pin_workspace(head_sha: &str, root: &Path) -> Result<DualPinnedTree, WitnessError> {
    if !is_valid_commit_sha(head_sha) {
        return Err(WitnessError::Schema(
            "head_sha must be 40-hex SHA-1 or 64-hex SHA-256 lowercase",
        ));
    }
    let measured = tree_root(root)?;
    Ok(DualPinnedTree {
        head_sha: head_sha.to_string(),
        tree_sha256: measured.hex(),
        files: measured.files,
        bytes: measured.bytes,
    })
}

/// One kernel-witnessed write bound to its high-water semantic taint tier
/// and RFC 6962 `tree:products` root (Wave W4 dual-plane binding).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessedWriteTaint {
    /// Canonical relative workspace path (forward slashes, no traversal).
    pub path: String,
    /// Lowercase 64-hex SHA-256 of the file's content bytes.
    pub blob_sha256: String,
    /// High-water CaMeL taint tier from `TAINT_LEVELS`.
    pub taint_tier: String,
    /// Lowercase 64-hex RFC 6962 `tree:products` root covering the write set.
    pub products_root: String,
}

impl WitnessedWriteTaint {
    /// Fail-closed validation of path, digests, and taint tier.
    pub fn validate(&self) -> Result<(), WitnessError> {
        if validate_canonical_rel_path(&self.path).is_err() {
            return Err(WitnessError::Schema("invalid witnessed write path"));
        }
        if !crate::is_hex64(&self.blob_sha256) {
            return Err(WitnessError::Schema("blob_sha256 must be 64-hex lowercase"));
        }
        if !TAINT_LEVELS.contains(&self.taint_tier.as_str()) {
            return Err(WitnessError::Schema("unknown taint_tier"));
        }
        if !crate::is_hex64(&self.products_root) {
            return Err(WitnessError::Schema("products_root must be 64-hex lowercase"));
        }
        Ok(())
    }
}

/// Content-addressed workspace snapshot mapping canonical relative paths to
/// lowercase 64-hex SHA-256 blob digests, paired with the workspace `tree_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSnapshot {
    pub tree_root: TreeRoot,
    pub blobs: BTreeMap<String, String>,
}

fn walk_snapshot(
    dir: &Path,
    root: &Path,
    entries: &mut Vec<(Vec<u8>, [u8; 32])>,
    blobs: &mut BTreeMap<String, String>,
    files: &mut u64,
    bytes: &mut u64,
) -> Result<(), WitnessError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let md = entry.metadata()?;
        if md.file_type().is_symlink() || (!md.file_type().is_file() && !md.file_type().is_dir()) {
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
            walk_snapshot(&path, root, entries, blobs, files, bytes)?;
        } else {
            let rel = rel_bytes(root, &path)?;
            let rel_str = std::str::from_utf8(&rel)
                .map_err(|_| WitnessError::Schema("non-UTF8 relative path"))?
                .to_string();
            let (digest, n) = file_digest(&path)?;
            *bytes += n;
            let leaf = leaf_digest(&rel, 0, &digest);
            entries.push((rel, leaf));
            blobs.insert(rel_str, hex_lower(&digest));
        }
    }
    Ok(())
}

/// Captures a direct-FD workspace snapshot (tree root + per-file blob digests)
/// for pre/post `tree_root` diffing on Windows and cross-platform audit.
pub fn snapshot_workspace(root: &Path) -> Result<WorkspaceSnapshot, WitnessError> {
    let md = fs::symlink_metadata(root)?;
    if !md.is_dir() || md.file_type().is_symlink() {
        return Err(WitnessError::SymlinkEscape);
    }
    let mut entries = Vec::new();
    let mut blobs = BTreeMap::new();
    let mut files = 0u64;
    let mut bytes = 0u64;
    walk_snapshot(root, root, &mut entries, &mut blobs, &mut files, &mut bytes)?;
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let digests: Vec<[u8; 32]> = entries.iter().map(|(_, d)| *d).collect();
    Ok(WorkspaceSnapshot {
        tree_root: TreeRoot {
            root: merkle_root(&digests)?,
            files,
            bytes,
        },
        blobs,
    })
}

/// Returns sorted `(path, blob_sha256)` entries created or modified between
/// `pre` and `post` workspace snapshots.
pub fn diff_snapshots(
    pre: &WorkspaceSnapshot,
    post: &WorkspaceSnapshot,
) -> Vec<(String, String)> {
    let mut modified = Vec::new();
    for (path, post_hash) in &post.blobs {
        if pre.blobs.get(path) != Some(post_hash) {
            modified.push((path.clone(), post_hash.clone()));
        }
    }
    modified
}

/// Binds a set of kernel-witnessed written files inside `root` to
/// `high_water_taint` and their RFC 6962 `tree:products` root.
///
/// Deduplicates and sorts paths canonically, refuses symlinks or paths
/// escaping `root`, and fails closed on unknown taint tiers.
pub fn bind_witnessed_writes(
    root: &Path,
    written_paths: &[PathBuf],
    high_water_taint: &str,
) -> Result<(String, Vec<WitnessedWriteTaint>), WitnessError> {
    if !TAINT_LEVELS.contains(&high_water_taint) {
        return Err(WitnessError::Schema("unknown taint_tier"));
    }
    let mut by_rel: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut seen_rel: BTreeSet<String> = BTreeSet::new();
    for p in written_paths {
        let rel = rel_bytes(root, p)?;
        let rel_str = std::str::from_utf8(&rel)
            .map_err(|_| WitnessError::Schema("non-UTF8 relative path"))?
            .to_string();
        if validate_canonical_rel_path(&rel_str).is_err() {
            return Err(WitnessError::Schema("invalid witnessed write path"));
        }
        let md = fs::symlink_metadata(p)?;
        if md.file_type().is_symlink() || !md.file_type().is_file() {
            return Err(WitnessError::SymlinkEscape);
        }
        if seen_rel.insert(rel_str.clone()) {
            by_rel.insert(rel_str, p.clone());
        }
    }
    let ordered_paths: Vec<PathBuf> = by_rel.values().cloned().collect();
    let prod_root_hex = hex_lower(&products_root(root, &ordered_paths)?);
    let mut records = Vec::with_capacity(by_rel.len());
    for (rel_str, full_path) in &by_rel {
        let (digest, _) = file_digest(full_path)?;
        let rec = WitnessedWriteTaint {
            path: rel_str.clone(),
            blob_sha256: hex_lower(&digest),
            taint_tier: high_water_taint.to_string(),
            products_root: prod_root_hex.clone(),
        };
        rec.validate()?;
        records.push(rec);
    }
    Ok((prod_root_hex, records))
}

/// Binds all files created or modified between `pre` and `post` snapshots
/// inside `root` to `high_water_taint` and their RFC 6962 `tree:products` root.
pub fn bind_pre_post_diff(
    root: &Path,
    pre: &WorkspaceSnapshot,
    post: &WorkspaceSnapshot,
    high_water_taint: &str,
) -> Result<(String, Vec<WitnessedWriteTaint>), WitnessError> {
    let changed = diff_snapshots(pre, post);
    let paths: Vec<PathBuf> = changed.iter().map(|(rel, _)| root.join(rel)).collect();
    bind_witnessed_writes(root, &paths, high_water_taint)
}
