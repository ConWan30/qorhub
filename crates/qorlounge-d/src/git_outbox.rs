//! Hardened zero-checkout Git outbox transport (`qor/outbox/<seat>`),
//! webhook wake handler, and `git ls-remote` local-CLI fallback for Wave W1 (`T-0296`).
//!
//! Security invariants:
//! - Every `git` subprocess is constructed exclusively via `hardened_git_command`,
//!   which enforces `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null` (or `NUL`),
//!   `-c core.hooksPath=/dev/null`, `-c core.fsmonitor=false`,
//!   `-c core.symlinks=false`, `-c submodule.recurse=false`,
//!   `-c protocol.ext.allow=never`, and disabled clean/smudge/process filters.
//! - Zero working-tree checkout: reads operate strictly against a bare object
//!   database via `ls-remote`, `fetch --no-tags --no-recurse-submodules`,
//!   `ls-tree -z --full-tree -r`, and `cat-file`.
//! - Symlinks (`120000`) and submodules/gitlinks (`160000`) at any depth inside
//!   outbox trees are rejected fail-closed before reading any blob.
//! - Webhook wake ALWAYS requires a non-empty HMAC-SHA256 secret and valid
//!   `X-Hub-Signature-256` header, and scopes signature verification strictly
//!   to the target seat's pinned keymap in `keys_by_seat`.
//! - `open_bare` reloads persisted `refs/remotes/outbox/*` tips so offline
//!   force-pushes across daemon restarts trigger rollback detection with BOTH
//!   conflicting signed envelopes preserved under `VerdictCode::FailRollbackDetected`.

use qor_lounge_a2a::outbox::{
    outbox_ref, parse_outbox_ref, validate_seat, verify_outbox_envelope, IngestOutcome,
    OutboxError, OutboxIngestLog, OutboxVerifyCoreHooks, VerifiedOutboxEnvelope,
    MAX_ENVELOPE_BYTES, OUTBOX_REF_PREFIX,
};
use qor_lounge_a2a::PinnedKey;
use qor_verify_core::sha256_32;
use qor_verify_core::verdict_v2::VerdictCode;
use qor_witnessd::tree_hash::is_valid_commit_sha;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroize;

/// Filename of the canonical `qor.dsse.v2` envelope stored in each outbox commit tree.
pub const ENVELOPE_FILENAME: &str = "envelope.dsse.json";

const REMOTE_OUTBOX_REF_PREFIX: &str = "refs/remotes/outbox/";

/// Hardened leading Git configuration flags applied to every subprocess.
pub const HARDENED_GIT_CONFIG_ARGS: &[&str] = &[
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.symlinks=false",
    "-c",
    "protocol.ext.allow=never",
    "-c",
    "submodule.recurse=false",
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.clean=",
    "-c",
    "filter.lfs.process=",
];

/// Fail-closed transport errors for zero-checkout Git outbox operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitOutboxError {
    /// Underlying `qor-lounge-a2a::outbox` validation, signature, or equivocation error.
    Outbox(OutboxError),
    /// Git subprocess exited non-zero or failed to spawn.
    GitCommandFailed { op: &'static str, detail: String },
    /// Remote URL/path failed safety validation (e.g. option injection or `ext::`).
    UnsafeRemote(String),
    /// Commit or tree object contains a disallowed entry (symlink, submodule, unsafe path).
    UnsafeTreeEntry(String),
    /// Expected `envelope.dsse.json` blob is missing from the outbox commit tree.
    MissingEnvelopeBlob(String),
    /// Blob exceeds `MAX_ENVELOPE_BYTES`.
    BlobTooLarge { actual: usize, max: usize },
    /// Webhook payload JSON or fields are invalid.
    WebhookInvalid(String),
    /// Webhook secret is empty (fail-closed: empty HMAC secrets are forbidden).
    InvalidWebhookSecret,
    /// Webhook HMAC-SHA256 signature header is missing, malformed, or does not match.
    WebhookSignatureMismatch,
    /// Target seat has no pinned keymap registered in `keys_by_seat`.
    UnknownSeatKeys(String),
    /// Local bare cache directory is not initialized or cannot be accessed.
    CacheIo(String),
}

impl fmt::Display for GitOutboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Outbox(e) => write!(f, "{e}"),
            Self::GitCommandFailed { op, detail } => write!(f, "git {op} failed: {detail}"),
            Self::UnsafeRemote(r) => write!(f, "unsafe git remote: {r}"),
            Self::UnsafeTreeEntry(m) => write!(f, "unsafe git tree entry: {m}"),
            Self::MissingEnvelopeBlob(c) => {
                write!(f, "missing {ENVELOPE_FILENAME} in commit {c}")
            }
            Self::BlobTooLarge { actual, max } => {
                write!(f, "git blob size {actual} exceeds limit {max}")
            }
            Self::WebhookInvalid(m) => write!(f, "invalid webhook payload: {m}"),
            Self::InvalidWebhookSecret => {
                write!(f, "webhook HMAC secret must be non-empty")
            }
            Self::WebhookSignatureMismatch => write!(f, "webhook HMAC-SHA256 signature mismatch"),
            Self::UnknownSeatKeys(seat) => {
                write!(f, "no pinned keymap registered for seat: {seat}")
            }
            Self::CacheIo(m) => write!(f, "outbox bare cache io error: {m}"),
        }
    }
}

impl std::error::Error for GitOutboxError {}

impl From<OutboxError> for GitOutboxError {
    fn from(e: OutboxError) -> Self {
        Self::Outbox(e)
    }
}

/// Grouped inputs for `GitOutboxTransport::publish_envelope` (keeps arity bounded).
#[derive(Debug, Clone, Copy)]
pub struct PublishEnvelopeParams<'a> {
    pub seat: &'a str,
    pub raw_envelope: &'a [u8],
    pub sibling_blobs: &'a [(&'a str, &'a [u8])],
    pub author_name: &'a str,
    pub author_email: &'a str,
}

/// Grouped inputs for `handle_webhook_push` and `OutboxMcpBridge::wake_from_webhook`.
///
/// Requires non-empty `webhook_secret`, non-optional `signature_header`, and
/// per-seat `keys_by_seat` to enforce fail-closed HMAC auth and prevent
/// cross-seat signer impersonation.
#[derive(Debug, Clone, Copy)]
pub struct WebhookPushRequest<'a> {
    pub remote: &'a str,
    pub body: &'a [u8],
    pub webhook_secret: &'a [u8],
    pub signature_header: &'a str,
    pub keys_by_seat: &'a BTreeMap<String, BTreeMap<String, PinnedKey>>,
    pub sender_kel_events: &'a [&'a [u8]],
}

/// Validates a remote URL or local path before passing it after `--` to Git.
/// Rejects leading `-` (option injection), NUL/control characters, and `ext::` helpers.
pub fn validate_remote(remote: &str) -> Result<(), GitOutboxError> {
    if remote.is_empty()
        || remote.starts_with('-')
        || remote.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(GitOutboxError::UnsafeRemote(remote.to_string()));
    }
    let lower = remote.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.starts_with("fd::") {
        return Err(GitOutboxError::UnsafeRemote(remote.to_string()));
    }
    Ok(())
}

/// Constructs a hardened `git` `Command` with isolated environment and
/// zero-hook, zero-fsmonitor, zero-submodule configuration.
pub fn hardened_git_command(git_dir: Option<&Path>) -> Command {
    let mut cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    #[cfg(unix)]
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    #[cfg(windows)]
    cmd.env("GIT_CONFIG_GLOBAL", "NUL");
    cmd.env("GIT_TERMINAL_PROMPT", "0");

    if let Some(dir) = git_dir {
        cmd.arg("--git-dir").arg(dir);
    }
    cmd.args(HARDENED_GIT_CONFIG_ARGS);
    cmd
}

fn run_git(
    git_dir: Option<&Path>,
    args: &[&str],
    op: &'static str,
) -> Result<Vec<u8>, GitOutboxError> {
    let out = hardened_git_command(git_dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| GitOutboxError::GitCommandFailed {
            op,
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(GitOutboxError::GitCommandFailed {
            op,
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(out.stdout)
}

fn run_git_with_stdin(
    git_dir: Option<&Path>,
    args: &[&str],
    stdin_bytes: &[u8],
    op: &'static str,
) -> Result<Vec<u8>, GitOutboxError> {
    let mut child = hardened_git_command(git_dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| GitOutboxError::GitCommandFailed {
            op,
            detail: e.to_string(),
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .map_err(|e| GitOutboxError::GitCommandFailed {
                op,
                detail: e.to_string(),
            })?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| GitOutboxError::GitCommandFailed {
            op,
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        return Err(GitOutboxError::GitCommandFailed {
            op,
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(out.stdout)
}

/// Hardened zero-checkout Git outbox transport backed by a bare object cache.
#[derive(Debug, Clone)]
pub struct GitOutboxTransport {
    bare_dir: PathBuf,
    observed_tips: BTreeMap<String, String>,
}

impl GitOutboxTransport {
    /// Initializes (if needed) a bare object-only Git cache at `bare_dir` and
    /// reloads any persisted `refs/remotes/outbox/*` tips so offline
    /// force-pushes across restarts still trigger rollback detection.
    /// Never creates a working tree.
    pub fn open_bare(bare_dir: PathBuf) -> Result<Self, GitOutboxError> {
        if !bare_dir.join("HEAD").is_file() {
            std::fs::create_dir_all(&bare_dir)
                .map_err(|e| GitOutboxError::CacheIo(e.to_string()))?;
            let dir_str = bare_dir
                .to_str()
                .ok_or_else(|| GitOutboxError::CacheIo("non-UTF8 bare_dir path".into()))?;
            run_git(None, &["init", "--bare", "--quiet", "--", dir_str], "init-bare")?;
        }
        let observed_tips = Self::load_persisted_tips(&bare_dir)?;
        Ok(Self {
            bare_dir,
            observed_tips,
        })
    }

    fn load_persisted_tips(bare_dir: &Path) -> Result<BTreeMap<String, String>, GitOutboxError> {
        let stdout = run_git(
            Some(bare_dir),
            &[
                "for-each-ref",
                "--format=%(objectname)	%(refname)",
                REMOTE_OUTBOX_REF_PREFIX,
            ],
            "for-each-ref",
        )?;
        let text = std::str::from_utf8(&stdout).map_err(|_| GitOutboxError::GitCommandFailed {
            op: "for-each-ref",
            detail: "non-UTF8 for-each-ref output".into(),
        })?;
        let mut tips = BTreeMap::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (oid, ref_name) = trimmed
                .split_once('\t')
                .ok_or_else(|| GitOutboxError::GitCommandFailed {
                    op: "for-each-ref",
                    detail: format!("malformed for-each-ref line: {trimmed}"),
                })?;
            if !is_valid_commit_sha(oid) {
                return Err(GitOutboxError::GitCommandFailed {
                    op: "for-each-ref",
                    detail: format!("invalid persisted commit oid: {oid}"),
                });
            }
            if let Some(seat) = ref_name.strip_prefix(REMOTE_OUTBOX_REF_PREFIX) {
                validate_seat(seat)?;
                tips.insert(seat.to_string(), oid.to_string());
            }
        }
        Ok(tips)
    }

    pub fn bare_dir(&self) -> &Path {
        &self.bare_dir
    }

    pub fn observed_tip(&self, seat: &str) -> Option<&str> {
        self.observed_tips.get(seat).map(|s| s.as_str())
    }

    /// Runs hardened `git ls-remote --heads -- <remote> refs/heads/qor/outbox/*`
    /// and returns a deterministic map of `seat -> commit_oid`.
    pub fn ls_remote_outbox_refs(remote: &str) -> Result<BTreeMap<String, String>, GitOutboxError> {
        validate_remote(remote)?;
        let pattern = format!("{OUTBOX_REF_PREFIX}*");
        let stdout = run_git(
            None,
            &["ls-remote", "--heads", "--", remote, &pattern],
            "ls-remote",
        )?;
        let text = std::str::from_utf8(&stdout).map_err(|_| GitOutboxError::GitCommandFailed {
            op: "ls-remote",
            detail: "non-UTF8 ls-remote output".into(),
        })?;
        let mut refs = BTreeMap::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (oid, ref_name) = trimmed
                .split_once('\t')
                .ok_or_else(|| GitOutboxError::GitCommandFailed {
                    op: "ls-remote",
                    detail: format!("malformed ls-remote line: {trimmed}"),
                })?;
            if !is_valid_commit_sha(oid) {
                return Err(GitOutboxError::GitCommandFailed {
                    op: "ls-remote",
                    detail: format!("invalid commit oid: {oid}"),
                });
            }
            let seat = parse_outbox_ref(ref_name)?;
            refs.insert(seat.to_string(), oid.to_string());
        }
        Ok(refs)
    }

    /// Publishes a signed envelope (and optional sibling blobs) onto the
    /// per-sender append-only orphan branch `refs/heads/qor/outbox/<seat>` inside
    /// `repo_git_dir` using pure Git plumbing (zero working-tree checkout,
    /// atomic Ref-CAS via `git update-ref`).
    pub fn publish_envelope(
        repo_git_dir: &Path,
        params: &PublishEnvelopeParams<'_>,
    ) -> Result<String, GitOutboxError> {
        validate_seat(params.seat)?;
        if params.raw_envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(GitOutboxError::BlobTooLarge {
                actual: params.raw_envelope.len(),
                max: MAX_ENVELOPE_BYTES,
            });
        }
        let full_ref = outbox_ref(params.seat)?;
        let prev_tip = Self::try_resolve_ref(repo_git_dir, &full_ref)?;
        Self::publish_envelope_cas(repo_git_dir, params, prev_tip.as_deref())
    }

    /// Same as `publish_envelope`, but lets the caller pin `expected_prev_tip`
    /// explicitly so concurrent writers observe an atomic Ref-CAS failure.
    pub fn publish_envelope_cas(
        repo_git_dir: &Path,
        params: &PublishEnvelopeParams<'_>,
        expected_prev_tip: Option<&str>,
    ) -> Result<String, GitOutboxError> {
        validate_seat(params.seat)?;
        if params.raw_envelope.len() > MAX_ENVELOPE_BYTES {
            return Err(GitOutboxError::BlobTooLarge {
                actual: params.raw_envelope.len(),
                max: MAX_ENVELOPE_BYTES,
            });
        }
        let full_ref = outbox_ref(params.seat)?;

        let env_oid = String::from_utf8(run_git_with_stdin(
            Some(repo_git_dir),
            &["hash-object", "-w", "--stdin"],
            params.raw_envelope,
            "hash-object",
        )?)
        .map_err(|_| GitOutboxError::GitCommandFailed {
            op: "hash-object",
            detail: "non-UTF8 oid".into(),
        })?
        .trim()
        .to_string();

        let mut tree_entries = String::new();
        tree_entries.push_str(&format!("100644 blob {env_oid}\t{ENVELOPE_FILENAME}\n"));
        for (name, bytes) in params.sibling_blobs {
            if name.is_empty()
                || name.contains('/')
                || *name == "."
                || *name == ".."
                || *name == ENVELOPE_FILENAME
                || !name.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Err(GitOutboxError::UnsafeTreeEntry(format!(
                    "invalid sibling blob filename: {name}"
                )));
            }
            let blob_oid = String::from_utf8(run_git_with_stdin(
                Some(repo_git_dir),
                &["hash-object", "-w", "--stdin"],
                bytes,
                "hash-object",
            )?)
            .map_err(|_| GitOutboxError::GitCommandFailed {
                op: "hash-object",
                detail: "non-UTF8 blob oid".into(),
            })?
            .trim()
            .to_string();
            tree_entries.push_str(&format!("100644 blob {blob_oid}\t{name}\n"));
        }

        let tree_oid = String::from_utf8(run_git_with_stdin(
            Some(repo_git_dir),
            &["mktree"],
            tree_entries.as_bytes(),
            "mktree",
        )?)
        .map_err(|_| GitOutboxError::GitCommandFailed {
            op: "mktree",
            detail: "non-UTF8 tree oid".into(),
        })?
        .trim()
        .to_string();

        let mut commit_cmd = hardened_git_command(Some(repo_git_dir));
        commit_cmd
            .env("GIT_AUTHOR_NAME", params.author_name)
            .env("GIT_AUTHOR_EMAIL", params.author_email)
            .env("GIT_COMMITTER_NAME", params.author_name)
            .env("GIT_COMMITTER_EMAIL", params.author_email)
            .arg("commit-tree")
            .arg(&tree_oid);
        if let Some(parent) = expected_prev_tip {
            commit_cmd.arg("-p").arg(parent);
        }
        commit_cmd
            .arg("-m")
            .arg(format!("qor.lounge.inbox.v1: {}", params.seat));
        let commit_out =
            commit_cmd
                .stdin(Stdio::null())
                .output()
                .map_err(|e| GitOutboxError::GitCommandFailed {
                    op: "commit-tree",
                    detail: e.to_string(),
                })?;
        if !commit_out.status.success() {
            return Err(GitOutboxError::GitCommandFailed {
                op: "commit-tree",
                detail: String::from_utf8_lossy(&commit_out.stderr).trim().to_string(),
            });
        }
        let commit_oid = String::from_utf8_lossy(&commit_out.stdout).trim().to_string();

        // Atomic Ref-CAS update-ref: expects exact previous tip or the 40-zero
        // all-zero OID sentinel for orphan branch creation. Note: the 40-zero
        // sentinel assumes SHA-1 Git object format (a 64-zero sentinel would
        // apply to SHA-256 Git repositories).
        let expected_old =
            expected_prev_tip.unwrap_or("0000000000000000000000000000000000000000");
        run_git(
            Some(repo_git_dir),
            &["update-ref", &full_ref, &commit_oid, expected_old],
            "update-ref",
        )?;
        Ok(commit_oid)
    }

    fn try_resolve_ref(git_dir: &Path, full_ref: &str) -> Result<Option<String>, GitOutboxError> {
        let out = hardened_git_command(Some(git_dir))
            .args(["rev-parse", "--verify", "--quiet", full_ref])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| GitOutboxError::GitCommandFailed {
                op: "rev-parse",
                detail: e.to_string(),
            })?;
        if !out.status.success() {
            return Ok(None);
        }
        let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !is_valid_commit_sha(&oid) {
            return Err(GitOutboxError::GitCommandFailed {
                op: "rev-parse",
                detail: format!("invalid commit oid: {oid}"),
            });
        }
        Ok(Some(oid))
    }

    /// Reads `ENVELOPE_FILENAME` directly from `commit_oid` inside the bare
    /// object database (100% zero working-tree checkout).
    ///
    /// Fails closed if the tree (including any nested subtree) contains any
    /// symlink (`120000`), gitlink / submodule (`160000`), or if the envelope
    /// blob exceeds `MAX_ENVELOPE_BYTES`.
    pub fn read_commit_envelope(&self, commit_oid: &str) -> Result<Vec<u8>, GitOutboxError> {
        if !is_valid_commit_sha(commit_oid) {
            return Err(GitOutboxError::GitCommandFailed {
                op: "ls-tree",
                detail: format!("invalid commit oid: {commit_oid}"),
            });
        }
        let listing = run_git(
            Some(&self.bare_dir),
            &["ls-tree", "-z", "--full-tree", "-r", commit_oid],
            "ls-tree",
        )?;
        let mut envelope_blob_oid: Option<String> = None;
        for record in listing.split(|&b| b == 0) {
            if record.is_empty() {
                continue;
            }
            let text = std::str::from_utf8(record)
                .map_err(|_| GitOutboxError::UnsafeTreeEntry("non-UTF8 tree entry".into()))?;
            let (meta, path) = text
                .split_once('\t')
                .ok_or_else(|| GitOutboxError::UnsafeTreeEntry("malformed ls-tree entry".into()))?;
            let mut parts = meta.split_whitespace();
            let mode = parts.next().unwrap_or("");
            let obj_type = parts.next().unwrap_or("");
            let oid = parts.next().unwrap_or("");

            if mode == "120000" {
                return Err(GitOutboxError::UnsafeTreeEntry(format!(
                    "symlink entry refused: {path}"
                )));
            }
            if mode == "160000" || obj_type == "commit" {
                return Err(GitOutboxError::UnsafeTreeEntry(format!(
                    "submodule/gitlink entry refused: {path}"
                )));
            }
            if (mode != "100644" && mode != "100755") || obj_type != "blob" {
                return Err(GitOutboxError::UnsafeTreeEntry(format!(
                    "unexpected mode/type ({mode} {obj_type}) for {path}"
                )));
            }
            if path.starts_with('/') || path.split('/').any(|s| s.is_empty() || s == "." || s == "..")
            {
                return Err(GitOutboxError::UnsafeTreeEntry(format!(
                    "unsafe path in outbox tree: {path}"
                )));
            }
            if path == ENVELOPE_FILENAME {
                envelope_blob_oid = Some(oid.to_string());
            }
        }

        let blob_oid = envelope_blob_oid
            .ok_or_else(|| GitOutboxError::MissingEnvelopeBlob(commit_oid.to_string()))?;

        let size_out = run_git(
            Some(&self.bare_dir),
            &["cat-file", "-s", &blob_oid],
            "cat-file-size",
        )?;
        let size: usize = String::from_utf8_lossy(&size_out)
            .trim()
            .parse()
            .map_err(|_| GitOutboxError::GitCommandFailed {
                op: "cat-file-size",
                detail: "unparseable blob size".into(),
            })?;
        if size > MAX_ENVELOPE_BYTES {
            return Err(GitOutboxError::BlobTooLarge {
                actual: size,
                max: MAX_ENVELOPE_BYTES,
            });
        }
        run_git(
            Some(&self.bare_dir),
            &["cat-file", "blob", &blob_oid],
            "cat-file-blob",
        )
    }

    fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool, GitOutboxError> {
        let out = hardened_git_command(Some(&self.bare_dir))
            .args(["merge-base", "--is-ancestor", ancestor, descendant])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| GitOutboxError::GitCommandFailed {
                op: "merge-base",
                detail: e.to_string(),
            })?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(GitOutboxError::GitCommandFailed {
                op: "merge-base",
                detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            }),
        }
    }

    fn rev_list_chronological(
        &self,
        prev_tip: Option<&str>,
        new_tip: &str,
    ) -> Result<Vec<String>, GitOutboxError> {
        let range = match prev_tip {
            Some(old) => format!("{old}..{new_tip}"),
            None => new_tip.to_string(),
        };
        let stdout = run_git(
            Some(&self.bare_dir),
            &["rev-list", "--reverse", "--first-parent", &range],
            "rev-list",
        )?;
        let mut commits = Vec::new();
        for line in String::from_utf8_lossy(&stdout).lines() {
            let oid = line.trim();
            if !oid.is_empty() {
                if !is_valid_commit_sha(oid) {
                    return Err(GitOutboxError::GitCommandFailed {
                        op: "rev-list",
                        detail: format!("invalid commit oid: {oid}"),
                    });
                }
                commits.push(oid.to_string());
            }
        }
        Ok(commits)
    }

    /// Zero-checkout fetch + verification + ingest for one sender seat.
    ///
    /// If the remote ref was force-pushed (previous tip is NOT an ancestor of
    /// the new tip), reads BOTH conflicting signed envelopes from the bare
    /// object database and records dual-envelope conflict evidence in `log`
    /// under `VerdictCode::FailRollbackDetected`.
    pub fn fetch_and_ingest_seat<H: OutboxVerifyCoreHooks>(
        &mut self,
        remote: &str,
        seat: &str,
        seat_keys: &BTreeMap<String, PinnedKey>,
        sender_kel_events: &[&[u8]],
        log: &mut OutboxIngestLog<H>,
    ) -> Result<Vec<IngestOutcome>, GitOutboxError> {
        validate_remote(remote)?;
        validate_seat(seat)?;
        let remote_ref = outbox_ref(seat)?;
        let local_ref = format!("{REMOTE_OUTBOX_REF_PREFIX}{seat}");
        let refspec = format!("+{remote_ref}:{local_ref}");

        let prev_tip = self.observed_tips.get(seat).cloned();
        if let Some(ref old_oid) = prev_tip {
            let pin_ref = format!("refs/outbox-pinned/{seat}/{old_oid}");
            let _ = run_git(
                Some(&self.bare_dir),
                &["update-ref", &pin_ref, old_oid],
                "pin-prev-tip",
            );
        }

        run_git(
            Some(&self.bare_dir),
            &[
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--quiet",
                "--",
                remote,
                &refspec,
            ],
            "fetch",
        )?;

        let new_tip = Self::try_resolve_ref(&self.bare_dir, &local_ref)?.ok_or_else(|| {
            GitOutboxError::GitCommandFailed {
                op: "rev-parse",
                detail: format!("fetched ref {local_ref} missing"),
            }
        })?;

        if let Some(ref old_oid) = prev_tip {
            if old_oid == &new_tip {
                return Ok(Vec::new());
            }
            if !self.is_ancestor(old_oid, &new_tip)? {
                let first_raw = self.read_commit_envelope(old_oid)?;
                let second_raw = self.read_commit_envelope(&new_tip)?;
                let first_env: VerifiedOutboxEnvelope =
                    verify_outbox_envelope(&first_raw, seat_keys, Some(seat))?;
                let second_env: VerifiedOutboxEnvelope =
                    verify_outbox_envelope(&second_raw, seat_keys, Some(seat))?;
                let err = log.record_split_view_conflict(
                    first_env,
                    second_env,
                    VerdictCode::FailRollbackDetected,
                    format!(
                        "non-fast-forward force-push on refs/heads/qor/outbox/{seat}: {old_oid} -> {new_tip}"
                    ),
                );
                return Err(GitOutboxError::Outbox(err));
            }
        }

        let commits = self.rev_list_chronological(prev_tip.as_deref(), &new_tip)?;
        let mut outcomes = Vec::with_capacity(commits.len());
        for commit_oid in commits {
            let raw = self.read_commit_envelope(&commit_oid)?;
            let verified = verify_outbox_envelope(&raw, seat_keys, Some(seat))?;
            let outcome = log.ingest(verified, sender_kel_events)?;
            self.observed_tips.insert(seat.to_string(), commit_oid);
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }
}

/// Minimal GitHub push webhook event structure for `refs/heads/qor/outbox/<seat>`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct WebhookPushEvent {
    #[serde(rename = "ref")]
    pub git_ref: String,
    pub before: String,
    pub after: String,
    #[serde(default)]
    pub forced: bool,
}

/// Constant-time RFC 2104 HMAC-SHA256 verification for GitHub `X-Hub-Signature-256`.
///
/// Fails closed if `secret` is empty (`InvalidWebhookSecret`) or if
/// `signature_header` is empty, malformed, or mismatched
/// (`WebhookSignatureMismatch`).
pub fn verify_github_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> Result<(), GitOutboxError> {
    if secret.is_empty() {
        return Err(GitOutboxError::InvalidWebhookSecret);
    }
    let expected_hex = signature_header
        .strip_prefix("sha256=")
        .ok_or(GitOutboxError::WebhookSignatureMismatch)?;
    if expected_hex.len() != 64
        || !expected_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(GitOutboxError::WebhookSignatureMismatch);
    }
    let mac = hmac_sha256(secret, payload);
    let computed_hex = hex_lower_32(&mac);
    let mut diff = 0u8;
    for (a, b) in expected_hex.as_bytes().iter().zip(computed_hex.as_bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(GitOutboxError::WebhookSignatureMismatch);
    }
    Ok(())
}

/// Pure-Rust RFC 2104 HMAC-SHA256 built over `qor_verify_core::sha256_32`.
/// Zeroizes key-derived intermediate buffers before returning.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut h = sha256_32(key);
        k_block[..32].copy_from_slice(&h);
        h.zeroize();
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let mut inner_hash = sha256_32(&inner);
    inner.zeroize();

    let mut outer = Vec::with_capacity(64 + 32);
    for b in &k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    let mac = sha256_32(&outer);

    k_block.zeroize();
    inner_hash.zeroize();
    outer.zeroize();
    mac
}

fn hex_lower_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parses a GitHub push webhook body AFTER mandatory fail-closed HMAC-SHA256
/// verification, and validates that `ref` is `refs/heads/qor/outbox/<seat>`.
pub fn parse_webhook_push(
    body: &[u8],
    webhook_secret: &[u8],
    signature_header: &str,
) -> Result<(WebhookPushEvent, String), GitOutboxError> {
    verify_github_webhook_signature(webhook_secret, body, signature_header)?;
    let event: WebhookPushEvent = serde_json::from_slice(body)
        .map_err(|e| GitOutboxError::WebhookInvalid(e.to_string()))?;
    let seat = parse_outbox_ref(&event.git_ref)?.to_string();
    if !is_valid_commit_sha(&event.after) {
        return Err(GitOutboxError::WebhookInvalid(
            "after commit sha is not valid hex".into(),
        ));
    }
    Ok((event, seat))
}

/// Webhook-first wake handler: verifies mandatory HMAC-SHA256, resolves ONLY
/// the target seat's pinned keymap from `req.keys_by_seat` (preventing
/// cross-seat impersonation), and triggers zero-checkout fetch & ingest.
pub fn handle_webhook_push<H: OutboxVerifyCoreHooks>(
    transport: &mut GitOutboxTransport,
    req: &WebhookPushRequest<'_>,
    log: &mut OutboxIngestLog<H>,
) -> Result<Vec<IngestOutcome>, GitOutboxError> {
    let (_event, seat) = parse_webhook_push(req.body, req.webhook_secret, req.signature_header)?;
    let seat_keys = req
        .keys_by_seat
        .get(&seat)
        .ok_or_else(|| GitOutboxError::UnknownSeatKeys(seat.clone()))?;
    transport.fetch_and_ingest_seat(req.remote, &seat, seat_keys, req.sender_kel_events, log)
}

/// Local-CLI `git ls-remote` fallback poller for NAT-bound seats when webhooks
/// are unavailable or missed.
#[derive(Debug, Default)]
pub struct LsRemotePoller {
    last_advertised: BTreeMap<String, String>,
}

impl LsRemotePoller {
    pub fn new() -> Self {
        Self::default()
    }

    /// Polls `git ls-remote` on `refs/heads/qor/outbox/*` and returns only
    /// `(seat, new_oid)` pairs whose advertised tip changed since the last poll.
    pub fn poll_changed(&mut self, remote: &str) -> Result<Vec<(String, String)>, GitOutboxError> {
        let current = GitOutboxTransport::ls_remote_outbox_refs(remote)?;
        let mut changed = Vec::new();
        for (seat, oid) in current {
            let differs = self
                .last_advertised
                .get(&seat)
                .map(|prev| prev != &oid)
                .unwrap_or(true);
            if differs {
                self.last_advertised.insert(seat.clone(), oid.clone());
                changed.push((seat, oid));
            }
        }
        Ok(changed)
    }

    /// Polls `git ls-remote` and runs zero-checkout fetch & ingest for every
    /// changed seat whose keys are present in `keys_by_seat`.
    pub fn poll_and_ingest<H: OutboxVerifyCoreHooks>(
        &mut self,
        transport: &mut GitOutboxTransport,
        remote: &str,
        keys_by_seat: &BTreeMap<String, BTreeMap<String, PinnedKey>>,
        log: &mut OutboxIngestLog<H>,
    ) -> Result<Vec<IngestOutcome>, GitOutboxError> {
        let changed = self.poll_changed(remote)?;
        let mut all_outcomes = Vec::new();
        for (seat, _oid) in changed {
            if let Some(seat_keys) = keys_by_seat.get(&seat) {
                let outcomes =
                    transport.fetch_and_ingest_seat(remote, &seat, seat_keys, &[], log)?;
                all_outcomes.extend(outcomes);
            }
        }
        Ok(all_outcomes)
    }
}
