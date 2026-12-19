use crate::{
    card::{canonical, decode, valid_head_sha, valid_id, Room, State, MAX},
    Error, Result,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use qor_verify_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::{
    path::{Component, Path},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const ENVELOPE_SCHEMA: &str = "qorlounge.envelope.v0";
const ENVELOPE_DOMAIN: &[u8] = b"qorlounge.envelope.v0\0";

pub const CHECK_RECEIPT_SCHEMA: &str = "qorlounge.envelope_check.v0";
const CHECK_RECEIPT_DOMAIN: &[u8] = b"qorlounge.envelope_check.v0\0";

const DISALLOWED_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "ash",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
];

pub fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_disallowed_shell_command(argv: &[String]) -> bool {
    let Some(program) = argv.first() else {
        return true;
    };
    if program.is_empty() {
        return true;
    }
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    DISALLOWED_SHELLS.contains(&stem)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_64(s: &str) -> Result<[u8; 64]> {
    if s.len() != 128 {
        return Err(Error::EnvelopeBadSig);
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 64];
    for i in 0..64 {
        let hi = from_hex_nibble(bytes[i * 2])?;
        let lo = from_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn from_hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(Error::EnvelopeBadSig),
    }
}

fn valid_key_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignerRole {
    Reviewer,
    Owner,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeFile {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopePayload {
    pub schema: String,
    pub task_id: String,
    pub fence_token: u64,
    pub signer_seat: String,
    pub signer_role: SignerRole,
    pub key_id: String,
    pub files: Vec<EnvelopeFile>,
    pub commands: Vec<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub schema: String,
    pub task_id: String,
    pub fence_token: u64,
    pub signer_seat: String,
    pub signer_role: SignerRole,
    pub key_id: String,
    pub files: Vec<EnvelopeFile>,
    pub commands: Vec<Vec<String>>,
    pub sig: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeCheckReceiptPayload {
    pub schema: String,
    pub task_id: String,
    pub fence_token: u64,
    pub envelope_sha256: String,
    pub head_sha: String,
    pub worktree_path: String,
    pub passed: bool,
    pub check_digest: String,
    pub signer_seat: String,
    pub signer_role: SignerRole,
    pub key_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeCheckReceipt {
    pub schema: String,
    pub task_id: String,
    pub fence_token: u64,
    pub envelope_sha256: String,
    pub head_sha: String,
    pub worktree_path: String,
    pub passed: bool,
    pub check_digest: String,
    pub signer_seat: String,
    pub signer_role: SignerRole,
    pub key_id: String,
    pub sig: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandResult {
    pub exit_code: i32,
    pub output_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeCheckReport {
    pub envelope_sha256: String,
    pub passed: bool,
    pub check_digest: String,
    pub results: Vec<CommandResult>,
}

pub trait EnvelopeRunner {
    fn run(&mut self, worktree: &Path, argv: &[String], timeout: Duration)
        -> Result<CommandResult>;
}

pub struct SubprocessEnvelopeRunner;

impl EnvelopeRunner for SubprocessEnvelopeRunner {
    fn run(
        &mut self,
        worktree: &Path,
        argv: &[String],
        timeout: Duration,
    ) -> Result<CommandResult> {
        let Some((program, args)) = argv.split_first() else {
            return Err(Error::EnvelopeInvalid);
        };
        if program.is_empty() || is_disallowed_shell_command(argv) {
            return Err(Error::EnvelopeInvalid);
        }
        let mut child = Command::new(program)
            .args(args)
            .current_dir(worktree)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Error::Process)?;
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait().map_err(|_| Error::Process)? {
                Some(_) => {
                    let output = child.wait_with_output().map_err(|_| Error::Process)?;
                    let mut combined = output.stdout;
                    combined.extend_from_slice(&output.stderr);
                    return Ok(CommandResult {
                        exit_code: output.status.code().unwrap_or(-1),
                        output_sha256: sha256_hex(&combined),
                    });
                }
                None if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::EnvelopeCheckFailed);
                }
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

pub fn validate_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty()
        || rel.len() > 512
        || rel.starts_with('/')
        || rel.starts_with('\\')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains(':')
    {
        return Err(Error::EnvelopeInvalid);
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(Error::EnvelopeInvalid);
    }
    let mut saw_normal = false;
    for comp in p.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            _ => return Err(Error::EnvelopeInvalid),
        }
    }
    if !saw_normal {
        return Err(Error::EnvelopeInvalid);
    }
    Ok(())
}

impl EnvelopePayload {
    pub fn validate_structure(&self) -> Result<()> {
        if self.schema != ENVELOPE_SCHEMA {
            return Err(Error::EnvelopeInvalid);
        }
        if !valid_id(&self.task_id) || !valid_id(&self.signer_seat) {
            return Err(Error::EnvelopeInvalid);
        }
        if self.fence_token > MAX {
            return Err(Error::Range);
        }
        if !valid_key_id(&self.key_id) {
            return Err(Error::EnvelopeInvalid);
        }
        for f in &self.files {
            validate_rel_path(&f.path)?;
            if !valid_sha256_hex(&f.sha256) {
                return Err(Error::EnvelopeInvalid);
            }
        }
        if self.commands.is_empty() {
            return Err(Error::EnvelopeInvalid);
        }
        for argv in &self.commands {
            if argv.is_empty() || argv[0].is_empty() {
                return Err(Error::EnvelopeInvalid);
            }
            if argv.iter().any(|a| a.contains('\0')) {
                return Err(Error::EnvelopeInvalid);
            }
            if is_disallowed_shell_command(argv) {
                return Err(Error::EnvelopeInvalid);
            }
        }
        Ok(())
    }

    fn signing_message(&self) -> Result<Vec<u8>> {
        self.validate_structure()?;
        Ok([ENVELOPE_DOMAIN, &canonical(self)?].concat())
    }

    pub fn sign(self, key: &SigningKey) -> Result<Envelope> {
        let msg = self.signing_message()?;
        let sig = hex_encode(&key.sign(&msg).to_bytes());
        Ok(Envelope {
            schema: self.schema,
            task_id: self.task_id,
            fence_token: self.fence_token,
            signer_seat: self.signer_seat,
            signer_role: self.signer_role,
            key_id: self.key_id,
            files: self.files,
            commands: self.commands,
            sig,
        })
    }
}

impl Envelope {
    pub fn payload(&self) -> EnvelopePayload {
        EnvelopePayload {
            schema: self.schema.clone(),
            task_id: self.task_id.clone(),
            fence_token: self.fence_token,
            signer_seat: self.signer_seat.clone(),
            signer_role: self.signer_role,
            key_id: self.key_id.clone(),
            files: self.files.clone(),
            commands: self.commands.clone(),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        canonical(self)
    }

    pub fn sha256_hex(&self) -> Result<String> {
        Ok(sha256_hex(&self.canonical_bytes()?))
    }

    pub fn decode_strict(bytes: &[u8]) -> Result<Self> {
        decode(bytes).map_err(|_| Error::EnvelopeInvalid)
    }
}

impl EnvelopeCheckReceiptPayload {
    pub fn validate_structure(&self) -> Result<()> {
        if self.schema != CHECK_RECEIPT_SCHEMA {
            return Err(Error::EnvelopeInvalid);
        }
        if !valid_id(&self.task_id) || !valid_id(&self.signer_seat) {
            return Err(Error::EnvelopeInvalid);
        }
        if self.fence_token > MAX {
            return Err(Error::Range);
        }
        if !valid_sha256_hex(&self.envelope_sha256) || !valid_sha256_hex(&self.check_digest) {
            return Err(Error::EnvelopeInvalid);
        }
        if !valid_head_sha(&self.head_sha) {
            return Err(Error::Head);
        }
        if self.worktree_path.is_empty()
            || self.worktree_path.len() > 4096
            || self.worktree_path.contains('\0')
        {
            return Err(Error::EnvelopeInvalid);
        }
        if !valid_key_id(&self.key_id) {
            return Err(Error::EnvelopeInvalid);
        }
        Ok(())
    }

    fn signing_message(&self) -> Result<Vec<u8>> {
        self.validate_structure()?;
        Ok([CHECK_RECEIPT_DOMAIN, &canonical(self)?].concat())
    }

    pub fn sign(self, key: &SigningKey) -> Result<EnvelopeCheckReceipt> {
        let msg = self.signing_message()?;
        let sig = hex_encode(&key.sign(&msg).to_bytes());
        Ok(EnvelopeCheckReceipt {
            schema: self.schema,
            task_id: self.task_id,
            fence_token: self.fence_token,
            envelope_sha256: self.envelope_sha256,
            head_sha: self.head_sha,
            worktree_path: self.worktree_path,
            passed: self.passed,
            check_digest: self.check_digest,
            signer_seat: self.signer_seat,
            signer_role: self.signer_role,
            key_id: self.key_id,
            sig,
        })
    }
}

impl EnvelopeCheckReceipt {
    pub fn payload(&self) -> EnvelopeCheckReceiptPayload {
        EnvelopeCheckReceiptPayload {
            schema: self.schema.clone(),
            task_id: self.task_id.clone(),
            fence_token: self.fence_token,
            envelope_sha256: self.envelope_sha256.clone(),
            head_sha: self.head_sha.clone(),
            worktree_path: self.worktree_path.clone(),
            passed: self.passed,
            check_digest: self.check_digest.clone(),
            signer_seat: self.signer_seat.clone(),
            signer_role: self.signer_role,
            key_id: self.key_id.clone(),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        canonical(self)
    }

    pub fn decode_strict(bytes: &[u8]) -> Result<Self> {
        decode(bytes).map_err(|_| Error::EnvelopeInvalid)
    }
}

pub fn key_id_for(key: &VerifyingKey) -> String {
    sha256_hex(&key.to_bytes())[..16].to_owned()
}

pub fn hash_worktree_file(worktree: &Path, rel_path: &str) -> Result<EnvelopeFile> {
    use std::io::Read;
    validate_rel_path(rel_path)?;
    let worktree_real = worktree
        .canonicalize()
        .map_err(|_| Error::EnvelopeHashMismatch)?;
    let mut cur = worktree.to_path_buf();
    for comp in Path::new(rel_path).components() {
        cur.push(comp);
        let meta = cur
            .symlink_metadata()
            .map_err(|_| Error::EnvelopeHashMismatch)?;
        if meta.file_type().is_symlink() {
            return Err(Error::EnvelopeHashMismatch);
        }
    }
    let meta = cur
        .symlink_metadata()
        .map_err(|_| Error::EnvelopeHashMismatch)?;
    if !meta.is_file() {
        return Err(Error::EnvelopeHashMismatch);
    }
    let real = cur
        .canonicalize()
        .map_err(|_| Error::EnvelopeHashMismatch)?;
    if !real.starts_with(&worktree_real) {
        return Err(Error::EnvelopeHashMismatch);
    }
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&real)
            .map_err(|_| Error::EnvelopeHashMismatch)?;
        let opened = f.metadata().map_err(|_| Error::EnvelopeHashMismatch)?;
        if !opened.is_file() || opened.ino() != meta.ino() || opened.dev() != meta.dev() {
            return Err(Error::EnvelopeHashMismatch);
        }
        f
    };
    #[cfg(not(unix))]
    let mut f = std::fs::File::open(&real).map_err(|_| Error::EnvelopeHashMismatch)?;

    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)
        .map_err(|_| Error::EnvelopeHashMismatch)?;
    Ok(EnvelopeFile {
        path: rel_path.to_owned(),
        sha256: sha256_hex(&bytes),
    })
}

pub fn verify_worktree_files(worktree: &Path, files: &[EnvelopeFile]) -> Result<()> {
    for expected in files {
        let actual = hash_worktree_file(worktree, &expected.path)?;
        if actual.sha256 != expected.sha256 {
            return Err(Error::EnvelopeHashMismatch);
        }
    }
    Ok(())
}

fn verify_non_builder_signer(
    room: &Room,
    state: &State,
    signer_seat: &str,
    signer_role: SignerRole,
) -> Result<VerifyingKey> {
    // Fail-closed key separation: builder seat or builder key can never seal an envelope or receipt.
    if signer_seat == state.builder || room.builders.iter().any(|b| b.name == signer_seat) {
        return Err(Error::EnvelopeBuilderKeyRejected);
    }

    let expected_seat = match signer_role {
        SignerRole::Reviewer => &room.reviewer.name,
        SignerRole::Owner => &room.owner.name,
    };
    if signer_seat != expected_seat {
        return Err(Error::Role);
    }

    let signer_key = room.key(signer_seat)?;
    let builder_key = room.key(&state.builder)?;
    if signer_key.as_bytes() == builder_key.as_bytes() {
        return Err(Error::EnvelopeBuilderKeyRejected);
    }
    Ok(signer_key)
}

pub fn verify_envelope(room: &Room, state: &State, env: &Envelope) -> Result<String> {
    room.validate()?;
    let payload = env.payload();
    payload.validate_structure()?;

    let signer_key = verify_non_builder_signer(room, state, &env.signer_seat, env.signer_role)?;

    let sig_bytes = hex_decode_64(&env.sig)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = payload.signing_message()?;
    signer_key
        .verify_strict(&msg, &sig)
        .map_err(|_| Error::EnvelopeBadSig)?;

    if env.key_id != key_id_for(&signer_key) {
        return Err(Error::EnvelopeInvalid);
    }

    if env.fence_token < state.fence_token {
        return Err(Error::StaleFence);
    }
    if env.fence_token != state.fence_token {
        return Err(Error::Fence);
    }

    env.sha256_hex()
}

pub fn verify_check_receipt(
    room: &Room,
    state: &State,
    task_id: &str,
    expected_fence: u64,
    expected_envelope_sha256: &str,
    receipt: &EnvelopeCheckReceipt,
) -> Result<()> {
    room.validate()?;
    let payload = receipt.payload();
    payload.validate_structure()?;

    let signer_key =
        verify_non_builder_signer(room, state, &receipt.signer_seat, receipt.signer_role)?;

    let sig_bytes = hex_decode_64(&receipt.sig)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = payload.signing_message()?;
    signer_key
        .verify_strict(&msg, &sig)
        .map_err(|_| Error::EnvelopeBadSig)?;

    if receipt.key_id != key_id_for(&signer_key) {
        return Err(Error::EnvelopeInvalid);
    }

    if receipt.task_id != task_id {
        return Err(Error::EnvelopeMismatch);
    }
    if receipt.fence_token < expected_fence {
        return Err(Error::StaleFence);
    }
    if receipt.fence_token != expected_fence {
        return Err(Error::Fence);
    }
    if receipt.envelope_sha256 != expected_envelope_sha256 {
        return Err(Error::EnvelopeMismatch);
    }
    Ok(())
}

pub fn run_envelope_checks(
    worktree: &Path,
    env: &Envelope,
    runner: &mut impl EnvelopeRunner,
    timeout: Duration,
) -> Result<EnvelopeCheckReport> {
    env.payload().validate_structure()?;
    verify_worktree_files(worktree, &env.files)?;
    let envelope_sha256 = env.sha256_hex()?;
    let mut results = Vec::with_capacity(env.commands.len());
    let mut all_passed = true;
    for argv in &env.commands {
        let res = runner.run(worktree, argv, timeout)?;
        if res.exit_code != 0 {
            all_passed = false;
        }
        results.push(res);
    }
    let check_digest = sha256_hex(&canonical(&results)?);
    Ok(EnvelopeCheckReport {
        envelope_sha256,
        passed: all_passed,
        check_digest,
        results,
    })
}
