use crate::{Error, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use qor_verify_core::{canonicalize, parse_strict, sha256_hex};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::Path};
use zeroize::Zeroizing;

pub const MAX_JSON_BYTES: usize = 65_536;
pub const MAX: u64 = (1 << 53) - 1;
const DOMAIN: &[u8] = b"qorlounge.card.v0\0";

pub(crate) fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && !s.to_ascii_lowercase().contains("qht_")
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

pub fn valid_head_sha(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn seat_file(s: &str) -> String { s.to_ascii_lowercase().replace('_', "-") }

pub(crate) fn local_bytes(dir: &Path, seat: &str, suffix: &str)
    -> Result<Zeroizing<Vec<u8>>> {
    if !valid_id(seat) { return Err(Error::Identity); }
    if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(Error::Secret);
    }
    let path = dir.join(format!("{}.{suffix}", seat_file(seat)));
    let metadata = crate::regular(&path).ok_or(Error::Secret)?;
    if metadata.len() > 4096 { return Err(Error::Secret); }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        // SAFETY: geteuid takes no arguments and has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if metadata.permissions().mode() & 0o077 != 0 || metadata.uid() != uid
            {
            return Err(Error::Secret);
        }
        let mut f =
            std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW
                                | libc::O_NONBLOCK).open(&path).map_err(|_| Error::Secret)?;
        let opened = f.metadata().map_err(|_| Error::Secret)?;
        if opened.ino() != metadata.ino() || opened.dev() != metadata.dev() {
            return Err(Error::Secret);
        }
        read_secret(&mut f)
    }

    #[cfg(not(unix))]
    read_secret(&mut std::fs::File::open(path).map_err(|_| Error::Secret)?)
}

fn read_secret(f: &mut std::fs::File) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let mut bytes = Zeroizing::new(Vec::new());
    f.take(4097).read_to_end(&mut bytes).map_err(|_| Error::Secret)?;
    if bytes.len() > 4096 { return Err(Error::Secret); }
    Ok(bytes)
}

pub fn local_signer(dir: &Path, seat: &str) -> Result<SigningKey> {
    let bytes = local_bytes(dir, seat, "key")?;
    Ok(SigningKey::from_bytes(bytes.as_slice().try_into().map_err(|_| Error::Secret)?))
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Seat {
    pub name: String,
    pub public_key: [u8; 32],
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Room {
    pub builders: Vec<Seat>,
    pub reviewer: Seat,
    pub owner: Seat,
}

impl Room {
    fn seats(&self) -> impl Iterator<Item = &Seat> {
        self.builders.iter().chain([&self.reviewer, &self.owner])
    }

    pub fn validate(&self) -> Result<()> {
        if self.builders.is_empty() { return Err(Error::Identity); }
        let mut names = HashSet::new();
        let mut keys = HashSet::new();
        for seat in self.seats() {
            let key =
                VerifyingKey::from_bytes(&seat.public_key).map_err(|_| Error::Identity)?;
            if !valid_id(&seat.name) || !names.insert(seat_file(&seat.name))
                        || !keys.insert(seat.public_key) || key.is_weak() {
                return Err(Error::Identity);
            }
        }
        Ok(())
    }

    pub fn key(&self, name: &str) -> Result<VerifyingKey> {
        let seat = self.seats().find(|s| s.name == name).ok_or(Error::Identity)?;
        VerifyingKey::from_bytes(&seat.public_key).map_err(|_| Error::Identity)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all="SCREAMING_SNAKE_CASE")]
pub enum Status {
    Open,
    Claimed,
    InReview,
    ChangesRequested,
    ReadyForOwner,
    Escalated,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub status: Status,
    pub builder: String,
    pub fence_token: u64,
    pub seq: u64,
    pub head_sha: Option<String>,
    pub previous: String,
}

impl State {
    pub fn open(room: &Room) -> Result<Self> {
        room.validate()?;
        Ok(Self {
                status: Status::Open,
                builder: room.builders[0].name.clone(),
                fence_token: 0,
                seq: 0,
                head_sha: None,
                previous: String::new(),
            })
    }

    pub fn check_fence(&self, token: u64) -> Result<()> {
        if token < self.fence_token { return Err(Error::StaleFence); }
        if token != self.fence_token { return Err(Error::Fence); }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all="SCREAMING_SNAKE_CASE")]
pub enum Reason { Stall, Lease, Human, }

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag="kind", rename_all="SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum Action {
    Claim {
        #[serde(default, skip_serializing_if="Option::is_none")]
        reassign_to: Option<String>,
    },
    Commit {
        branch: String,
        pr_url: String,
        head_sha: String,
        result_summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        envelope_sha256: Option<String>,
    },
    Challenge {
        head_sha: String,
        notes: String,
    },
    Endorse {
        head_sha: String,
        notes: String,
    },
    Escalate {
        reason: Reason,
    },
    RegisterEnvelope {
        envelope_sha256: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Card {
    pub task: String,
    pub seat: String,
    pub seq: u64,
    pub fence_token: u64,
    pub previous: String,
    pub action: Action,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    pub card: Card,
    pub signature: Vec<u8>,
}

pub fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| Error::Card)?;
    let value = parse_strict(&bytes).map_err(|_| Error::Card)?;
    Ok(canonicalize(&value))
}

pub fn decode<T: for<'a> Deserialize<'a> + Serialize>(bytes: &[u8])
    -> Result<T> {
    if bytes.len() > MAX_JSON_BYTES { return Err(Error::Card); }
    let obj = parse_strict(bytes).map_err(|_| Error::Card)?;
    let value: T = serde_json::from_slice(bytes).map_err(|_| Error::Card)?;
    // Do not silently supply defaults or drop unknown signed fields.
    if canonical(&value)? != canonicalize(&obj) { return Err(Error::Card); }
    Ok(value)
}

impl Card {
    fn message(&self) -> Result<Vec<u8>> {
        if self.seq > MAX || self.fence_token > MAX {
            return Err(Error::Range);
        }
        Ok([DOMAIN, &canonical(self)?].concat())
    }

    pub fn sign(self, key: &SigningKey) -> Result<Signed> {
        let signature = key.sign(&self.message()?).to_bytes().to_vec();
        Ok(Signed { card: self, signature })
    }
}

pub fn single_line(text: &str) -> String {
    text.split(|c: char|
                                (c as u32) <
                                    32).filter(|s|
                            !s.is_empty()).collect::<Vec<_>>().join(" ").trim().to_owned()
}

pub(crate) fn check_text(text: &str) -> Result<()> {
    let lower = single_line(text).to_ascii_lowercase();
    if text.len() > 2048 || lower.is_empty() ||
                ["qht_", "bearer ", "private key",
                                "qorhub_token"].iter().any(|s| lower.contains(s)) ||
            text.split(|c: char|
                        !c.is_ascii_hexdigit()).any(|s| s.len() >= 64) {
        return Err(Error::Card);
    }
    Ok(())
}

fn valid_pull(url: &str) -> bool {
    let Some(path) =
        url.strip_prefix("https://github.com/") else { return false; };
    let parts: Vec<_> = path.split('/').collect();
    matches!(parts.as_slice(), [owner, repo, "pull", n] if valid_id(owner) &&
        !repo.is_empty() && !repo.starts_with('.') &&
        repo.bytes().all(|b|b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && n.parse::<u64>().is_ok_and(|v|v>0))
}

/// The only transition function, used both for admission and history reconstruction.
pub fn advance(room: &Room, before: &State, signed: &Signed)
    -> Result<State> {
    use Action::*;
    use Status::*;
    room.validate()?;
    let c = &signed.card;
    if !valid_id(&c.task) { return Err(Error::Card); }
    let message = c.message()?;
    let sig = Signature::from_slice(&signed.signature).map_err(|_| Error::Signature)?;
    room.key(&c.seat)?.verify_strict(&message,
                &sig).map_err(|_| Error::Signature)?;
    if c.fence_token < before.fence_token { return Err(Error::StaleFence); }
    if before.seq.checked_add(1) != Some(c.seq) ||
            c.previous != before.previous {
        return Err(Error::Sequence);
    }
    let mut next = before.clone();
    match &c.action {
        Claim { reassign_to } => {
            if let Some(target) = reassign_to {
                if c.seat != room.owner.name || target == &before.builder ||
                        !room.builders.iter().any(|s| s.name == *target) {
                    return Err(Error::Role);
                }
                if !matches!(before.status, Claimed|InReview|ChangesRequested)
                    {
                    return Err(Error::Transition);
                }
                next.builder.clone_from(target);
            } else {
                if c.seat != before.builder { return Err(Error::Role); }
                if !matches!(before.status, Open|ChangesRequested) {
                    return Err(Error::Transition);
                }
            }
            if before.fence_token.checked_add(1) != Some(c.fence_token) {
                return Err(Error::Fence);
            }
            next.head_sha = None;
            next.fence_token = c.fence_token;
            next.status = Claimed;
        }
        Commit { branch, pr_url, head_sha, result_summary, envelope_sha256 } => {
            before.check_fence(c.fence_token)?;
            if c.seat != before.builder { return Err(Error::Role); }
            if before.status != Claimed { return Err(Error::Transition); }
            if !valid_head_sha(head_sha) {
                return Err(Error::Head);
            }
            if !valid_pull(pr_url) || branch.len() > 200 ||
                    !branch.split('/').all(valid_id) {
                return Err(Error::Card);
            }
            if let Some(h) = envelope_sha256 {
                if !crate::envelope::valid_sha256_hex(h) {
                    return Err(Error::EnvelopeInvalid);
                }
            }
            check_text(result_summary)?;
            check_text(branch)?;
            check_text(pr_url)?;
            next.head_sha = Some(head_sha.clone());
            next.status = InReview;
        }
        Challenge { head_sha, notes } | Endorse { head_sha, notes } => {
            before.check_fence(c.fence_token)?;
            if c.seat != room.reviewer.name { return Err(Error::Role); }
            if before.status != InReview { return Err(Error::Transition); }
            if before.head_sha.as_ref() != Some(head_sha) {
                return Err(Error::Head);
            }
            check_text(notes)?;
            next.status =
                if matches!(c.action,Challenge{..}) {
                    ChangesRequested
                } else { ReadyForOwner };
        }
        Escalate { .. } => {
            before.check_fence(c.fence_token)?;
            if c.seat != before.builder && c.seat != room.reviewer.name {
                return Err(Error::Role);
            }
            if matches!(before.status,Escalated|ReadyForOwner) {
                return Err(Error::Transition);
            }
            next.status = Escalated;
        }
        RegisterEnvelope { envelope_sha256 } => {
            before.check_fence(c.fence_token)?;
            if c.seat != room.reviewer.name && c.seat != room.owner.name {
                return Err(Error::Role);
            }
            if before.status != Claimed {
                return Err(Error::Transition);
            }
            if !crate::envelope::valid_sha256_hex(envelope_sha256) {
                return Err(Error::EnvelopeInvalid);
            }
        }
    }
    next.seq = c.seq;
    next.previous = sha256_hex(&canonical(signed)?);
    Ok(next)
}
