use crate::card::{local_bytes, single_line, valid_id, Action, Card};
use crate::{Error, Result};
use serde_json::{json, Value};
use std::{env, path::Path, time::Duration};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use zeroize::Zeroizing;

const BASE: &str = "https://qorhub.apps.grok.bot/api/loop/tasks";

mod stream;
pub use stream::{EventStream,StreamReply};
pub struct Token(Zeroizing<String>);
impl Token {
    fn variable(seat: &str) -> String {
        format!("QORHUB_TOKEN_{}", seat.to_ascii_uppercase().replace('-', "_"))
    }

    /// A worker may use its own scoped variable or file, never the sync fallback.
    pub(crate) fn inject(dir: &Path, seat: &str, cmd: &mut std::process::Command) -> Result<()> {
        let name = Self::variable(seat);
        let token = Self::lookup(dir, seat, |k| {
            if k == name { env::var(k).ok() } else { None }
        })?;
        if cmd.get_args().any(|arg| arg.to_string_lossy().contains(token.0.as_str())) {
            return Err(Error::Secret);
        }
        cmd.env(name, token.0.as_str());
        Ok(())
    }

    pub fn load(dir: &Path, seat: &str) -> Result<Self> {
        Self::lookup(dir, seat, |name| env::var(name).ok())
    }

    pub fn lookup(dir: &Path, seat: &str,
        get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        if !valid_id(seat) { return Err(Error::Identity); }
        let scoped = Self::variable(seat);
        for name in [scoped.as_str(), "QORHUB_TOKEN"] {
            if let Some(raw) = get(name).map(Zeroizing::new) {
                if !raw.trim().is_empty() { return Self::new(&raw); }
            }
        }
        let raw = local_bytes(dir, seat, "token")?;
        Self::new(std::str::from_utf8(&raw).map_err(|_| Error::Secret)?)
    }
    fn new(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.is_empty() || s.len() > 4096 ||
                !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Secret);
        }
        Ok(Self(Zeroizing::new(s.into())))
    }
}

pub struct Post {
    pub seat: String,
    pub path: String,
    pub body: Value,
    pub id: String,
}

impl Card {
    pub(crate) fn post(&self, id: String) -> Option<Post> {
        use Action::*;
        let (seat, route, body) =
            match &self.action {
                Claim { reassign_to } =>
                    (reassign_to.as_ref().unwrap_or(&self.seat), "claim",
                        json!({})),
                Commit { branch, pr_url, head_sha, result_summary, .. } =>
                    (&self.seat, "result",
                        json!({
                                "branch":branch,"pr_url":pr_url,"head_sha":head_sha,
                                "result_summary":single_line(result_summary)
                            })),
                Challenge { head_sha, notes } | Endorse { head_sha, notes } => {
                    let verdict = if matches!(self.action, Endorse { .. }) {
                        "APPROVE"
                    } else {
                        "CHANGES_REQUESTED"
                    };
                    let body = json!({
                        "head_sha": head_sha,
                        "notes": single_line(notes),
                        "verdict": verdict,
                    });
                    (&self.seat, "review", body)
                }
                Escalate { .. } | RegisterEnvelope { .. } => return None,
            };
        Some(Post {
                seat: seat.clone(),
                path: format!("/{}/{route}",self.task),
                body,
                id,
            })
    }
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

pub trait Transport {
    /// Implementations make one request and must never follow a redirect.
    fn send(&mut self, token: &Token, post: Option<&Post>)
    -> Result<Response>;
}

pub struct Https(ureq::Agent);
impl Default for Https {
    fn default() -> Self {
        let config =
            ureq::Agent::config_builder().https_only(true).proxy(None).max_redirects(0).max_redirects_will_error(false).http_status_as_error(false).timeout_global(Some(Duration::from_secs(15))).tls_config(TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build()).build();
        Self(config.into())
    }
}

impl Transport for Https {
    fn send(&mut self, token: &Token, post: Option<&Post>)
        -> Result<Response> {
        let auth = Zeroizing::new(format!("Bearer {}",token.0.as_str()));
        let mut r =
            match post {
                        None =>
                            self.0.get(format!("{BASE}?mine=1")).header("Authorization",
                                        auth.as_str()).header("Accept", "application/json").call(),
                        Some(p) =>
                            self.0.post(format!("{BASE}{}",p.path)).header("Authorization",
                                            auth.as_str()).header("Idempotency-Key",
                                        p.id.as_str()).header("Content-Type",
                                    "application/json").send(p.body.to_string().as_bytes()),
                    }.map_err(|_| Error::Transport)?;
        let status = r.status().as_u16();
        let body =
            if post.is_none() && (200..300).contains(&status) {
                r.body_mut().with_config().limit(1_048_576).read_to_vec().map_err(|_| Error::Response)?
            } else { Vec::new() };
        Ok(Response { status, body })
    }
}

pub(crate) fn request(transport: &mut impl Transport, token: &Token,
    post: Option<&Post>) -> Result<Vec<u8>> {
    let r = transport.send(token, post)?;
    match r.status {
        200..=299 => Ok(r.body),
        300..=399 => Err(Error::Redirect),
        status => Err(Error::Http(status)),
    }
}

/// Keep remote summaries separate from the signed local projection.
pub fn poll(transport: &mut impl Transport, token: &Token)
    -> Result<Vec<(String, String)>> {
    let bytes = request(transport, token, None)?;
    decode_tasks(&bytes,token)
}

fn decode_tasks(bytes:&[u8],token:&Token)->Result<Vec<(String,String)>>{
    let data: Value = serde_json::from_slice(bytes).map_err(|_| Error::Response)?;
    let tasks =
        data.as_array().or_else(||
                        ["tasks", "items",
                                        "data"].iter().find_map(|k|
                                data.get(k)?.as_array())).ok_or(Error::Response)?;
    tasks.iter().map(|row|
                {
                    let field =
                        |name: &str|
                            row.get(name).and_then(Value::as_str).filter(|s|
                                            valid_id(s) &&
                                                !s.contains(token.0.as_str())).map(String::from).ok_or(Error::Response);
                    Ok((field("id")?, field("status")?))
                }).collect()
}

/// Full jitter in the upper half of the current interval. Never exceed one minute.
pub fn backoff(attempt: u32, jitter: u32) -> Duration {
    let cap = (1000u64 << attempt.min(6)).min(60_000);
    Duration::from_millis(cap / 2 + u64::from(jitter) % (cap / 2 + 1))
}

pub fn wait(attempt: u32) -> Result<()> {
    let mut bytes = [0; 4];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Process)?;
    std::thread::sleep(backoff(attempt, u32::from_ne_bytes(bytes)));
    Ok(())
}
