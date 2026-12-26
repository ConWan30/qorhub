//! Additive Wave W1 MCP bridge helper for zero-checkout `qor/outbox/<seat>`
//! polling and webhook wake over `qorlounge_d::git_outbox`.

use qorlounge_d::git_outbox::{
    handle_webhook_push, GitOutboxError, GitOutboxTransport, LsRemotePoller, WebhookPushRequest,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Thin MCP-layer facade exposing zero-checkout outbox ref polling and webhook
/// wake without altering the existing 5 `qorlounge-mcp` tools.
pub struct OutboxMcpBridge {
    transport: GitOutboxTransport,
    poller: LsRemotePoller,
}

impl OutboxMcpBridge {
    pub fn open(bare_cache_dir: PathBuf) -> Result<Self, GitOutboxError> {
        Ok(Self {
            transport: GitOutboxTransport::open_bare(bare_cache_dir)?,
            poller: LsRemotePoller::new(),
        })
    }

    pub fn transport_mut(&mut self) -> &mut GitOutboxTransport {
        &mut self.transport
    }

    /// Runs hardened `git ls-remote` local-CLI fallback and returns changed
    /// `(seat, commit_oid)` tips.
    pub fn poll_changed_seats(
        &mut self,
        remote: &str,
    ) -> Result<Vec<(String, String)>, GitOutboxError> {
        self.poller.poll_changed(remote)
    }

    /// Lists all advertised `refs/heads/qor/outbox/*` tips via hardened `git ls-remote`.
    pub fn list_outbox_refs(remote: &str) -> Result<BTreeMap<String, String>, GitOutboxError> {
        GitOutboxTransport::ls_remote_outbox_refs(remote)
    }

    /// Forwards a mandatory-HMAC-authenticated GitHub push webhook to
    /// `qorlounge_d::git_outbox::handle_webhook_push`, scoping key lookup
    /// strictly to the target seat in `req.keys_by_seat`.
    pub fn wake_from_webhook<H: qor_lounge_a2a::outbox::OutboxVerifyCoreHooks>(
        &mut self,
        req: &WebhookPushRequest<'_>,
        log: &mut qor_lounge_a2a::outbox::OutboxIngestLog<H>,
    ) -> Result<Vec<qor_lounge_a2a::outbox::IngestOutcome>, GitOutboxError> {
        handle_webhook_push(&mut self.transport, req, log)
    }
}
