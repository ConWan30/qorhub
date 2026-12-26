//! Phase 2A (`T-0301`): Strictly Read-Only QorHub Inspector BYOK MCP Server.
//!
//! Implements all four mechanical Appendix C rails:
//! 1. Strictly read-only MCP JSON-RPC 2.0 stdio server (`mcp`).
//! 2. Mechanical verdict-echo rail with sanitized prompt, strict commentary
//!    schema, and deterministic banned-word scrubber (`engine`, `byok`, `scrubber`).
//! 3. Bad-BYOK abstention gate with `MAX_BYOK_ATTEMPTS = 2` and offline
//!    deterministic default (`byok`).
//! 4. Closed-enum cross-tenant privacy wall with default-OFF telemetry and
//!    unconditional tenant-ID stripping (`failure_class`).

pub mod byok;
pub mod engine;
pub mod failure_class;
pub mod mcp;
pub mod scrubber;

pub use byok::{
    ByokOutcome, ByokProvider, CheckCommentaryItem, CommentaryDropReason, DisabledByokProvider,
    NonAuthoritativeCommentary, SanitizedInspectorPrompt, MAX_BYOK_ATTEMPTS,
};
pub use engine::{
    explain_check_id, known_check_ids, CheckIdExplanation, DeterministicHeader,
    InspectBundleRequest, InspectorReport, QorHubInspector,
};
pub use failure_class::{FailureClassId, TelemetryRecord, TelemetrySink};
pub use mcp::{InspectorMcpServer, MAX_STDIO_FRAME_BYTES, MCP_PROTOCOL_VERSION, MCP_SERVER_NAME};
pub use scrubber::contains_banned_word;
