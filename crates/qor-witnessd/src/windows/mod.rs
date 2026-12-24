//! Windows confinement substrate for `qor-witnessd` (spec §3.1, T5/T7).
//!
//! - [`sandbox`] — Less Privileged AppContainer (LPAC) process confinement
//!   bound to a Job Object enforcing memory / CPU / active-process
//!   ceilings. Resource access is granted by explicit ACL entries for the
//!   derived AppContainer SID — nothing else is reachable (LPAC tokens do
//!   not benefit from `Everyone`/`Users` grants).
//! - [`ipc`] — supervisor named pipe (`PIPE_REJECT_REMOTE_CLIENTS`, narrow
//!   SDDL DACL, `ImpersonateNamedPipeClient` SID check) plus a
//!   per-operation nonce-bound auth token issued only to the spawned
//!   sandbox instance.

pub mod ipc;
pub mod sandbox;
