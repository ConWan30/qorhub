//! Supervisor named-pipe IPC (spec §3.1, T7).
//!
//! - `\\.\pipe\` filesystem-namespace pipe created with
//!   `PIPE_REJECT_REMOTE_CLIENTS` and an explicit narrow SDDL DACL —
//!   never a NULL (world-open) DACL.
//! - Every accepted peer is authenticated twice:
//!   1. `ImpersonateNamedPipeClient` → token user SID must equal the
//!      supervisor's own user SID AND the client token must carry an
//!      AppContainer SID (the confined instance). `GetNamedPipeClientProcessId` /
//!      `QueryFullProcessImageNameW` are deliberately **not** used —
//!      path lookups are not an authorization boundary.
//!   2. A per-operation token `SHA256(nonce || seq_le)` — the 32-byte
//!      `nonce` is generated for the spawned sandbox instance alone and
//!      passed via its environment; wrong tokens and replayed `seq`
//!      values fail closed.

use crate::WitnessError;
use qor_verify_core::sha256_32;
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertSidToStringSidW,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, TokenIsAppContainer, TokenUser,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, ImpersonateNamedPipeClient,
    PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

fn win_err(tag: &'static str) -> WitnessError {
    WitnessError::Io(io::Error::new(
        io::ErrorKind::Other,
        format!("{tag}: win32 {}", unsafe { GetLastError() }),
    ))
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

/// Per-instance authentication nonce: issued only to the spawned sandbox
/// instance (via its environment). The wire token for op `seq` is
/// `SHA256(nonce || seq_le64)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthNonce(pub [u8; 32]);

impl AuthNonce {
    /// 32 fresh bytes from `BCryptGenRandom` (CNG system RNG).
    pub fn generate() -> Result<Self, WitnessError> {
        let mut n = [0u8; 32];
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                n.as_mut_ptr(),
                32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(win_err("BCryptGenRandom"));
        }
        Ok(AuthNonce(n))
    }

    /// `nonce` env-var form (lowercase hex, for the child's environment).
    pub fn to_hex(&self) -> String {
        crate::hex_lower(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, WitnessError> {
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(WitnessError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "nonce must be 64 lowercase hex chars",
            )));
        }
        let mut n = [0u8; 32];
        for i in 0..32 {
            n[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|e| WitnessError::Io(io::Error::new(io::ErrorKind::InvalidData, e.to_string())))?;
        }
        Ok(AuthNonce(n))
    }

    /// Wire token proving possession of this nonce for op `seq`.
    pub fn token_for(&self, seq: u64) -> [u8; 32] {
        let mut m = Vec::with_capacity(40);
        m.extend_from_slice(&self.0);
        m.extend_from_slice(&seq.to_le_bytes());
        sha256_32(&m)
    }
}

fn hex_lower_sid(sid: windows_sys::Win32::Security::PSID) -> io::Result<String> {
    unsafe {
        let mut w: *mut u16 = core::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut w) == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = (0..).take_while(|&i| *w.add(i) != 0).count();
        let s = String::from_utf16_lossy(core::slice::from_raw_parts(w, len));
        windows_sys::Win32::Foundation::LocalFree(w as *mut _);
        Ok(s)
    }
}

fn token_user_sid(tok: HANDLE) -> io::Result<String> {
    unsafe {
        let mut need = 0u32;
        GetTokenInformation(
            tok,
            TokenUser,
            core::ptr::null_mut(),
            0,
            &mut need,
        );
        let mut buf = vec![0u8; need as usize];
        if GetTokenInformation(
            tok,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            need,
            &mut need,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let user = buf.as_ptr() as *const TOKEN_USER;
        hex_lower_sid((*user).User.Sid)
    }
}

fn token_is_appcontainer(tok: HANDLE) -> io::Result<bool> {
    unsafe {
        let mut present = 0u32;
        let mut need = 0u32;
        GetTokenInformation(
            tok,
            TokenIsAppContainer,
            &mut present as *mut u32 as *mut _,
            4,
            &mut need,
        );
        if need == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(present != 0)
    }
}

/// The supervisor's own user SID, read from the *process* token only.
/// Captured once at `PipeServer::bind()` — before any
/// `ImpersonateNamedPipeClient` — and stored on the server. Reading the
/// process token (never the thread token) keeps this value stable even
/// if `bind` were ever called while the thread is impersonating.
fn process_user_sid() -> io::Result<String> {
    unsafe {
        let mut ptok: HANDLE = core::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut ptok,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let s = token_user_sid(ptok);
        CloseHandle(ptok);
        s
    }
}

/// Fail-closed client↔supervisor SID binding: both SIDs must be
/// present and equal — `Some(client) == Some(expected)`. A missing SID
/// on either side rejects (`None == None` must never authenticate).
fn sid_bound(client: Option<&str>, supervisor: Option<&str>) -> bool {
    matches!((client, supervisor), (Some(c), Some(s)) if c == s)
}

/// Supervisor-side pipe endpoint.
#[derive(Debug)]
pub struct PipeServer {
    pipe: HANDLE,
    nonce: AuthNonce,
    next_seq: u64,
    /// Supervisor's own user SID, captured at `bind()` from the process
    /// token before any impersonation. Required — `bind` fails closed
    /// when it cannot be read, so the field can never be absent.
    supervisor_sid: String,
    /// Result of the most recent `accept_checked` SID gate.
    sid_ok: bool,
    /// First frame, read during accept (impersonation needs a read first).
    pending: Option<Vec<u8>>,
}

// The pipe handle is an owning kernel handle; moving the endpoint across
// threads is the intended supervisor pattern (accept on a worker thread).
unsafe impl Send for PipeServer {}

impl PipeServer {
    /// Create a `\\.\pipe\qor-witnessd-<tag>` message pipe.
    /// DACL: SYSTEM + Builtin-Admins + owner (+ the AppContainer SID when
    /// `ac_sid` is given — LPAC tokens get *no* access through the user's
    /// ACE alone, so the exact sandbox SID must be named). Explicit narrow
    /// descriptor, never NULL. `PIPE_REJECT_REMOTE_CLIENTS` refuses any
    /// remote open.
    pub fn bind(tag: &str, ac_sid: Option<&str>) -> Result<Self, WitnessError> {
        // Supervisor user SID from the process token — captured before
        // any impersonation and latched for the pipe's lifetime. Fails
        // closed: no readable supervisor SID, no `PipeServer`.
        let supervisor_sid = process_user_sid().map_err(WitnessError::Io)?;
        let ac_ace = ac_sid.map(|s| format!("(A;;GA;;;{s})")).unwrap_or_default();
        let sddl =
            format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{supervisor_sid}){ac_ace}");
        let sddl_w = wide(&sddl);
        let mut sd: *mut core::ffi::c_void = core::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                1,
                &mut sd,
                core::ptr::null_mut(),
            )
        } == 0
        {
            return Err(win_err("ConvertSDDL"));
        }
        let sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: core::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name = format!("\\\\.\\pipe\\qor-witnessd-{tag}");
        let pipe = unsafe {
            CreateNamedPipeW(
                wide(&name).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE
                    | PIPE_READMODE_MESSAGE
                    | PIPE_WAIT
                    | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                &sa,
            )
        };
        unsafe { windows_sys::Win32::Foundation::LocalFree(sd as *mut _) };
        if pipe == INVALID_HANDLE_VALUE || pipe.is_null() {
            return Err(win_err("CreateNamedPipe"));
        }
        Ok(PipeServer {
            pipe,
            nonce: AuthNonce::generate()?,
            next_seq: 0,
            supervisor_sid,
            sid_ok: false,
            pending: None,
        })
    }

    /// The nonce to inject into the sandboxed child's environment.
    pub fn nonce(&self) -> &AuthNonce {
        &self.nonce
    }

    pub fn pipe_name(tag: &str) -> String {
        format!("\\\\.\\pipe\\qor-witnessd-{tag}")
    }

    /// Block until a client connects and sends its first frame, then
    /// verify: impersonated client SID == the supervisor SID captured at
    /// `bind()` AND client is an AppContainer. Impersonation legally
    /// requires data read from the pipe first
    /// (ERROR_CANNOT_IMPERSONATE otherwise), so the first frame is
    /// buffered into `pending` for `read_authed`. The result latches
    /// into `self.sid_ok` — ops are rejected until a client passes the
    /// SID gate.
    pub fn accept_checked(&mut self) -> Result<bool, WitnessError> {
        unsafe {
            if ConnectNamedPipe(self.pipe, core::ptr::null_mut()) == 0 {
                let e = GetLastError();
                if e != 535 {
                    // ERROR_PIPE_CONNECTED
                    return Err(win_err("ConnectNamedPipe"));
                }
            }
            let mut frame = [0u8; 4096];
            let mut got = 0u32;
            if ReadFile(
                self.pipe,
                frame.as_mut_ptr() as *mut _,
                frame.len() as u32,
                &mut got,
                core::ptr::null_mut(),
            ) == 0
            {
                return Err(win_err("ReadFile(first)"));
            }
            self.pending = Some(frame[..got as usize].to_vec());
            if ImpersonateNamedPipeClient(self.pipe) == 0 {
                return Err(win_err("ImpersonateNamedPipeClient"));
            }
            let mut tok: HANDLE = core::ptr::null_mut();
            let ok_sid = if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 0, &mut tok) == 0 {
                false
            } else {
                // Impersonated thread token = the *client's* token. Its
                // user SID must match the supervisor SID latched at
                // bind() — comparing against a fresh `OpenThreadToken`
                // read here would compare the client to itself (B1).
                let sid_ok = sid_bound(
                    token_user_sid(tok).ok().as_deref(),
                    Some(&self.supervisor_sid),
                );
                let ac_ok = token_is_appcontainer(tok).unwrap_or(false);
                CloseHandle(tok);
                sid_ok && ac_ok
            };
            RevertToSelf();
            self.sid_ok = ok_sid;
            Ok(ok_sid)
        }
    }

    /// Read one request frame: `[seq u64le][token 32B][payload…]`.
    /// One message = one frame — message-mode pipes return a complete
    /// message per `ReadFile`, so the frame is taken in a single read
    /// (a second read would block for a message that never comes).
    /// Validates the per-op token `SHA256(nonce||seq)` and monotonic seq —
    /// wrong token or a replayed (non-increasing) seq fails closed with
    /// `Err`. Returns the payload on success and advances the expected seq.
    pub fn read_authed(&mut self) -> Result<Vec<u8>, WitnessError> {
        let msg = if let Some(p) = self.pending.take() {
            p
        } else {
            let mut frame = [0u8; 4096];
            let mut got = 0u32;
            if unsafe {
                ReadFile(
                    self.pipe,
                    frame.as_mut_ptr() as *mut _,
                    frame.len() as u32,
                    &mut got,
                    core::ptr::null_mut(),
                )
            } == 0
            {
                return Err(win_err("ReadFile(frame)"));
            }
            frame[..got as usize].to_vec()
        };
        let frame = &msg;
        let got = frame.len();
        if got < 40 {
            self.respond_reject();
            return Err(WitnessError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "short pipe frame",
            )));
        }
        if !self.sid_ok {
            self.respond_reject();
            return Err(WitnessError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe peer failed SID/AppContainer gate",
            )));
        }
        let seq = u64::from_le_bytes(frame[..8].try_into().unwrap());
        let token: [u8; 32] = frame[8..40].try_into().unwrap();
        let expect = self.nonce.token_for(seq);
        // constant-time compare + monotonic seq (replay-safe)
        if seq != self.next_seq || !const_eq(&token, &expect) {
            self.respond_reject();
            return Err(WitnessError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe auth rejected (bad token or replayed seq)",
            )));
        }
        self.next_seq += 1;
        Ok(frame[40..].to_vec())
    }

    /// Send a response payload.
    pub fn respond(&self, data: &[u8]) -> io::Result<()> {
        write_all(self.pipe, data)
    }

    /// Send a fixed negative-acknowledgement for a rejected op.
    pub fn respond_reject(&self) {
        let _ = write_all(self.pipe, b"REJECT");
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.pipe) };
    }
}

fn const_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn write_all(pipe: HANDLE, data: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        let mut put = 0u32;
        let ok = unsafe {
            WriteFile(
                pipe,
                data[off..].as_ptr() as *const _,
                (data.len() - off) as u32,
                &mut put,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        off += put as usize;
    }
    Ok(())
}

/// Sandbox-side client.
#[derive(Debug)]
pub struct PipeClient {
    pipe: HANDLE,
    nonce: AuthNonce,
    seq: u64,
}

unsafe impl Send for PipeClient {}

impl PipeClient {
    pub fn connect(name: &str, nonce: AuthNonce) -> Result<Self, WitnessError> {
        let pipe = unsafe {
            CreateFileW(
                wide(name).as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                core::ptr::null_mut(),
            )
        };
        if pipe == INVALID_HANDLE_VALUE {
            return Err(win_err("CreateFile(pipe)"));
        }
        Ok(PipeClient {
            pipe,
            nonce,
            seq: 0,
        })
    }

    /// Send one authenticated op and read the reply.
    /// Frame: `[seq][token][payload]` → server replies with payload or `REJECT`.
    pub fn call(&mut self, payload: &[u8]) -> Result<Vec<u8>, WitnessError> {
        let r = self.call_seq(self.seq, payload);
        if let Ok(resp) = &r {
            if resp.as_slice() != b"REJECT" {
                self.seq += 1;
            }
        }
        r
    }

    /// Forge an op with an explicit `seq` (replay simulation) and read the
    /// reply. Does not advance `self.seq`.
    pub fn call_seq(&self, seq: u64, payload: &[u8]) -> Result<Vec<u8>, WitnessError> {
        let mut frame = Vec::with_capacity(40 + payload.len());
        frame.extend_from_slice(&seq.to_le_bytes());
        frame.extend_from_slice(&self.nonce.token_for(seq));
        frame.extend_from_slice(payload);
        write_all(self.pipe, &frame).map_err(WitnessError::Io)?;
        let mut resp = [0u8; 2048];
        let mut got = 0u32;
        if unsafe {
            ReadFile(
                self.pipe,
                resp.as_mut_ptr() as *mut _,
                2048,
                &mut got,
                core::ptr::null_mut(),
            )
        } == 0
        {
            return Err(win_err("ReadFile(reply)"));
        }
        Ok(resp[..got as usize].to_vec())
    }
}

impl Drop for PipeClient {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.pipe) };
    }
}

#[cfg(test)]
mod tests {
    use super::sid_bound;

    /// The client↔supervisor SID binding is fail-closed: only a present
    /// client SID equal to the present supervisor SID passes. Any
    /// missing SID — including `None == None` — must reject (B1).
    #[test]
    fn sid_bound_fail_closed() {
        let sup = "S-1-5-21-1000-2000-3000-1001";
        // Matching client + supervisor SID passes.
        assert!(sid_bound(Some(sup), Some(sup)));
        // Different client SID rejects.
        assert!(!sid_bound(Some("S-1-5-21-1000-2000-3000-9999"), Some(sup)));
        // Unreadable client SID rejects (fail closed).
        assert!(!sid_bound(None, Some(sup)));
        // Missing supervisor SID rejects — never `None == None`.
        assert!(!sid_bound(Some(sup), None));
        assert!(!sid_bound(None, None));
    }
}
