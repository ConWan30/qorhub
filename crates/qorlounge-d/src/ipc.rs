use crate::{
    card::{canonical, decode, valid_id, Signed, State, Status, MAX_JSON_BYTES},
    store::{Lounge, LoungeStatus},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum IpcRequest {
    Status,
    TaskState { task: String },
}

pub trait LocalIpc {
    type Stream: Read + Write;
    fn accept(&self) -> Result<Self::Stream>;
}

// One connection carries exactly one exchange. Ignore everything after the
// first LF, as in Phase 2. The limit includes the terminating byte.
fn read_frame(stream: impl Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    BufReader::new(stream.take(MAX_JSON_BYTES as u64))
        .read_until(b'\n', &mut bytes)
        .map_err(|_| Error::Ipc)?;
    if bytes.pop() != Some(b'\n') || bytes.is_empty() {
        return Err(Error::Card);
    }
    Ok(bytes)
}

fn write_frame(mut stream: impl Write, mut body: Vec<u8>) -> Result<()> {
    if body.is_empty() || body.len() >= MAX_JSON_BYTES || body.contains(&b'\n') {
        return Err(Error::Ipc);
    }
    body.push(b'\n');
    stream.write_all(&body).map_err(|_| Error::Process)
}

// The direct run-once command also accepts EOF on stdin.
pub fn read_card(stream: impl Read) -> Result<Signed> {
    let mut bytes = Vec::new();
    BufReader::new(stream.take(MAX_JSON_BYTES as u64 + 1))
        .read_until(b'\n', &mut bytes)
        .map_err(|_| Error::Ipc)?;
    decode(&bytes)
}

fn request<T: for<'a> Deserialize<'a> + Serialize>(bytes: &[u8]) -> Result<T> {
    let value = decode(bytes)?;
    if canonical(&value)? != bytes {
        return Err(Error::Card);
    }
    Ok(value)
}

fn dispatch(bytes: &[u8], lounge: &mut Lounge) -> Result<Vec<u8>> {
    if let Ok(req) = request::<IpcRequest>(bytes) {
        lounge.replay_check().map_err(|e| e.error)?;
        match req {
            IpcRequest::Status => serde_json::to_vec(&lounge.status_summary()?),
            IpcRequest::TaskState { task } => {
                if !valid_id(&task) {
                    return Err(Error::Card);
                }
                serde_json::to_vec(&lounge.state(&task)?)
            }
        }
    } else {
        let signed = request::<Signed>(bytes)?;
        serde_json::to_vec(&lounge.apply(&signed)?.status)
    }
    .map_err(|_| Error::Ipc)
}

pub fn serve_one(socket: &impl LocalIpc, lounge: &mut Lounge) -> Result<()> {
    let mut stream = socket.accept()?;
    let reply = read_frame(&mut stream)
        .and_then(|bytes| dispatch(&bytes, lounge))
        .unwrap_or_else(|e| format!("ERR {e:?}").into_bytes());
    match write_frame(&mut stream, reply) {
        Err(Error::Ipc) => write_frame(&mut stream, b"ERR Ipc".to_vec()),
        outcome => outcome,
    }
}

/// Stateless local client. Every call opens a fresh connection.
pub struct Client {
    dir: PathBuf,
}

impl Client {
    pub fn new(room: impl AsRef<Path>) -> Self {
        Self {
            dir: room.as_ref().join("ipc"),
        }
    }

    fn exchange<T: for<'a> Deserialize<'a> + Serialize>(
        &self,
        payload: &impl Serialize,
    ) -> Result<T> {
        let mut stream = connect(&self.dir)?;
        write_frame(&mut stream, canonical(payload)?).map_err(|_| Error::Ipc)?;
        let bytes = read_frame(&mut stream).map_err(|_| Error::Ipc)?;
        if let Some(code) = bytes.strip_prefix(b"ERR ") {
            return Err(parse_ipc_error(
                std::str::from_utf8(code).map_err(|_| Error::Ipc)?,
            ));
        }
        decode(&bytes).map_err(|_| Error::Ipc)
    }

    pub fn status(&self) -> Result<LoungeStatus> {
        let status: LoungeStatus = self.exchange(&IpcRequest::Status)?;
        if status.seats.is_empty() {
            return Err(Error::Ipc);
        }
        Ok(status)
    }

    pub fn task_state(&self, task: &str) -> Result<State> {
        if !valid_id(task) {
            return Err(Error::Card);
        }
        self.exchange(&IpcRequest::TaskState {
            task: task.to_owned(),
        })
    }

    pub fn submit_card(&self, signed: &Signed) -> Result<Status> {
        self.exchange(signed)
    }
}

fn parse_ipc_error(code: &str) -> Error {
    match code {
        "StaleFence" => Error::StaleFence,
        "Fence" => Error::Fence,
        "Role" => Error::Role,
        "Signature" => Error::Signature,
        "Sequence" => Error::Sequence,
        "Transition" => Error::Transition,
        "Head" => Error::Head,
        "EnvelopeMissing" => Error::EnvelopeMissing,
        "EnvelopeMismatch" => Error::EnvelopeMismatch,
        "EnvelopeCheckFailed" => Error::EnvelopeCheckFailed,
        "EnvelopeBuilderKeyRejected" => Error::EnvelopeBuilderKeyRejected,
        "EnvelopeBadSig" => Error::EnvelopeBadSig,
        "EnvelopeHashMismatch" => Error::EnvelopeHashMismatch,
        "EnvelopeInvalid" => Error::EnvelopeInvalid,
        "EnvelopeExists" => Error::EnvelopeExists,
        "Store" => Error::Store,
        "Identity" => Error::Identity,
        "Range" => Error::Range,
        "Card" => Error::Card,
        _ => Error::Ipc,
    }
}

#[cfg(unix)]
type Raw = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Raw = std::fs::File;

// One deadline per direction, including partial progress. A peer cannot keep
// the writer occupied indefinitely by sending one byte at a time.
pub struct Connection {
    raw: Raw,
    read_start: Option<Instant>,
    write_start: Option<Instant>,
}

fn remaining(start: &mut Option<Instant>) -> io::Result<Duration> {
    TIMEOUT
        .checked_sub(start.get_or_insert_with(Instant::now).elapsed())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

impl Connection {
    fn new(raw: Raw) -> Result<Self> {
        #[cfg(unix)]
        {
            raw.set_read_timeout(Some(TIMEOUT))
                .map_err(|_| Error::Ipc)?;
            raw.set_write_timeout(Some(TIMEOUT))
                .map_err(|_| Error::Ipc)?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::Pipes::{SetNamedPipeHandleState, PIPE_NOWAIT};
            // SAFETY: raw owns a connected duplex pipe. Only the wait mode changes.
            if unsafe {
                SetNamedPipeHandleState(
                    raw.as_raw_handle(),
                    &PIPE_NOWAIT,
                    std::ptr::null(),
                    std::ptr::null(),
                )
            } == 0
            {
                return Err(Error::Ipc);
            }
        }
        Ok(Self {
            raw,
            read_start: None,
            write_start: None,
        })
    }
}

#[cfg(windows)]
fn poll_pipe(
    start: &mut Option<Instant>,
    mut operation: impl FnMut() -> io::Result<usize>,
) -> io::Result<usize> {
    use windows_sys::Win32::Foundation::ERROR_NO_DATA;
    loop {
        let left = remaining(start)?;
        match operation() {
            Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => {}
            Ok(0) => {}
            result => return result,
        }
        std::thread::sleep(left.min(Duration::from_millis(5)));
    }
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            self.raw
                .set_read_timeout(Some(remaining(&mut self.read_start)?))?;
            self.raw.read(buf)
        }
        #[cfg(windows)]
        {
            poll_pipe(&mut self.read_start, || self.raw.read(buf))
        }
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            self.raw
                .set_write_timeout(Some(remaining(&mut self.write_start)?))?;
            self.raw.write(buf)
        }
        #[cfg(windows)]
        {
            poll_pipe(&mut self.write_start, || self.raw.write(buf))
        }
    }

    // There is no userspace buffer. Flushing a named pipe would wait for a peer.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
fn check_owner(path: &Path, socket: bool) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = path.symlink_metadata().map_err(|_| Error::Ipc)?;
    let kind_ok = if socket {
        meta.file_type().is_socket()
    } else {
        meta.is_dir()
    };
    let mode = if socket { 0o600 } else { 0o700 };
    // SAFETY: geteuid has no preconditions.
    if !kind_ok || meta.mode() & 0o777 != mode || meta.uid() != unsafe { libc::geteuid() } {
        return Err(Error::Ipc);
    }
    Ok(())
}

#[cfg(unix)]
fn endpoint(dir: &Path) -> Result<PathBuf> {
    check_owner(dir, false)?;
    let path = dir.join("room.sock");
    check_owner(&path, true)?;
    Ok(path)
}

#[cfg(unix)]
fn connect(dir: &Path) -> Result<Connection> {
    Connection::new(Raw::connect(endpoint(dir)?).map_err(|_| Error::Ipc)?)
}

#[cfg(unix)]
pub struct Local {
    listener: std::os::unix::net::UnixListener,
    dir: PathBuf,
}

#[cfg(unix)]
impl Local {
    pub fn bind(dir: &Path) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.try_exists().map_err(|_| Error::Ipc)? {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|_| Error::Ipc)?;
        }
        check_owner(dir, false)?;
        let path = dir.join("room.sock");
        // The parent is already private. Avoid changing the process-wide umask.
        let listener = std::os::unix::net::UnixListener::bind(&path).map_err(|_| Error::Ipc)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::Ipc)?;
        endpoint(dir)?;
        Ok(Self {
            listener,
            dir: dir.into(),
        })
    }
}

#[cfg(unix)]
impl LocalIpc for Local {
    type Stream = Connection;
    fn accept(&self) -> Result<Self::Stream> {
        endpoint(&self.dir)?;
        let (stream, _) = self.listener.accept().map_err(|_| Error::Ipc)?;
        endpoint(&self.dir)?;
        Connection::new(stream)
    }
}

#[cfg(windows)]
fn pipe_name(dir: &Path) -> Result<String> {
    let path = dir
        .parent()
        .ok_or(Error::Ipc)?
        .canonicalize()
        .map_err(|_| Error::Ipc)?;
    let id = qor_verify_core::sha256_hex(path.to_str().ok_or(Error::Ipc)?.as_bytes());
    Ok(format!("\\\\.\\pipe\\qorlounge-{id}"))
}

#[cfg(windows)]
fn connect(dir: &Path) -> Result<Connection> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
    let path = pipe_name(dir)?;
    let start = Instant::now();
    loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
        {
            Ok(file) => return Connection::new(file),
            Err(e)
                if matches!(
                    e.raw_os_error().map(|n| n as u32),
                    Some(ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY)
                ) && start.elapsed() < TIMEOUT =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Err(Error::Ipc),
        }
    }
}

#[cfg(windows)]
pub struct Local(Vec<u16>);
#[cfg(windows)]
impl Local {
    pub fn bind(dir: &Path) -> Result<Self> {
        Ok(Self(
            format!("{}\0", pipe_name(dir)?).encode_utf16().collect(),
        ))
    }
}

#[cfg(windows)]
impl LocalIpc for Local {
    type Stream = Connection;
    fn accept(&self) -> Result<Self::Stream> {
        use std::{os::windows::io::FromRawHandle, ptr::null_mut};
        use windows_sys::Win32::{
            Foundation::{GetLastError, LocalFree, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE},
            Security::{
                Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SECURITY_ATTRIBUTES,
            },
            Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
            System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS},
        };
        let sddl: Vec<u16> = "D:P(A;;GA;;;OW)\0".encode_utf16().collect();
        let mut descriptor = null_mut();
        // SAFETY: both buffers are NUL-terminated. The descriptor is owned until
        // CreateNamedPipeW returns. File takes sole ownership of a valid handle.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            ) == 0
            {
                return Err(Error::Ipc);
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let raw = CreateNamedPipeW(
                self.0.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                65536,
                5000,
                &attributes,
            );
            LocalFree(descriptor);
            if raw == INVALID_HANDLE_VALUE {
                return Err(Error::Ipc);
            }
            let file = std::fs::File::from_raw_handle(raw);
            if ConnectNamedPipe(raw, null_mut()) == 0 && GetLastError() != ERROR_PIPE_CONNECTED {
                return Err(Error::Ipc);
            }
            Connection::new(file)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_frame_boundary_and_deadline() {
        let mut bytes = Vec::new();
        let body = vec![b'a'; MAX_JSON_BYTES - 1];
        write_frame(&mut bytes, body.clone()).unwrap();
        assert_eq!(bytes.len(), MAX_JSON_BYTES);
        let mut oversized = bytes.clone();
        oversized.insert(0, b'x');
        assert_eq!(read_frame(oversized.as_slice()), Err(Error::Card));
        assert_eq!(read_frame(bytes.as_slice()).unwrap(), body);
        for invalid in [vec![], vec![b'a'; MAX_JSON_BYTES], b"x\ny".to_vec()] {
            let mut out = Vec::new();
            assert_eq!(write_frame(&mut out, invalid), Err(Error::Ipc));
            assert!(out.is_empty());
        }
        assert_eq!(
            read_frame(vec![b'a'; MAX_JSON_BYTES + 1].as_slice()),
            Err(Error::Card)
        );
        let mut expired = Some(Instant::now() - TIMEOUT);
        assert_eq!(
            remaining(&mut expired).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[cfg(unix)]
    #[test]
    fn both_directions_have_deadlines() {
        let (raw, _peer) = Raw::pair().unwrap();
        let mut stream = Connection::new(raw).unwrap();
        assert_eq!(stream.raw.read_timeout().unwrap(), Some(TIMEOUT));
        assert_eq!(stream.raw.write_timeout().unwrap(), Some(TIMEOUT));
        stream.write_start = Some(Instant::now() - TIMEOUT);
        assert_eq!(
            stream.write(b"x").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        stream.read_start = Some(Instant::now() - TIMEOUT);
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }
}
