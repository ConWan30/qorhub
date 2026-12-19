#![deny(unsafe_op_in_unsafe_fn)]
pub mod adapter;
pub mod blind_review;
pub mod bridge;
pub mod card;
pub mod envelope;
pub mod ipc;
pub mod seat;
pub mod store;
pub type Result<T> = std::result::Result<T, Error>;

/// No foreign error strings or request/response bodies cross this boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Card,
    Sequence,
    Range,
    Identity,
    Role,
    Signature,
    StaleFence,
    Fence,
    Transition,
    Head,
    Secret,
    Store,
    Transport,
    Redirect,
    Http(u16),
    Response,
    Slot,
    Lease,
    Tree,
    Process,
    Ipc,
    Usage,
    EnvelopeBuilderKeyRejected,
    EnvelopeBadSig,
    EnvelopeHashMismatch,
    EnvelopeCheckFailed,
    EnvelopeMissing,
    EnvelopeMismatch,
    EnvelopeInvalid,
    EnvelopeExists,
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self { Self::Store }
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self { Self::Process }
}

/// Only regular files may be used as seat credentials or Git link files.
fn regular(path: &std::path::Path) -> Option<std::fs::Metadata> {
    path.symlink_metadata().ok().filter(|m| m.is_file())
}

/// Open and read a regular file without following symlinks or blocking on FIFOs.
/// Reads up to `max_bytes + 1` bytes so callers can detect oversized inputs.
pub fn read_regular_file(path: &std::path::Path, max_bytes: usize, err: Error) -> Result<Vec<u8>> {
    use std::io::Read;
    let meta = regular(path).ok_or(err)?;

    #[cfg(unix)]
    let f = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| err)?;
        let opened = f.metadata().map_err(|_| err)?;
        if !opened.is_file() || opened.ino() != meta.ino() || opened.dev() != meta.dev() {
            return Err(err);
        }
        f
    };

    #[cfg(windows)]
    let f = {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(err);
        }
        let f = std::fs::File::open(path).map_err(|_| err)?;
        if !f.metadata().map_err(|_| err)?.is_file() {
            return Err(err);
        }
        f
    };

    #[cfg(not(any(unix, windows)))]
    let f = std::fs::File::open(path).map_err(|_| err)?;

    let mut bytes = Vec::new();
    f.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| err)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn files_only() {
        assert!(super::regular(std::path::Path::new("Cargo.toml")).is_some());
        assert!(super::regular(std::path::Path::new("src")).is_none());
    }
}
