//! Validate the room and every SQLite path before SQLite can read a journal.
use crate::{Error, Result};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs::{Metadata, OpenOptions},
    io::ErrorKind,
    path::Path,
};

#[cfg(unix)]
fn private(meta: &Metadata, mode: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    let owner = unsafe { libc::geteuid() };
    meta.uid() == owner && meta.mode() & 0o7777 == mode
}

#[cfg(unix)]
fn single_file(_: &Path, meta: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() == 1 && private(meta, 0o600)
}

#[cfg(windows)]
fn single_file(path: &Path, _: &Metadata) -> bool {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    };

    let Ok(file) = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return false;
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file owns the handle for the call and info is writable.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    ok != 0 && info.nNumberOfLinks == 1 && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
}

// Only a missing directory entry is eligible for creation. In particular a
// dangling symlink is present and must fail before any file is created.
fn present(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() && single_file(path, &meta) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        _ => Err(Error::Store),
    }
}

pub(super) fn connect(path: &Path, create: bool) -> Result<Connection> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let room = parent.symlink_metadata().map_err(|_| Error::Store)?;
    if !room.is_dir() {
        return Err(Error::Store);
    }
    #[cfg(unix)]
    if !private(&room, 0o700) {
        return Err(Error::Store);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if room.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::Store);
        }
    }

    let path = parent.canonicalize().map_err(|_| Error::Store)?
        .join(path.file_name().ok_or(Error::Store)?);
    let exists = present(&path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        if present(Path::new(&name))? && !exists {
            return Err(Error::Store);
        }
    }
    if !exists {
        if !create {
            return Err(Error::Store);
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&path).map_err(|_| Error::Store)?;
        if !present(&path)? {
            return Err(Error::Store);
        }
    }

    // Avoid URI interpretation and implicit creation on a second path.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    Ok(Connection::open_with_flags(path, flags)?)
}
