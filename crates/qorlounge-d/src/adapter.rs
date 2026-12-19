//! Trusted local launch policy. Neither programs nor templates come from cards.
use crate::{
    card::{check_text, valid_id, Room, MAX_JSON_BYTES},
    envelope::is_disallowed_shell_command,
    read_regular_file,
    seat::{ports, Cycle, Portable, SeatAdapter, Subprocess, Work},
    store::Permit,
    Error, Result,
};
use serde::Deserialize;
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    path::{Component, Path, PathBuf},
    str::FromStr,
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Codex,
    Cursor,
    Agy,
    Devin,
    Custom,
}

impl FromStr for Profile {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        serde_json::from_value(serde_json::Value::String(s.into())).map_err(|_| Error::Usage)
    }
}

impl Profile {
    fn accepts(self, stem: &str) -> bool {
        match self {
            Self::Codex => stem == "codex",
            Self::Cursor => matches!(stem, "cursor" | "cursor-agent" | "agent"),
            Self::Agy => stem == "agy",
            Self::Devin => stem == "devin",
            Self::Custom => true,
        }
    }
}

fn safe_text(text: &str) -> Result<()> {
    if text.chars().any(char::is_control) {
        return Err(Error::Usage);
    }
    check_text(text).map_err(|_| Error::Usage)
}

fn check_path(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(Error::Usage);
    }
    safe_text(path.to_str().ok_or(Error::Usage)?)?;
    #[cfg(windows)]
    for part in path.ancestors() {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        let meta = part.symlink_metadata().map_err(|_| Error::Usage)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::Usage);
        }
    }
    Ok(())
}

fn executable(program: &Path, allowed_dir: &Path, kind: Profile) -> Result<PathBuf> {
    check_path(allowed_dir)?;
    check_path(program)?;
    let dir = allowed_dir.canonicalize().map_err(|_| Error::Usage)?;
    let real = program.canonicalize().map_err(|_| Error::Usage)?;
    check_path(&real)?;
    if !program.starts_with(allowed_dir)
        || !real.starts_with(&dir)
        || !allowed_dir.symlink_metadata().is_ok_and(|m| m.is_dir())
    {
        return Err(Error::Usage);
    }
    for path in [program, real.as_path()] {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::Usage)?
            .to_ascii_lowercase();
        let stem = name.strip_suffix(".exe").unwrap_or(&name);
        if !kind.accepts(stem) || is_disallowed_shell_command(&[name]) {
            return Err(Error::Usage);
        }
    }
    let meta = real.symlink_metadata().map_err(|_| Error::Usage)?;
    if !meta.is_file() {
        return Err(Error::Usage);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 || meta.permissions().mode() & 0o022 != 0 {
            return Err(Error::Usage);
        }
    }
    #[cfg(windows)]
    if !real
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(Error::Usage);
    }
    Ok(real)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    seat: String,
    allowed_dir: PathBuf,
    program: PathBuf,
    argv: Vec<String>,
}

pub struct CliSeat {
    kind: Profile,
    template: Template,
    repo: PathBuf,
    root: PathBuf,
    keys: PathBuf,
    branch: Option<String>,
    note: Option<String>,
}

impl CliSeat {
    pub fn load(repo: &Path, root: &Path, keys: &Path, kind: Profile, file: &Path) -> Result<Self> {
        let bytes = read_regular_file(file, MAX_JSON_BYTES, Error::Usage)?;
        if bytes.len() > MAX_JSON_BYTES {
            return Err(Error::Usage);
        }
        let template: Template = serde_json::from_slice(&bytes).map_err(|_| Error::Usage)?;
        if !valid_id(&template.seat) || !template.argv.iter().any(|s| s == "{task}") {
            return Err(Error::Usage);
        }
        Ok(Self {
            kind,
            template,
            repo: repo.into(),
            root: root.into(),
            keys: keys.into(),
            branch: None,
            note: None,
        })
    }

    pub fn context(mut self, options: &[String]) -> Result<Self> {
        for pair in options.chunks(2) {
            let [flag, value] = pair else {
                return Err(Error::Usage);
            };
            match flag.as_str() {
                "--branch" if self.branch.is_none() => self.branch = Some(value.clone()),
                "--note" if self.note.is_none() => self.note = Some(value.clone()),
                _ => return Err(Error::Usage),
            }
        }
        Ok(self)
    }

    fn argv(&self, w: &Work<'_>) -> Result<Vec<OsString>> {
        if self.template.seat != w.seat {
            return Err(Error::Role);
        }
        let mut args = Vec::new();
        let mut branch = self.branch.as_deref();
        let mut note = self.note.as_deref();
        for arg in &self.template.argv {
            let value = match arg.as_str() {
                "{task}" => w.task,
                "{seat}" => w.seat,
                "{branch}" => branch.take().ok_or(Error::Usage)?,
                "{note}" => note.take().ok_or(Error::Usage)?,
                s if s.contains(['{', '}']) => return Err(Error::Usage),
                s => s,
            };
            safe_text(value)?;
            args.push(value.into());
        }
        if branch.is_some() || note.is_some() {
            return Err(Error::Usage);
        }
        Ok(args)
    }
}

// Hold an OS lock for the child lifetime, shared by rooms of this account.
// The empty marker persists. A crash releases the lock without stale leases.
fn reserve(home: &Path, slot: u16) -> Result<File> {
    let dir = home.join(".qorlounge-slots");
    fs::create_dir_all(&dir).map_err(|_| Error::Slot)?;
    if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(Error::Slot);
    }
    let path = dir.join(ports(slot)?.start().to_string());
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| Error::Slot)?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(Error::Slot);
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: file owns this open descriptor throughout the operation.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Slot);
        }
    }
    Ok(file)
}

impl SeatAdapter for CliSeat {
    fn run(&mut self, permit: Permit<'_, '_>) -> Result<Cycle> {
        let work = permit.work();
        let args = self.argv(work)?;
        let program = executable(
            &self.template.program,
            &self.template.allowed_dir,
            self.kind,
        )?;
        let _lock = reserve(self.keys.parent().ok_or(Error::Slot)?, work.slot)?;
        Subprocess {
            repo: self.repo.clone(),
            root: self.root.clone(),
            program,
            args,
            tree: Portable,
        }
        .execute(permit, Some(&self.keys))
    }
}

/// Return only the common stdio server entry. No key lookup is needed.
pub fn mcp_config(room: &Room, dir: &Path, options: &[String]) -> Result<serde_json::Value> {
    let (mut seat, mut binary, mut client) = (None, None, None);
    for pair in options.chunks(2) {
        let [flag, value] = pair else {
            return Err(Error::Usage);
        };
        match flag.as_str() {
            "--seat" if seat.is_none() => seat = Some(value.as_str()),
            "--mcp-bin" if binary.is_none() => binary = Some(PathBuf::from(value)),
            "--client" if client.is_none() => {
                let kind: Profile = value.parse()?;
                if kind == Profile::Custom {
                    return Err(Error::Usage);
                }
                client = Some(kind);
            }
            _ => return Err(Error::Usage),
        }
    }
    let seat = seat.ok_or(Error::Usage)?;
    room.validate()?;
    room.key(seat)?;
    let bin = match binary {
        Some(bin) => bin,
        None => std::env::current_exe()?
            .with_file_name(format!("qorlounge-mcp{}", std::env::consts::EXE_SUFFIX)),
    };
    let program = executable(&bin, bin.parent().ok_or(Error::Usage)?, Profile::Custom)?;
    let room_path = dir.canonicalize().map_err(|_| Error::Usage)?;
    let path = room_path.to_str().ok_or(Error::Usage)?;
    safe_text(path)?;
    Ok(serde_json::json!({"mcpServers":{"qorlounge":{"command":program, "args":[path,seat]}}}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).unwrap();
        let dir = std::env::temp_dir().join(format!("ql-bin-{:x}", u128::from_le_bytes(id)));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn port_lock_is_exclusive_and_released() {
        let home = temp();
        let lock = reserve(&home, 1).unwrap();
        let _other = reserve(&home, 2).unwrap();
        assert_eq!(reserve(&home, 1).err(), Some(Error::Slot));
        drop(lock);
        assert!(reserve(&home, 1).is_ok());
    }

    fn mock_file(path: &Path) {
        fs::write(path, b"fixture").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn profiles_and_path_checks() {
        let dir = temp();
        let custom = Profile::Custom;
        assert!("unknown".parse::<Profile>().is_err());
        for name in ["codex", "cursor", "agy", "devin"] {
            let path = dir.join(format!("{name}.exe"));
            mock_file(&path);
            assert!(executable(&path, &dir, name.parse().unwrap()).is_ok());
            assert!(executable(&path, &dir, custom).is_ok());
            let wrong = if name == "agy" {
                Profile::Devin
            } else {
                Profile::Agy
            };
            assert_eq!(executable(&path, &dir, wrong), Err(Error::Usage));
        }
        for name in [
            "sh.exe",
            "baSH.exe",
            "powershell.EXE",
            "cmd.exe",
            "pwsh.exe",
        ] {
            let path = dir.join(name);
            mock_file(&path);
            assert_eq!(executable(&path, &dir, custom), Err(Error::Usage));
        }
        for path in [PathBuf::from("tool"), dir.join("missing.exe"), dir.clone()] {
            assert_eq!(executable(&path, &dir, custom), Err(Error::Usage));
        }
        let other = temp();
        assert_eq!(
            executable(&dir.join("agy.exe"), &other, custom),
            Err(Error::Usage)
        );
        #[cfg(windows)]
        {
            let script = dir.join("wrapper.cmd");
            mock_file(&script);
            assert_eq!(executable(&script, &dir, custom), Err(Error::Usage));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let plain = dir.join("plain");
            fs::write(&plain, b"fixture").unwrap();
            assert_eq!(executable(&plain, &dir, custom), Err(Error::Usage));
            use std::os::unix::fs::PermissionsExt;
            for mode in [0o777, 0o775, 0o755] {
                fs::set_permissions(&plain, fs::Permissions::from_mode(mode)).unwrap();
                assert_eq!(
                    executable(&plain, &dir, custom).err(),
                    (mode != 0o755).then_some(Error::Usage)
                );
            }
            let outside = other.join("tool");
            mock_file(&outside);
            let escape = dir.join("escape");
            symlink(&outside, &escape).unwrap();
            assert_eq!(executable(&escape, &dir, custom), Err(Error::Usage));
            let alias = dir.join("alias");
            symlink(&other, &alias).unwrap();
            assert_eq!(
                executable(&alias.join("tool"), &alias, custom),
                Err(Error::Usage)
            );
            assert_eq!(
                executable(&alias.join("tool"), &other, custom),
                Err(Error::Usage)
            );
            let hidden = dir.join("tool");
            symlink(dir.join("cmd.exe"), &hidden).unwrap();
            assert_eq!(executable(&hidden, &dir, custom), Err(Error::Usage));
        }
    }

    #[test]
    fn template_requires_exact_context() {
        let dir = temp();
        let file = dir.join("local.json");
        let load = |args: &[&str]| {
            let data = serde_json::json!({"seat":"A","allowed_dir":dir,"program":dir.join("tool"),"argv":args});
            fs::write(&file, serde_json::to_vec(&data).unwrap()).unwrap();
            CliSeat::load(&dir, &dir, &dir, Profile::Custom, &file)
        };
        let work = Work {
            task: "T-1",
            seat: "A",
            fence: 1,
            slot: 0,
            ttl: std::time::Duration::from_secs(1),
        };
        assert_eq!(load(&["{seat}"]).err(), Some(Error::Usage));
        assert_eq!(
            load(&["{task}", "{note}"]).unwrap().argv(&work),
            Err(Error::Usage)
        );
        for value in ["", "a\nb", "qht_fixture", "{other}", "task={task}"] {
            assert_eq!(
                load(&["{task}", value]).unwrap().argv(&work),
                Err(Error::Usage)
            );
        }
        let runner = || load(&["{task}"]).unwrap();
        for opts in [
            vec!["--note"],
            vec!["--extra", "a"],
            vec!["--note", "a", "--note", "b"],
        ] {
            let opts = opts.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert_eq!(runner().context(&opts).err(), Some(Error::Usage));
        }
        assert_eq!(
            runner()
                .context(&["--note".into(), "n".into()])
                .unwrap()
                .argv(&work),
            Err(Error::Usage)
        );
    }
}
