use crate::{store::Permit, Error, Result};
use qor_verify_core::sha256_hex;
use std::{
    collections::VecDeque, ffi::OsString, io::Read, path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread, time::{Duration, Instant, SystemTime},
};

pub struct Work<'a> {
    pub task: &'a str,
    pub seat: &'a str,
    pub fence: u64,
    pub slot: u16,
    pub ttl: Duration,
}

pub fn ports(slot: u16) -> Result<std::ops::RangeInclusive<u16>> {
    let base = 41000 + u32::from(slot) * 100;
    if base + 99 > u32::from(u16::MAX) { return Err(Error::Slot); }
    Ok(base as u16..=(base + 99) as u16)
}

pub enum Cycle {
    Success,
    Failed {
        error: String,
        tree: String,
    },
    TimedOut,
    Escalated,
}

pub fn fingerprint(error: &str, tree: &str) -> String {
    let normalized = error.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    sha256_hex(format!("{}:{}",sha256_hex(normalized.as_bytes()),tree).as_bytes())
}

pub trait SeatAdapter {
    fn run(&mut self, permit: Permit<'_, '_>)
    -> Result<Cycle>;
}

pub struct Mock(pub VecDeque<Cycle>);
impl SeatAdapter for Mock {
    fn run(&mut self, _: Permit<'_, '_>) -> Result<Cycle> {
        self.0.pop_front().ok_or(Error::Process)
    }
}

#[cfg(windows)]
mod job;
#[cfg(windows)]
pub use job::Job;

pub trait ProcessTree {
    #[cfg(windows)]
    fn attach(&self,child:&Child)->Result<Job>{Job::attach(child)}
    fn prepare(&self, cmd: &mut Command);
    fn stop(&self, child: &mut Child)
    -> Result<()>;
}

pub struct Portable;
#[cfg(unix)]
impl ProcessTree for Portable {
    fn prepare(&self, cmd: &mut Command) {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    fn stop(&self, child: &mut Child) -> Result<()> {
        let group = i32::try_from(child.id()).map_err(|_| Error::Process)?;
        if group <= 1 { return Err(Error::Process); }
        #[cfg(target_os="linux")]
        let hook = std::env::var_os("QORLOUNGE_WORKER_CGROUP").and_then(|dir|
            cgroup_hook(Path::new("/sys/fs/cgroup"),Path::new(&dir),group));
        // SAFETY: the worker was launched in its own positive process group.
        if unsafe { libc::kill(-group,libc::SIGTERM) } == 0 {
            let until=Instant::now()+Duration::from_millis(350);
            while Instant::now()<until {
                child.try_wait()?;
                // SAFETY: signal zero only checks for group existence.
                if unsafe {libc::kill(-group,0)}!=0 {break}
                thread::sleep(Duration::from_millis(10).min(until.saturating_duration_since(Instant::now())));
            }
        }
        #[cfg(target_os="linux")]
        if let Some(mut file) = hook {
            let _ = std::io::Write::write_all(&mut file,b"1");
        }
        // SAFETY: same dedicated group, including descendants ignoring TERM.
        let rc = unsafe { libc::kill(-group, libc::SIGKILL) };
        if rc != 0 &&
                std::io::Error::last_os_error().raw_os_error() !=
                    Some(libc::ESRCH) {
            return Err(Error::Process);
        }
        child.wait()?;
        Ok(())
    }
}

#[cfg(windows)]
impl ProcessTree for Portable {
    fn prepare(&self, cmd: &mut Command) {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x00000200);
    }
    fn stop(&self, child: &mut Child) -> Result<()> {
        // taskkill needs the system directory to load its Windows components.
        let stopped = std::env::var_os("SystemRoot").is_some_and(|root| {
            let mut stop = Command::new(Path::new(&root).join("System32").join("taskkill.exe"));
            isolated(&mut stop);
            stop.args(["/PID", &child.id().to_string(), "/T", "/F"])
                .status().is_ok_and(|s| s.success())
        });
        if !stopped && child.try_wait()?.is_none() {
            child.kill()?;
            child.wait()?;
            return Err(Error::Process);
        }
        child.wait()?;
        Ok(())
    }
}

fn isolated(cmd: &mut Command) {
    cmd.env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    for name in
        ["PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG"] {
        if let Some(value) = std::env::var_os(name) { cmd.env(name, value); }
    }
}

// Git for Windows rewrites a verbatim drive prefix to //?/ and fails to
// create the checkout. Use drive syntax only at the Git argument boundary.
// Keep canonical paths for all filesystem and backlink comparisons.
fn git_path(path: &Path) -> &Path {
    #[cfg(windows)]
    if let Some(std::path::Component::Prefix(prefix)) = path.components().next() {
        if matches!(prefix.kind(), std::path::Prefix::VerbatimDisk(_)) {
            if let Some(drive) = path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
                return Path::new(drive);
            }
        }
    }
    path
}

fn git(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    isolated(&mut cmd);
    let hooks =
        if cfg!(windows) {
            "core.hooksPath=NUL"
        } else { "core.hooksPath=/dev/null" };
    cmd.arg("-C").arg(git_path(dir)).args(["-c", hooks, "-c", "core.fsmonitor=false"]);
    cmd
}

fn output(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out =
        git(dir).args(args).stdout(Stdio::piped()).output().map_err(|_| Error::Tree)?;
    if !out.status.success() { return Err(Error::Tree); }
    Ok(out.stdout)
}

fn worktree(repo: &Path, root: &Path, w: &Work<'_>) -> Result<PathBuf> {
    let id = sha256_hex(format!("{}:{}:{}",w.task,w.seat,w.fence).as_bytes());
    std::fs::create_dir_all(root)?;
    if !root.symlink_metadata()?.is_dir() { return Err(Error::Tree); }
    let target = root.canonicalize()?.join(id);
    if !target.try_exists()? {
        let ok =
            git(repo).args(["worktree", "add",
                                        "--detach"]).arg(git_path(&target)).arg("HEAD").status()?;
        if !ok.success() { return Err(Error::Tree); }
    }
    let common =
        |p: &Path| -> Result<PathBuf>
            {
                let body =
                    output(p,
                            &["rev-parse", "--path-format=absolute",
                                        "--git-common-dir"])?;
                Path::new(std::str::from_utf8(&body).map_err(|_| Error::Tree)?.trim()).canonicalize().map_err(|_| Error::Tree)
            };
    let marker = target.join(".git");
    if target.canonicalize()? != target || crate::regular(&marker).is_none()
                || common(&target)? != common(repo)? ||
            git(&target).args(["symbolic-ref", "-q", "HEAD"]).status()?.code()
                != Some(1) {
        return Err(Error::Tree);
    }
    // An existing checkout must point back to this worktree in both directions.
    let gd = output(&target, &["rev-parse", "--absolute-git-dir"])?;
    let git_dir = Path::new(std::str::from_utf8(&gd).map_err(|_| Error::Tree)?.trim());
    let backlink = std::fs::read_to_string(git_dir.join("gitdir")).map_err(|_| Error::Tree)?;
    if Path::new(backlink.trim()).canonicalize().map_err(|_| Error::Tree)? !=
            marker {
        return Err(Error::Tree);
    }
    Ok(target)
}

fn tree_digest(dir: &Path) -> Result<String> {
    let mut hash = output(dir, &["rev-parse", "HEAD^{tree}"])?;
    hash.extend(output(dir,
                &["diff", "--no-ext-diff", "--no-textconv", "--binary",
                            "HEAD"])?);
    let paths = output(dir, &["ls-files", "-o", "--exclude-standard", "-z"])?;
    for path in paths.split(|&b| b == 0).filter(|p| !p.is_empty()) {
        let name = std::str::from_utf8(path).map_err(|_| Error::Tree)?;
        if dir.join(name).symlink_metadata()?.is_file() {
            hash.extend(path);
            hash.extend(output(dir,
                        &["hash-object", "--no-filters", "--", name])?);
        }
    }
    Ok(sha256_hex(&hash))
}

/// Only a locally configured program is run. No command comes from a card.
pub struct Subprocess<T = Portable> {
    pub repo: PathBuf,
    pub root: PathBuf,
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub tree: T,
}

impl<T: ProcessTree> SeatAdapter for Subprocess<T> {
    fn run(&mut self, permit: Permit<'_, '_>) -> Result<Cycle> {
        self.execute(permit, None)
    }
}

impl<T: ProcessTree> Subprocess<T> {
    pub(crate) fn execute(&mut self, permit: Permit<'_, '_>, keys: Option<&Path>) -> Result<Cycle> {
        let w = permit.work();
        let base = *ports(w.slot)?.start();
        if !self.program.is_absolute() { return Err(Error::Usage); }
        let wall = SystemTime::now().checked_add(w.ttl).ok_or(Error::Lease)?;
        let start = Instant::now();
        let expired = || SystemTime::now() >= wall || start.elapsed() >= w.ttl;
        let dir = worktree(&self.repo, &self.root, w)?;
        let executable = self.program.canonicalize()?;
        if keys.is_some() && executable != self.program { return Err(Error::Usage); }
        let mut cmd = Command::new(executable);
        isolated(&mut cmd);
        cmd.args(&self.args);
        if let Some(dir) = keys {
            crate::bridge::Token::inject(dir, w.seat, &mut cmd)?;
        }
        cmd.current_dir(&dir).env("QOR_PORT_BASE",
                    base.to_string()).env("QOR_FENCE_TOKEN",
                w.fence.to_string()).stderr(Stdio::piped());
        self.tree.prepare(&mut cmd);
        if expired() { return Ok(Cycle::TimedOut); }
        let mut child = cmd.spawn()?;
        #[cfg(windows)]
        let job = self.tree.attach(&child).map_err(|_| {
            let _ = self.tree.stop(&mut child);
            Error::Process
        })?;
        let mut pipe = child.stderr.take().ok_or(Error::Process)?;
        let (send, recv) = std::sync::mpsc::channel();
        thread::spawn(move ||
                {
                    let mut bytes = Vec::new();
                    let _ = pipe.by_ref().take(16384).read_to_end(&mut bytes);
                    let _ = std::io::copy(&mut pipe, &mut std::io::sink());
                    let _ = send.send(bytes);
                });
        loop {
            if expired() {
                #[cfg(windows)]
                if job.terminate().is_ok() {child.wait()?;} else {self.tree.stop(&mut child)?;}
                #[cfg(unix)]
                self.tree.stop(&mut child)?;
                return Ok(Cycle::TimedOut);
            }
            if let Some(status) = child.try_wait()? {

                #[cfg(unix)]
                self.tree.stop(&mut child)?;
                if status.success() { return Ok(Cycle::Success); }
                let bytes =
                    recv.recv_timeout(Duration::from_millis(200)).unwrap_or_default();
                let error = format!("{} {}",status,String::from_utf8_lossy(&bytes));
                return Ok(Cycle::Failed {
                            error: fingerprint(&error, ""),
                            tree: tree_digest(&dir)?,
                        });
            }
            thread::sleep(Duration::from_millis(15));
        }
    }
}

#[cfg(target_os="linux")]
fn cgroup_hook(root:&Path,dir:&Path,pid:i32)->Option<std::fs::File>{
    use std::os::unix::fs::OpenOptionsExt;
    let real = dir.canonicalize().ok()?;
    if real != dir || !real.starts_with(root) || real == root || !real.is_dir() {return None}
    let pids = std::fs::read_to_string(real.join("cgroup.procs")).ok()?;
    if !pids.lines().any(|p|p==pid.to_string()) || pids.lines().any(|p|p==std::process::id().to_string()){return None}
    std::fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW).open(real.join("cgroup.kill")).ok()
}

#[cfg(all(test,target_os="linux"))]
#[test]
fn dedicated_cgroup_only(){
    use std::fs;
    let root=std::env::temp_dir().join(format!("ql-group-{}-{}",std::process::id(),SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos()));
    let dir=root.join("dedicated");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("cgroup.procs"),"123456789").unwrap();
    fs::write(dir.join("cgroup.kill"),"").unwrap();
    assert!(cgroup_hook(&root,&dir,123456789).is_some());
    assert!(cgroup_hook(&dir,&dir,123456789).is_none());
    assert!(cgroup_hook(&root,&dir,567).is_none());
    std::os::unix::fs::symlink(&dir,root.join("link")).unwrap();
    assert!(cgroup_hook(&root,&root.join("link"),123456789).is_none());
}
