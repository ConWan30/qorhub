//! Windows child confinement: Less Privileged AppContainer + Job Object.
//!
//! Each confined child is spawned with
//! `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` pointing at a freshly
//! derived AppContainer SID (zero capabilities → LPAC) and assigned to a
//! Job Object carrying `KILL_ON_JOB_CLOSE`, an active-process ceiling,
//! job memory limits, and a hard CPU-rate cap.
//!
//! Because an LPAC token does not benefit from `Everyone`/`Users` ACEs,
//! every path the child may touch must carry an explicit ACE for the
//! AppContainer SID — the supervisor grants `GRGX` on read-only paths and
//! `FA` (object+container inherit) on the workspace. Anything else —
//! secret files, sibling directories, other drives — is denied by the
//! kernel's token check.

use crate::WitnessError;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, HANDLE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertSidToStringSidW,
    SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    FreeSid, GetSecurityDescriptorDacl, TokenUser,
    ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcess, OpenProcessToken,
    ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTUPINFOEXW, STARTUPINFOW,
};

fn win_err(tag: &'static str) -> WitnessError {
    WitnessError::Io(io::Error::new(
        io::ErrorKind::Other,
        format!("{tag}: win32 {}", unsafe { GetLastError() }),
    ))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// A live AppContainer profile + derived SID.
#[derive(Debug)]
pub struct AppContainer {
    name_w: Vec<u16>,
    sid: PSID,
    sid_string: String,
}

unsafe impl Send for AppContainer {}

fn psid_to_string(sid: PSID) -> io::Result<String> {
    unsafe {
        let mut w: *mut u16 = core::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut w) == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = (0..).take_while(|&i| *w.add(i) != 0).count();
        let s = String::from_utf16_lossy(core::slice::from_raw_parts(w, len));
        LocalFree(w as *mut _);
        Ok(s)
    }
}

impl AppContainer {
    /// Create a zero-capability (LPAC) profile named `name`.
    pub fn create(name: &str, display: &str) -> Result<Self, WitnessError> {
        let name_w = wide(name);
        let disp_w = wide(display);
        let mut sid: PSID = core::ptr::null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                disp_w.as_ptr(),
                disp_w.as_ptr(),
                core::ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr < 0 {
            return Err(win_err("CreateAppContainerProfile"));
        }
        let sid_string = match psid_to_string(sid) {
            Ok(s) => s,
            Err(e) => {
                unsafe {
                    FreeSid(sid);
                    DeleteAppContainerProfile(name_w.as_ptr());
                }
                return Err(WitnessError::Io(e));
            }
        };
        Ok(AppContainer {
            name_w,
            sid,
            sid_string,
        })
    }

    pub fn sid_string(&self) -> &str {
        &self.sid_string
    }

    /// Grant this AppContainer access to `path` (file or directory).
    /// Replaces the object's DACL with a narrow list: SYSTEM + owner +
    /// the AppContainer SID, protected from inheritance.
    pub fn grant(&self, path: &Path, rights: &str) -> Result<(), WitnessError> {
        let owner = current_user_sid()?;
        // OICI = object + container inherit so directory grants cover
        // children created later inside the workspace.
        let sddl = format!(
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;{owner})(A;OICI;{rights};;;{})",
            self.sid_string
        );
        let sddl_w = wide(&sddl);
        let mut sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                1, // SDDL_REVISION_1
                &mut sd,
                core::ptr::null_mut(),
            )
        } == 0
        {
            return Err(win_err("ConvertSDDL"));
        }
        let mut present: i32 = 0;
        let mut dacl: *mut ACL = core::ptr::null_mut();
        let mut defaulted: i32 = 0;
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted)
        };
        if ok == 0 || present == 0 {
            unsafe { LocalFree(sd) };
            return Err(win_err("GetSecurityDescriptorDacl"));
        }
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide_path(path).as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                dacl,
                core::ptr::null_mut(),
            )
        };
        unsafe { LocalFree(sd) };
        if rc != 0 {
            return Err(WitnessError::Io(io::Error::new(
                io::ErrorKind::Other,
                format!("SetNamedSecurityInfo {rc} on {}", path.display()),
            )));
        }
        Ok(())
    }
}

impl Drop for AppContainer {
    fn drop(&mut self) {
        unsafe {
            FreeSid(self.sid);
            DeleteAppContainerProfile(self.name_w.as_ptr());
        }
    }
}

/// Current user's SID as `S-1-5-21-…` string (for DACL entries).
fn current_user_sid() -> Result<String, WitnessError> {
    unsafe {
        let mut tok: HANDLE = core::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return Err(win_err("OpenProcessToken"));
        }
        let mut need = 0u32;
        windows_sys::Win32::Security::GetTokenInformation(
            tok,
            TokenUser,
            core::ptr::null_mut(),
            0,
            &mut need,
        );
        let mut buf = vec![0u8; need as usize];
        let ok = windows_sys::Win32::Security::GetTokenInformation(
            tok,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            need,
            &mut need,
        );
        CloseHandle(tok);
        if ok == 0 {
            return Err(win_err("GetTokenInformation"));
        }
        let user = buf.as_ptr() as *const TOKEN_USER;
        psid_to_string((*user).User.Sid).map_err(WitnessError::Io)
    }
}

/// Job Object ceilings for a confined child.
#[derive(Clone, Debug)]
pub struct JobLimits {
    /// Hard cap on concurrently active processes in the job.
    pub active_processes: u32,
    /// Per-job commit limit (bytes).
    pub job_memory: usize,
    /// Per-process commit limit (bytes).
    pub process_memory: usize,
    /// CPU hard cap in hundredths of one core (10000 = one full core).
    pub cpu_rate: u32,
}

impl Default for JobLimits {
    fn default() -> Self {
        JobLimits {
            active_processes: 8,
            job_memory: 256 * 1024 * 1024,
            process_memory: 128 * 1024 * 1024,
            cpu_rate: 4000,
        }
    }
}

/// Declarative confinement profile.
#[derive(Clone, Debug)]
pub struct SandboxSpec {
    pub workspace: PathBuf,
    /// Paths granted read+execute to the AppContainer (e.g. the child exe).
    pub ro_paths: Vec<PathBuf>,
    /// Extra read+write paths beyond the workspace.
    pub rw_paths: Vec<PathBuf>,
    pub limits: JobLimits,
}

impl SandboxSpec {
    /// SDDL rights for read+write+execute WITHOUT `DELETE` (0x00010000) or
    /// `FILE_DELETE_CHILD` (0x00000040): `FRFWFX` = `FILE_GENERIC_READ |
    /// FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE` (0x001201BF).
    pub const RW_NO_DELETE_RIGHTS: &'static str = "FRFWFX";

    /// Compile a validated `qor.mandate.v1` into a fail-closed Windows LPAC
    /// `AppContainer` + `JobLimits` `SandboxSpec`.
    ///
    /// Rejects non-canonical globs, hard-denied paths (`.github/workflows/**`,
    /// `.qorhub/**`, `AGENTS.md`), `allow_delete: true`, and symlinked write
    /// roots BEFORE process spawn. Grants read-only (`GRGX`) on `workspace`
    /// and non-delete write (`FRFWFX`, omitting `DELETE` and `FILE_DELETE_CHILD`)
    /// ONLY on the mandate's narrowed allowed write roots.
    ///
    /// Note: Windows LPAC runtime execution is UNMEASURED on Linux builder boxes
    /// and must be verified on a Windows runner.
    pub fn from_mandate(
        mandate: &crate::mandate::Mandate,
        workspace: &Path,
    ) -> Result<Self, WitnessError> {
        let mut allowed_rw = crate::mandate::resolve_mandate_write_roots(mandate, workspace)?;
        let primary_rw = allowed_rw.remove(0);
        Ok(SandboxSpec {
            workspace: primary_rw,
            ro_paths: vec![workspace.to_path_buf()],
            rw_paths: allowed_rw,
            limits: JobLimits::default(),
        })
    }

    /// Grant the AppContainer SID its ACL entries (idempotent per profile).
    pub fn grant_all(&self, ac: &AppContainer) -> Result<(), WitnessError> {
        for p in self.ro_paths.iter().chain(self.rw_paths.iter()) {
            if !p.exists() {
                return Err(WitnessError::Io(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("grant path missing: {}", p.display()),
                )));
            }
        }
        for p in &self.ro_paths {
            ac.grant(p, "GRGX")?;
        }
        // Mandate-compiled specs place the outer repo root in ro_paths as an
        // ancestor of the narrowed write root; enforce allow_delete: false by
        // stripping DELETE and FILE_DELETE_CHILD via FRFWFX (0x001201BF).
        let is_mandate_narrowed = self
            .ro_paths
            .iter()
            .any(|ro| self.workspace.starts_with(ro) && self.workspace != *ro);
        let rw_rights = if is_mandate_narrowed {
            Self::RW_NO_DELETE_RIGHTS
        } else {
            "FA"
        };
        for p in &self.rw_paths {
            ac.grant(p, rw_rights)?;
        }
        ac.grant(&self.workspace, rw_rights)
    }
}

/// Owning Job Object handle.
#[derive(Debug)]
pub struct Job(HANDLE);

unsafe impl Send for Job {}

impl Job {
    fn new() -> Result<Self, WitnessError> {
        let h = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
        if h.is_null() {
            return Err(win_err("CreateJobObject"));
        }
        Ok(Job(h))
    }

    fn apply_limits(&self, l: &JobLimits) -> Result<(), WitnessError> {
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { core::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        info.BasicLimitInformation.ActiveProcessLimit = l.active_processes;
        info.JobMemoryLimit = l.job_memory;
        info.ProcessMemoryLimit = l.process_memory;
        if unsafe {
            SetInformationJobObject(
                self.0,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(win_err("SetInformationJobObject(ext)"));
        }
        let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = unsafe { core::mem::zeroed() };
        cpu.ControlFlags =
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpu.Anonymous.CpuRate = l.cpu_rate;
        if unsafe {
            SetInformationJobObject(
                self.0,
                JobObjectCpuRateControlInformation,
                &cpu as *const _ as *const _,
                core::mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(win_err("SetInformationJobObject(cpu)"));
        }
        Ok(())
    }

    pub fn handle(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// A confined child process handle pair.
#[derive(Debug)]
pub struct SandboxedChild {
    pub pid: u32,
    process: HANDLE,
    thread: HANDLE,
    _job: Job,
}

unsafe impl Send for SandboxedChild {}

impl SandboxedChild {
    /// Wait for exit; returns the exit code.
    pub fn wait(&self) -> io::Result<u32> {
        unsafe {
            WaitForSingleObject(self.process, INFINITE);
            let mut code = 0u32;
            GetExitCodeProcess(self.process, &mut code);
            Ok(code)
        }
    }

    pub fn kill(&self) {
        unsafe { TerminateProcess(self.process, 1) };
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.thread);
            CloseHandle(self.process);
        }
    }
}

/// Double-NUL-terminated UTF-16 environment block for `CreateProcessW`.
///
/// The block is the *parent* environment with `extra` overlaid — a bare
/// custom block makes CreateProcess fail with ERROR_ENVVAR_NOT_FOUND
/// because the AppContainer bootstrap expands `%USERPROFILE%`-style
/// variables while preparing the package-private locations. Overlaying
/// keeps the nonce channel explicit (QOR_* vars are ours alone) while
/// the profile machinery still finds what it needs.
fn env_block(extra: &[(String, String)]) -> Vec<u16> {
    fn upper(k: &[u16]) -> Vec<u16> {
        k.iter()
            .map(|&c| if (0x61..=0x7a).contains(&c) { c - 32 } else { c })
            .collect()
    }
    let mut map: Vec<(Vec<u16>, Vec<u16>)> = std::env::vars_os()
        .map(|(k, v)| (k.encode_wide().collect(), v.encode_wide().collect()))
        .collect();
    for (k, val) in extra {
        let kw: Vec<u16> = k.encode_utf16().collect();
        let ku = upper(&kw);
        map.retain(|(ek, _)| upper(ek) != ku);
        map.push((kw, val.encode_utf16().collect()));
    }
    map.sort_by(|a, b| upper(&a.0).cmp(&upper(&b.0)));
    let mut v: Vec<u16> = Vec::new();
    for (k, val) in map {
        v.extend(k);
        v.push(b'=' as u16);
        v.extend(val);
        v.push(0);
    }
    v.push(0);
    v
}

/// Spawn `prog args` confined to `ac` (LPAC) under `job` ceilings.
/// The child's token is a fresh AppContainer token: only paths explicitly
/// granted via [`AppContainer::grant`] are reachable. When `env` is given,
/// its entries are overlaid on the parent environment — the channel used
/// to issue the per-instance IPC nonce to the spawned instance.
pub fn spawn(
    ac: &AppContainer,
    spec: &SandboxSpec,
    prog: &Path,
    args: &[String],
    env: Option<&[(String, String)]>,
) -> Result<SandboxedChild, WitnessError> {
    let job = Job::new()?;
    job.apply_limits(&spec.limits)?;

    let mut caps = SECURITY_CAPABILITIES {
        AppContainerSid: ac.sid,
        Capabilities: core::ptr::null_mut(), // zero capabilities -> LPAC
        CapabilityCount: 0,
        Reserved: 0,
    };

    let mut attr_len: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &mut attr_len)
    };
    let mut attr_buf = vec![0u8; attr_len];
    let list: LPPROC_THREAD_ATTRIBUTE_LIST = attr_buf.as_mut_ptr() as *mut _;
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut attr_len) } == 0 {
        return Err(win_err("InitializeProcThreadAttributeList"));
    }
    if unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
            &mut caps as *mut _ as *const _,
            core::mem::size_of::<SECURITY_CAPABILITIES>(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    } == 0
    {
        unsafe { DeleteProcThreadAttributeList(list) };
        return Err(win_err("UpdateProcThreadAttribute"));
    }

    let mut si: STARTUPINFOEXW = unsafe { core::mem::zeroed() };
    si.StartupInfo.cb = core::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.lpAttributeList = list;

    let mut cmdline = wide(&format!("\"{}\" {}", prog.display(), args.join(" ")));
    let envb = env.map(env_block);
    let (envp, flags) = match &envb {
        Some(b) => (b.as_ptr() as *const _, CREATE_UNICODE_ENVIRONMENT),
        None => (core::ptr::null(), 0),
    };
    let mut pi: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            wide_path(prog).as_ptr(),
            cmdline.as_mut_ptr(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | flags,
            envp,
            core::ptr::null(),
            &si.StartupInfo as *const STARTUPINFOW,
            &mut pi,
        )
    };
    unsafe { DeleteProcThreadAttributeList(list) };
    if ok == 0 {
        return Err(win_err("CreateProcess"));
    }
    if unsafe { AssignProcessToJobObject(job.handle(), pi.hProcess) } == 0 {
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        return Err(win_err("AssignProcessToJobObject"));
    }
    unsafe { ResumeThread(pi.hThread) };
    Ok(SandboxedChild {
        pid: pi.dwProcessId,
        process: pi.hProcess,
        thread: pi.hThread,
        _job: job,
    })
}

/// Whether `pid`'s token is in the given job (diagnostic).
pub fn in_job(pid: u32, job: &Job) -> bool {
    unsafe {
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if p.is_null() {
            return false;
        }
        let mut injob = 0i32;
        IsProcessInJob(p, job.handle(), &mut injob);
        CloseHandle(p);
        injob != 0
    }
}
