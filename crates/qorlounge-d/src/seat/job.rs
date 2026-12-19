use crate::{Error, Result};
use std::{os::windows::io::AsRawHandle, process::Child};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::JobObjects::*,
};

pub struct Job(HANDLE);
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns exactly one successful CreateJobObjectW result.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
impl Job {
    pub fn attach(child: &Child) -> Result<Self> {
        // SAFETY: unnamed job with default security. The child handle and the
        // extended limit buffer remain valid for the duration of each API call.
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(Error::Process);
            }
            let job = Self(handle);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
            ) == 0
                || AssignProcessToJobObject(handle, child.as_raw_handle()) == 0
            {
                return Err(Error::Process);
            }
            Ok(job)
        }
    }
    pub fn terminate(&self) -> Result<()> {
        // SAFETY: the job handle remains owned until drop.
        if unsafe { TerminateJobObject(self.0, 1) } == 0 {
            return Err(Error::Process);
        }
        Ok(())
    }
}
