//! On-demand UAC elevation for All Users installs, caddy service control, and machine-wide cleanup.
//! Uses `ShellExecuteExW("runas")` with a narrow validated JSON plan inside an atomically
//! created owner/SYSTEM/Administrators-restricted directory (`SECURITY_ATTRIBUTES`).

use std::path::Path;

use crate::error::InstallerResult;
use crate::validation::{ElevatedWorkerPlan, ElevatedWorkerResult};

/// Verifies that `--elevated-plan` and `--elevated-result` point to `plan.json` and `result.json`
/// inside the same `locops-elev-*` folder under `%LOCALAPPDATA%\Temp` (with Windows ACL checks).
pub fn verify_elevated_worker_paths(plan_path: &Path, result_path: &Path) -> InstallerResult<()> {
    crate::validation::ensure_no_reparse_points(plan_path)?;
    crate::validation::ensure_no_reparse_points(result_path)?;

    if !plan_path.is_absolute() || !result_path.is_absolute() {
        return Err(crate::error::InstallerError::validation(
            "Elevated worker paths must be absolute",
        ));
    }

    let plan_name = plan_path.file_name().and_then(|n| n.to_str());
    let result_name = result_path.file_name().and_then(|n| n.to_str());
    if plan_name != Some("plan.json") || result_name != Some("result.json") {
        return Err(crate::error::InstallerError::validation(
            "Elevated worker files must be named plan.json and result.json",
        ));
    }

    let Some(plan_parent) = plan_path.parent() else {
        return Err(crate::error::InstallerError::validation(
            "Missing parent directory for plan.json",
        ));
    };
    let Some(result_parent) = result_path.parent() else {
        return Err(crate::error::InstallerError::validation(
            "Missing parent directory for result.json",
        ));
    };
    if plan_parent != result_parent {
        return Err(crate::error::InstallerError::validation(
            "Elevated plan and result must share the exact same protected directory",
        ));
    }

    let parent_name = plan_parent
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !parent_name.starts_with("locops-elev-") {
        return Err(crate::error::InstallerError::validation(
            "Elevated worker directory must use locops-elev-* isolation",
        ));
    }

    #[cfg(windows)]
    verify_restricted_temp_dir_acl(plan_parent)?;

    Ok(())
}

#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: Querying elevation flag of the current process token.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 || token.is_null() {
        return false;
    }

    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut return_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        )
    };
    // SAFETY: `token` was opened by `OpenProcessToken`.
    unsafe { CloseHandle(token) };
    ok != 0 && elevation.TokenIsElevated != 0
}

#[cfg(not(windows))]
pub fn is_process_elevated() -> bool {
    false
}

#[cfg(windows)]
fn verify_restricted_temp_dir_acl(dir: &Path) -> InstallerResult<()> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        AclSizeInformation, EqualSid, GetAce, GetAclInformation, GetFileSecurityW,
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        GetTokenInformation, IsWellKnownSid, TokenUser, WinAuthenticatedUserSid,
        WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinLocalSystemSid, WinWorldSid,
        ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let dir_w: Vec<u16> = dir
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let info_req = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;
    // SAFETY: Querying required security descriptor buffer size for `dir`.
    unsafe {
        GetFileSecurityW(
            dir_w.as_ptr(),
            info_req,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed == 0 {
        return Err(crate::error::InstallerError::system(
            "Failed querying security descriptor for elevation directory",
        ));
    }

    let mut sd_buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetFileSecurityW(
            dir_w.as_ptr(),
            info_req,
            sd_buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(crate::error::InstallerError::system(
            "Failed reading security descriptor for elevation directory",
        ));
    }

    let sd = sd_buf.as_mut_ptr().cast::<c_void>() as PSECURITY_DESCRIPTOR;

    // 1. Verify owner is Built-in Administrators, SYSTEM, or current token user
    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut owner_defaulted: i32 = 0;
    if unsafe { GetSecurityDescriptorOwner(sd, &mut owner_sid, &mut owner_defaulted) } == 0
        || owner_sid.is_null()
    {
        return Err(crate::error::InstallerError::system(
            "Elevation directory is missing a valid owner SID",
        ));
    }

    let mut owner_ok = unsafe {
        IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(owner_sid, WinLocalSystemSid) != 0
    };
    if !owner_ok {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0
            && !token.is_null()
        {
            let mut t_need = 0u32;
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut t_need);
            }
            if t_need > 0 {
                let mut tbuf = vec![0u8; t_need as usize];
                if unsafe {
                    GetTokenInformation(
                        token,
                        TokenUser,
                        tbuf.as_mut_ptr().cast::<c_void>(),
                        t_need,
                        &mut t_need,
                    )
                } != 0
                {
                    let tu = unsafe { &*(tbuf.as_ptr().cast::<TOKEN_USER>()) };
                    owner_ok = unsafe { EqualSid(owner_sid, tu.User.Sid) != 0 };
                }
            }
            unsafe { CloseHandle(token) };
        }
    }
    if !owner_ok {
        return Err(crate::error::InstallerError::validation(
            "Elevation directory owner is not the active user, SYSTEM, or Administrators",
        ));
    }

    // 2. Require a protected DACL with no World / Authenticated Users / Users allow ACEs
    let mut control: u16 = 0;
    let mut rev: u32 = 0;
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) } == 0
        || (control & SE_DACL_PROTECTED) == 0
    {
        return Err(crate::error::InstallerError::validation(
            "Elevation directory DACL is not protected",
        ));
    }

    let mut dacl_present: i32 = 0;
    let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    if unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) }
        == 0
        || dacl_present == 0
        || dacl.is_null()
    {
        return Err(crate::error::InstallerError::validation(
            "Elevation directory has no explicit DACL",
        ));
    }

    let mut acl_info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut acl_info).cast::<c_void>(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(crate::error::InstallerError::system(
            "Failed reading ACL size information for elevation directory",
        ));
    }

    for idx in 0..acl_info.AceCount {
        let mut ace_ptr: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } != 0 && !ace_ptr.is_null() {
            let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
            // ACE_HEADER.AceType == 0 (`ACCESS_ALLOWED_ACE_TYPE`)
            if ace.Header.AceType == 0 {
                let sid_ptr = (&raw const ace.SidStart) as PSID;
                let unsafe_sid = unsafe {
                    IsWellKnownSid(sid_ptr, WinWorldSid) != 0
                        || IsWellKnownSid(sid_ptr, WinAuthenticatedUserSid) != 0
                        || IsWellKnownSid(sid_ptr, WinBuiltinUsersSid) != 0
                };
                if unsafe_sid {
                    return Err(crate::error::InstallerError::validation(
                        "Elevation directory DACL permits broad non-admin group access",
                    ));
                }
            }
        }
    }

    Ok(())
}

#[cfg(windows)]
pub struct RestrictedTempDir {
    path: std::path::PathBuf,
}

#[cfg(windows)]
impl RestrictedTempDir {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(windows)]
impl Drop for RestrictedTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(windows)]
pub fn create_restricted_temp_dir(prefix: &str) -> InstallerResult<RestrictedTempDir> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: Querying current process user SID to build SDDL descriptor before directory creation.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return Err(crate::error::InstallerError::system(
            "Failed opening process token to secure temp elevation directory",
        ));
    }

    let mut needed = 0u32;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe { CloseHandle(token) };
        return Err(crate::error::InstallerError::system(
            "Failed querying token user size",
        ));
    }

    let mut buf = vec![0u8; needed as usize];
    let ok_info = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    unsafe { CloseHandle(token) };
    if ok_info == 0 {
        return Err(crate::error::InstallerError::system(
            "Failed reading token user SID",
        ));
    }

    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_w: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_w) } == 0 || sid_w.is_null() {
        return Err(crate::error::InstallerError::system(
            "Failed converting user SID to string",
        ));
    }
    let sid_str = unsafe {
        let mut len = 0usize;
        while *sid_w.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, len));
        LocalFree(sid_w as HLOCAL);
        s
    };

    let sddl = format!("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid_str})");
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut sd_size: u32 = 0;
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut sd_size,
        )
    } == 0
        || sd.is_null()
    {
        return Err(crate::error::InstallerError::system(
            "Failed constructing SDDL security descriptor",
        ));
    }

    let base_temp = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .map(|p| p.join("Temp"))
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let target = base_temp.join(format!("{prefix}{}", uuid::Uuid::new_v4()));
    let target_w: Vec<u16> = target
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    // Atomically create directory with restricted SECURITY_ATTRIBUTES (no create-then-ACL race window)
    let ok_create = unsafe { CreateDirectoryW(target_w.as_ptr(), &sa) };
    let err = if ok_create == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    unsafe { LocalFree(sd as HLOCAL) };

    if ok_create == 0 {
        return Err(crate::error::InstallerError::io(format!(
            "Failed creating restricted temp directory '{}' (code {err})",
            target.display()
        )));
    }

    Ok(RestrictedTempDir { path: target })
}

#[cfg(windows)]
fn validate_elevation_target(target_exe: &Path) -> InstallerResult<()> {
    if !target_exe.is_absolute() || !target_exe.is_file() {
        return Err(crate::error::InstallerError::validation(format!(
            "Elevated worker executable path must be an existing absolute file: '{}'",
            target_exe.display()
        )));
    }
    crate::validation::ensure_no_reparse_points(target_exe)?;

    let norm = target_exe
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if norm.contains("\\locops-setup-ui-") || norm.contains("\\locops-cleanup-") {
        return Err(crate::error::InstallerError::validation(
            "Refusing to elevate transient temporary UI/cleanup executable",
        ));
    }

    let is_temp_ui_binary = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("locops-installer.exe"))
        && norm.contains("\\temp\\");
    if is_temp_ui_binary {
        return Err(crate::error::InstallerError::validation(
            "Refusing to elevate temporary installer GUI executable",
        ));
    }

    Ok(())
}

#[cfg(windows)]
pub fn run_elevated_worker(
    target_exe: &Path,
    plan: &ElevatedWorkerPlan,
) -> InstallerResult<ElevatedWorkerResult> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    validate_elevation_target(target_exe)?;

    let temp_dir = create_restricted_temp_dir("locops-elev-")?;
    let plan_path = temp_dir.path().join("plan.json");
    let result_path = temp_dir.path().join("result.json");
    let plan_bytes = serde_json::to_vec_pretty(plan).map_err(|e| {
        crate::error::InstallerError::io(format!("Failed serializing elevation plan: {e}"))
    })?;
    std::fs::write(&plan_path, plan_bytes).map_err(|e| {
        crate::error::InstallerError::io(format!("Failed writing elevation plan: {e}"))
    })?;

    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let exe_w: Vec<u16> = target_exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params = format!(
        "--elevated-plan \"{}\" --elevated-result \"{}\"",
        plan_path.display(),
        result_path.display()
    );
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    // SAFETY: Invoking same binary (setup.exe or protected uninstall.exe) via Win32 `ShellExecuteExW("runas")`.
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb_w.as_ptr();
    sei.lpFile = exe_w.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.nShow = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            return Err(crate::error::InstallerError::cancelled(
                "UAC elevation was cancelled by the user.",
            ));
        }
        return Err(crate::error::InstallerError::system(format!(
            "Failed launching elevated installer worker (Win32 error {code})"
        )));
    }

    if sei.hProcess.is_null() {
        return Err(crate::error::InstallerError::system(
            "Elevated worker handle was not returned by ShellExecuteExW",
        ));
    }

    // Wait synchronously for the short-lived elevated worker process to complete.
    unsafe {
        WaitForSingleObject(sei.hProcess, INFINITE);
    }
    let mut exit_code: u32 = 1;
    unsafe {
        GetExitCodeProcess(sei.hProcess, &mut exit_code);
        CloseHandle(sei.hProcess);
    }

    if result_path.is_file() {
        let raw = std::fs::read(&result_path).map_err(|e| {
            crate::error::InstallerError::io(format!("Failed reading elevated result JSON: {e}"))
        })?;
        let parsed = serde_json::from_slice::<ElevatedWorkerResult>(&raw).map_err(|e| {
            crate::error::InstallerError::io(format!("Invalid elevated result JSON: {e}"))
        })?;
        return Ok(parsed);
    }

    Err(crate::error::InstallerError::system(format!(
        "Elevated worker exited with status code {exit_code} without producing a result"
    )))
}

#[cfg(not(windows))]
pub fn run_elevated_worker(
    _target_exe: &Path,
    _plan: &ElevatedWorkerPlan,
) -> InstallerResult<ElevatedWorkerResult> {
    Err(crate::error::InstallerError::system(
        "Windows UAC elevation is unavailable on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn verify_elevated_worker_paths_rejects_arbitrary_or_mismatched_paths() {
        let base = std::env::temp_dir().join("locops-elev-test");
        assert!(
            verify_elevated_worker_paths(&base.join("evil.json"), &base.join("result.json"))
                .is_err()
        );
        assert!(verify_elevated_worker_paths(
            &base.join("plan.json"),
            Path::new(r"C:\Windows\System32\drivers\etc\hosts")
        )
        .is_err());
        assert!(verify_elevated_worker_paths(
            &std::env::temp_dir().join("not-isolated").join("plan.json"),
            &std::env::temp_dir()
                .join("not-isolated")
                .join("result.json"),
        )
        .is_err());
        assert!(verify_elevated_worker_paths(
            &PathBuf::from("plan.json"),
            &PathBuf::from("result.json"),
        )
        .is_err());
    }
}
