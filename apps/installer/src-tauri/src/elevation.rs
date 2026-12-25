//! On-demand UAC elevation for All Users installs, caddy service control, and machine-wide cleanup.
//! Uses `ShellExecuteExW("runas")` with a narrow validated JSON plan inside an atomically
//! created owner/SYSTEM/Administrators-restricted directory (`SECURITY_ATTRIBUTES`).

use std::path::Path;

use crate::error::InstallerResult;
use crate::validation::{ElevatedWorkerPlan, ElevatedWorkerResult};

/// Verifies that `--elevated-plan` and `--elevated-result` point to `plan.json` and `result.json`
/// inside an isolated `locops-elev-<uuid>` folder under `%LOCALAPPDATA%\Temp` (with Windows ACL checks),
/// and that `result.json` does not already exist prior to worker execution.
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

    if std::fs::symlink_metadata(result_path).is_ok() {
        return Err(crate::error::InstallerError::validation(
            "Elevated worker result.json must not already exist prior to execution",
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
    let Some(uuid_part) = parent_name.strip_prefix("locops-elev-") else {
        return Err(crate::error::InstallerError::validation(
            "Elevated worker directory must use locops-elev-<uuid> isolation",
        ));
    };
    if uuid::Uuid::parse_str(uuid_part).is_err() {
        return Err(crate::error::InstallerError::validation(
            "Elevated worker directory name must end with a valid UUID",
        ));
    }

    let Some(grandparent) = plan_parent.parent() else {
        return Err(crate::error::InstallerError::validation(
            "Missing parent temp root for elevated worker directory",
        ));
    };
    if !is_allowed_elevated_temp_root(grandparent) {
        return Err(crate::error::InstallerError::validation(
            "Elevated worker directory must reside directly inside the active user temp root",
        ));
    }

    #[cfg(windows)]
    verify_restricted_temp_dir_acl(plan_parent)?;

    Ok(())
}

fn normalize_dir_cmp(p: &Path) -> String {
    p.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn is_allowed_elevated_temp_root(candidate: &Path) -> bool {
    let cand_norm = normalize_dir_cmp(candidate);
    let mut allowed = vec![normalize_dir_cmp(&std::env::temp_dir())];
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let local_temp = std::path::PathBuf::from(local).join("Temp");
        allowed.push(normalize_dir_cmp(&local_temp));
    }
    allowed.iter().any(|root| root == &cand_norm)
}

#[cfg(windows)]
pub(crate) fn build_owner_restricted_file_sddl() -> InstallerResult<String> {
    let sid_str = current_user_sid_string()?;
    Ok(format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;{sid_str})"))
}

#[cfg(windows)]
fn current_user_sid_string() -> InstallerResult<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: Querying current process user SID to build owner-restricted SDDL descriptor.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return Err(crate::error::InstallerError::system(
            "Failed opening process token to secure temp elevation directory",
        ));
    }

    let mut needed = 0u32;
    // SAFETY: Probing required `TOKEN_USER` buffer size for open `token`.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        // SAFETY: `token` is an open handle from `OpenProcessToken`.
        unsafe { CloseHandle(token) };
        return Err(crate::error::InstallerError::system(
            "Failed querying token user size",
        ));
    }

    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` has size `needed` bytes for receiving `TOKEN_USER` output.
    let ok_info = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        )
    };
    // SAFETY: `token` is an open handle from `OpenProcessToken`.
    unsafe { CloseHandle(token) };
    if ok_info == 0 {
        return Err(crate::error::InstallerError::system(
            "Failed reading token user SID",
        ));
    }

    // SAFETY: `buf` holds a valid initialized `TOKEN_USER` populated by `GetTokenInformation`.
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_w: *mut u16 = std::ptr::null_mut();
    // SAFETY: `user.User.Sid` points inside `buf`; `sid_w` receives a `LocalAlloc` UTF-16 SID freed below.
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_w) } == 0 || sid_w.is_null() {
        return Err(crate::error::InstallerError::system(
            "Failed converting user SID to string",
        ));
    }
    // SAFETY: `sid_w` is non-null NUL-terminated UTF-16 allocated by `ConvertSidToStringSidW`, freed with `LocalFree`.
    let sid_str = unsafe {
        let mut len = 0usize;
        while *sid_w.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, len));
        LocalFree(sid_w as HLOCAL);
        s
    };
    Ok(sid_str)
}

pub fn write_new_no_reparse_file(path: &Path, bytes: &[u8]) -> InstallerResult<()> {
    crate::validation::ensure_no_reparse_points(path)?;
    #[cfg(windows)]
    {
        use std::io::Write;
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{GetLastError, GENERIC_WRITE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
        };

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Exclusive `CREATE_NEW` file creation preventing reparse redirection or pre-planted overwrites.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null(),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            // SAFETY: Querying error code immediately after failed `CreateFileW`.
            let err = unsafe { GetLastError() };
            return Err(crate::error::InstallerError::io(format!(
                "Failed creating exclusive file '{}' (Win32 error {err})",
                path.display()
            )));
        }
        // SAFETY: `handle` is an owned valid Win32 handle.
        let mut file = unsafe { std::fs::File::from_raw_handle(handle.cast()) };
        file.write_all(bytes).map_err(|e| {
            crate::error::InstallerError::io(format!("Failed writing '{}': {e}", path.display()))
        })?;
        file.flush().map_err(|e| {
            crate::error::InstallerError::io(format!("Failed flushing '{}': {e}", path.display()))
        })?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| {
                crate::error::InstallerError::io(format!(
                    "Failed creating '{}': {e}",
                    path.display()
                ))
            })?;
        f.write_all(bytes).map_err(|e| {
            crate::error::InstallerError::io(format!("Failed writing '{}': {e}", path.display()))
        })?;
        f.flush().map_err(|e| {
            crate::error::InstallerError::io(format!("Failed flushing '{}': {e}", path.display()))
        })?;
        Ok(())
    }
}

pub fn read_bounded_no_reparse_file(path: &Path, max_bytes: u64) -> InstallerResult<Vec<u8>> {
    use std::io::Read;
    crate::validation::ensure_no_reparse_points(path)?;

    #[cfg(windows)]
    let file = {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{GetLastError, GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, OPEN_EXISTING,
        };

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Opening regular file without following final reparse point.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            // SAFETY: Querying error code immediately after failed `CreateFileW`.
            let err = unsafe { GetLastError() };
            return Err(crate::error::InstallerError::io(format!(
                "Failed opening '{}' (Win32 error {err})",
                path.display()
            )));
        }
        // SAFETY: `handle` is an owned valid Win32 handle.
        unsafe { std::fs::File::from_raw_handle(handle.cast()) }
    };
    #[cfg(not(windows))]
    let file = std::fs::File::open(path).map_err(|e| {
        crate::error::InstallerError::io(format!("Failed opening '{}': {e}", path.display()))
    })?;

    let mut out = Vec::new();
    std::io::Read::take(file, max_bytes + 1)
        .read_to_end(&mut out)
        .map_err(|e| {
            crate::error::InstallerError::io(format!("Failed reading '{}': {e}", path.display()))
        })?;
    if out.len() as u64 > max_bytes {
        return Err(crate::error::InstallerError::validation(format!(
            "File '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(out)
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
    // SAFETY: Querying `TokenElevation` on open `token` into aligned stack `TOKEN_ELEVATION`.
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
    // SAFETY: `sd_buf` is sized to `needed` bytes for receiving `SECURITY_DESCRIPTOR`.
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
    // SAFETY: `sd` is an initialized security descriptor inside `sd_buf`.
    if unsafe { GetSecurityDescriptorOwner(sd, &mut owner_sid, &mut owner_defaulted) } == 0
        || owner_sid.is_null()
    {
        return Err(crate::error::InstallerError::system(
            "Elevation directory is missing a valid owner SID",
        ));
    }

    // SAFETY: `owner_sid` points inside `sd_buf` and `IsWellKnownSid` validates well-known SIDs safely.
    let mut owner_ok = unsafe {
        IsWellKnownSid(owner_sid, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(owner_sid, WinLocalSystemSid) != 0
    };
    if !owner_ok {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: Opening current process token with `TOKEN_QUERY`.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } != 0
            && !token.is_null()
        {
            let mut t_need = 0u32;
            // SAFETY: Probing required `TOKEN_USER` buffer size for `token`.
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut t_need);
            }
            if t_need > 0 {
                let mut tbuf = vec![0u8; t_need as usize];
                // SAFETY: `tbuf` is `t_need` bytes large for `TOKEN_USER` output.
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
                    // SAFETY: `tbuf` holds a valid `TOKEN_USER` populated by `GetTokenInformation`.
                    let tu = unsafe { &*(tbuf.as_ptr().cast::<TOKEN_USER>()) };
                    // SAFETY: Both `owner_sid` and `tu.User.Sid` are valid initialized SIDs.
                    owner_ok = unsafe { EqualSid(owner_sid, tu.User.Sid) != 0 };
                }
            }
            // SAFETY: Closing token handle opened above.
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
    // SAFETY: `sd` is an initialized security descriptor; reading its control flags.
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
    // SAFETY: `dacl` borrows inside `sd_buf` when `dacl_present != 0`.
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
    // SAFETY: Querying `ACL_SIZE_INFORMATION` for valid non-null `dacl` in `sd_buf`.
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
        // SAFETY: `idx < acl_info.AceCount`; `ace_ptr` points inside `dacl` in `sd_buf`.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } != 0 && !ace_ptr.is_null() {
            // SAFETY: Inspecting leading `ACE_HEADER`; `SidStart` is read only when `AceType == 0`.
            let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
            // ACE_HEADER.AceType == 0 (`ACCESS_ALLOWED_ACE_TYPE`)
            if ace.Header.AceType == 0 {
                let sid_ptr = (&raw const ace.SidStart) as PSID;
                // SAFETY: `sid_ptr` points to the trailing SID field of the allow ACE.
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
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    let sid_str = current_user_sid_string()?;

    let sddl = format!("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid_str})");
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut sd_size: u32 = 0;
    // SAFETY: `sddl_w` is NUL-terminated UTF-16 SDDL; `sd` receives a `LocalAlloc` descriptor freed below.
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

    // SAFETY: Atomically creates directory with restricted `SECURITY_ATTRIBUTES`; `sd` is valid until `LocalFree` below.
    let ok_create = unsafe { CreateDirectoryW(target_w.as_ptr(), &sa) };
    let err = if ok_create == 0 {
        // SAFETY: Querying Win32 error immediately after failed `CreateDirectoryW`.
        unsafe { GetLastError() }
    } else {
        0
    };
    // SAFETY: `sd` is a valid non-null pointer allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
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
pub(crate) fn validate_elevation_target(target_exe: &Path) -> InstallerResult<()> {
    if !target_exe.is_absolute() || !target_exe.is_file() {
        return Err(crate::error::InstallerError::validation(format!(
            "Elevated worker executable path must be an existing absolute file: '{}'",
            target_exe.display()
        )));
    }
    crate::validation::ensure_no_reparse_points(target_exe)?;

    let file_name = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    let norm = target_exe
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    if norm.contains("\\locops-setup-ui-") || norm.contains("\\locops-cleanup-") {
        return Err(crate::error::InstallerError::validation(
            "Refusing to elevate transient temporary UI/cleanup executable",
        ));
    }

    let is_temp_ui_binary = file_name == "locops-installer.exe" && norm.contains("\\temp\\");
    if is_temp_ui_binary {
        return Err(crate::error::InstallerError::validation(
            "Refusing to elevate temporary installer GUI executable",
        ));
    }

    let allowed_name = file_name == "uninstall.exe"
        || file_name == "locops-setup.exe"
        || file_name == "locops-installer.exe"
        || (file_name.starts_with("locops-")
            && (file_name.ends_with("-setup.exe") || file_name.ends_with("-installer.exe")));
    if !allowed_name {
        let verified_payload = file_name.ends_with(".exe")
            && crate::payload::verify_and_read_manifest(target_exe).is_ok();
        if !verified_payload {
            return Err(crate::error::InstallerError::validation(format!(
                "Refusing to elevate unrecognized installer executable name '{file_name}'"
            )));
        }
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
    write_new_no_reparse_file(&plan_path, &plan_bytes)?;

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
    let sys32_dir = crate::system::known_system32_dir();
    let sys32_w: Vec<u16> = sys32_dir
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: Invoking validated setup/uninstaller binary via Win32 `ShellExecuteExW("runas")`
    // with CWD pinned to System32.
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb_w.as_ptr();
    sei.lpFile = exe_w.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.lpDirectory = sys32_w.as_ptr();
    sei.nShow = SW_HIDE;

    // SAFETY: Calling Win32 `ShellExecuteExW` with initialized `SHELLEXECUTEINFOW`.
    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        // SAFETY: Querying Win32 error immediately after failed `ShellExecuteExW`.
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

    // SAFETY: `sei.hProcess` is a non-null owned process handle returned with `SEE_MASK_NOCLOSEPROCESS`.
    unsafe {
        WaitForSingleObject(sei.hProcess, INFINITE);
    }
    let mut exit_code: u32 = 1;
    // SAFETY: `sei.hProcess` is still valid; reading exit code and closing handle once.
    unsafe {
        GetExitCodeProcess(sei.hProcess, &mut exit_code);
        CloseHandle(sei.hProcess);
    }

    if std::fs::symlink_metadata(&result_path).is_ok() {
        let raw = read_bounded_no_reparse_file(&result_path, 4 * 1024 * 1024)?;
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
        let valid_dir = std::env::temp_dir().join(format!("locops-elev-{}", uuid::Uuid::new_v4()));
        assert!(verify_elevated_worker_paths(
            &valid_dir.join("evil.json"),
            &valid_dir.join("result.json")
        )
        .is_err());
        assert!(verify_elevated_worker_paths(
            &valid_dir.join("plan.json"),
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
            &std::env::temp_dir()
                .join("locops-elev-not-a-uuid")
                .join("plan.json"),
            &std::env::temp_dir()
                .join("locops-elev-not-a-uuid")
                .join("result.json"),
        )
        .is_err());
        assert!(verify_elevated_worker_paths(
            &PathBuf::from("plan.json"),
            &PathBuf::from("result.json"),
        )
        .is_err());
    }

    #[cfg(windows)]
    #[test]
    fn verify_elevated_worker_paths_accepts_restricted_uuid_dir_and_rejects_preexisting_result() {
        let dir = create_restricted_temp_dir("locops-elev-").unwrap();
        let plan = dir.path().join("plan.json");
        let result = dir.path().join("result.json");
        write_new_no_reparse_file(&plan, b"{}").unwrap();

        verify_elevated_worker_paths(&plan, &result)
            .expect("restricted locops-elev-<uuid> dir with plan.json should pass");

        // Pre-existing result.json must be rejected to prevent output spoofing/overwrite.
        write_new_no_reparse_file(&result, b"{}").unwrap();
        assert!(verify_elevated_worker_paths(&plan, &result).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn validate_elevation_target_accepts_updater_installer_and_rejects_unrecognized_exes() {
        let dir = tempfile::tempdir().unwrap();

        let updater_exe = dir.path().join("LocOps-0.8.6-installer.exe");
        std::fs::write(&updater_exe, b"MZ").unwrap();
        validate_elevation_target(&updater_exe)
            .expect("tauri-plugin-updater filename LocOps-<ver>-installer.exe must be accepted");

        let setup_exe = dir.path().join("LocOps-0.8.6-windows-x64-setup.exe");
        std::fs::write(&setup_exe, b"MZ").unwrap();
        validate_elevation_target(&setup_exe)
            .expect("canonical LocOps-<ver>-windows-x64-setup.exe must be accepted");

        let evil_exe = dir.path().join("evil.exe");
        std::fs::write(&evil_exe, b"MZ").unwrap();
        assert!(validate_elevation_target(&evil_exe).is_err());

        let transient_ui_dir = dir.path().join("locops-setup-ui-123");
        std::fs::create_dir_all(&transient_ui_dir).unwrap();
        let transient_exe = transient_ui_dir.join("locops-installer.exe");
        std::fs::write(&transient_exe, b"MZ").unwrap();
        assert!(validate_elevation_target(&transient_exe).is_err());

        let temp_ui = std::env::temp_dir().join("locops-installer.exe");
        std::fs::write(&temp_ui, b"MZ").unwrap();
        let temp_res = validate_elevation_target(&temp_ui);
        let _ = std::fs::remove_file(&temp_ui);
        assert!(temp_res.is_err());
    }
}
