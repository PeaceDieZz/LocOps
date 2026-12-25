//! Native Win32 security primitives: DLL search-path hardening, Known Folder resolution,
//! NTFS reparse-point guards, atomic SDDL file creation, `SetNamedSecurityInfoW` ACL/Owner
//! enforcement, and kernel-verified Named Pipe / process identity checks.

use std::fs::{self, File};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};

use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_WRITE,
    HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, LookupAccountNameW, TokenUser, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{
    SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, SHGetKnownFolderPath,
};

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn path_to_wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Hardens the current Windows process DLL search order so subsequent dynamic loads
/// search only `%SystemRoot%\System32` (never the application directory or CWD).
pub fn harden_dll_search_path() {
    // SAFETY: `SetDefaultDllDirectories` takes a process-wide bitmask flag with no pointers.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

fn known_folder_path(folder_id: &windows_sys::core::GUID) -> Option<PathBuf> {
    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: `folder_id` points to a valid `KNOWNFOLDERID`; `raw` is allocated by Shell and freed via `CoTaskMemFree`.
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, std::ptr::null_mut(), &mut raw) };
    if hr != 0 || raw.is_null() {
        return None;
    }

    let mut len = 0usize;
    // SAFETY: `raw` is a valid NUL-terminated UTF-16 string allocated by `SHGetKnownFolderPath`.
    while unsafe { *raw.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: Slice covers `len` UTF-16 code units before NUL terminator.
    let path_str = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, len) });
    // SAFETY: `raw` was allocated by `SHGetKnownFolderPath`.
    unsafe { CoTaskMemFree(raw.cast()) };

    (!path_str.is_empty()).then(|| PathBuf::from(path_str))
}

/// Resolves `%ProgramFiles%` via `SHGetKnownFolderPath` without trusting mutable environment variables.
#[must_use]
pub fn known_program_files_dir() -> PathBuf {
    known_folder_path(&FOLDERID_ProgramFiles).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
}

/// Resolves `%ProgramFiles(x86)%` via `SHGetKnownFolderPath` without trusting mutable environment variables.
#[must_use]
pub fn known_program_files_x86_dir() -> Option<PathBuf> {
    known_folder_path(&FOLDERID_ProgramFilesX86)
}

/// Resolves `%ProgramData%` via `SHGetKnownFolderPath` without trusting mutable environment variables.
#[must_use]
pub fn known_program_data_dir() -> PathBuf {
    known_folder_path(&FOLDERID_ProgramData).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// Resolves `%SystemRoot%\System32` via `GetSystemDirectoryW`.
#[must_use]
pub fn known_system32_dir() -> PathBuf {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` is a writable UTF-16 buffer of `buf.len()` u16 elements.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len > 0 && len < buf.len() {
        let s = String::from_utf16_lossy(&buf[..len]);
        if !s.is_empty() {
            return PathBuf::from(s);
        }
    }
    PathBuf::from(r"C:\Windows\System32")
}

/// Returns `true` when `path` exists as an NTFS symlink, mount point, or directory junction
/// (`FILE_ATTRIBUTE_REPARSE_POINT`).
#[must_use]
pub fn is_reparse_point(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Verifies that `path` and all of its existing ancestors are free of symlinks and NTFS reparse
/// points / directory junctions.
pub fn ensure_no_reparse_points(path: &Path) -> Result<(), String> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(format!(
                    "Reparse point or symbolic link detected at '{}'",
                    ancestor.display()
                ));
            }
        }
    }
    Ok(())
}

fn sid_ptr_to_string(sid: PSID) -> io::Result<String> {
    if sid.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Null SID pointer",
        ));
    }
    let mut sid_pwstr: *mut u16 = std::ptr::null_mut();
    // SAFETY: `sid` is a valid Win32 SID; `sid_pwstr` is allocated by `ConvertSidToStringSidW` and freed with `LocalFree`.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut sid_pwstr) };
    if ok == 0 || sid_pwstr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut len = 0usize;
    // SAFETY: `sid_pwstr` is NUL-terminated UTF-16.
    while unsafe { *sid_pwstr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` stops before the NUL terminator within the allocated buffer.
    let sid_str = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_pwstr, len) });
    // SAFETY: Matches `ConvertSidToStringSidW` allocation.
    unsafe { LocalFree(sid_pwstr.cast()) };
    Ok(sid_str)
}

/// Returns the SDDL SID string (e.g. `S-1-5-21-...`) of the current process token user.
pub fn current_process_user_sid() -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return Err(io::Error::last_os_error());
    }

    let mut needed: u32 = 0;
    // SAFETY: Probing required `TOKEN_USER` buffer size.
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    // SAFETY: Safe thread-local last error read.
    let err = unsafe { GetLastError() };
    if err != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
        // SAFETY: `token` is a valid handle opened above.
        unsafe { CloseHandle(token) };
        return Err(io::Error::from_raw_os_error(err as i32));
    }

    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` has capacity `needed` for `TOKEN_USER`.
    let info_ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    // SAFETY: Always close token handle.
    unsafe { CloseHandle(token) };
    if info_ok == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `buf` contains an initialized `TOKEN_USER` whose `User.Sid` points inside `buf`.
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    sid_ptr_to_string(token_user.User.Sid)
}

/// Looks up the SDDL SID string for a Windows account or virtual service account (e.g. `NT SERVICE\locops-caddy`).
#[must_use]
pub fn lookup_account_sid_string(account_name: &str) -> Option<String> {
    let account_w = to_wide(account_name);
    let mut sid_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut sid_use: i32 = 0;

    // SAFETY: Probing required SID and referenced-domain buffer sizes for `LookupAccountNameW`.
    unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            account_w.as_ptr(),
            std::ptr::null_mut(),
            &mut sid_len,
            std::ptr::null_mut(),
            &mut domain_len,
            &mut sid_use,
        );
    }
    if sid_len == 0 {
        return None;
    }

    let mut sid_buf = vec![0u8; sid_len as usize];
    let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: `sid_buf` and `domain_buf` are sized according to the preceding `LookupAccountNameW` query.
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            account_w.as_ptr(),
            sid_buf.as_mut_ptr().cast(),
            &mut sid_len,
            domain_buf.as_mut_ptr(),
            &mut domain_len,
            &mut sid_use,
        )
    };
    if ok == 0 {
        return None;
    }
    sid_ptr_to_string(sid_buf.as_mut_ptr().cast()).ok()
}

/// Builds a locale-independent SDDL string granting Full Control to SYSTEM (`SY`),
/// Built-in Administrators (`BA`), and the current process user SID (`O:BA` or user-owned).
pub fn build_current_user_restricted_sddl() -> io::Result<String> {
    let user_sid = current_process_user_sid()?;
    Ok(format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})"))
}

/// Applies a protected DACL from `sddl` (and optionally sets owner to Built-in Administrators `BA`)
/// to `path` via `SetNamedSecurityInfoW` — propagating inheritable ACEs and eliminating `icacls.exe`.
pub fn apply_protected_sddl(path: &Path, sddl: &str, set_owner_admins: bool) -> Result<(), String> {
    ensure_no_reparse_points(path)?;

    let sddl_w = to_wide(sddl);
    let path_w = path_to_wide(path);

    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl_w` is NUL-terminated UTF-16; `sd` receives a heap descriptor freed with `LocalFree`.
    let conv_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if conv_ok == 0 || sd.is_null() {
        return Err(format!(
            "Failed parsing security descriptor SDDL '{sddl}': {}",
            io::Error::last_os_error()
        ));
    }

    let mut dacl_present: i32 = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    // SAFETY: `sd` is a valid security descriptor returned above; `dacl` borrows inside `sd`.
    let dacl_ok =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    if dacl_ok == 0 || dacl_present == 0 || dacl.is_null() {
        // SAFETY: Free `sd` on error.
        unsafe { LocalFree(sd) };
        return Err("Parsed SDDL did not contain an explicit DACL".to_string());
    }

    let mut owner_sid: PSID = std::ptr::null_mut();
    if set_owner_admins {
        let ba_w = to_wide("S-1-5-32-544");
        // SAFETY: `"S-1-5-32-544"` is Built-in Administrators SID; `owner_sid` freed with `LocalFree`.
        let sid_ok = unsafe { ConvertStringSidToSidW(ba_w.as_ptr(), &mut owner_sid) };
        if sid_ok == 0 || owner_sid.is_null() {
            let err = io::Error::last_os_error();
            // SAFETY: Free `sd`.
            unsafe { LocalFree(sd) };
            return Err(format!(
                "Failed converting Built-in Administrators SID: {err}"
            ));
        }
    }

    let info_flags = DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION
        | if set_owner_admins {
            OWNER_SECURITY_INFORMATION
        } else {
            0
        };

    // SAFETY: `path_w` is NUL-terminated UTF-16; `owner_sid` (when non-null) and `dacl` are valid pointers
    // kept alive for the synchronous `SetNamedSecurityInfoW` call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr().cast_mut(),
            SE_FILE_OBJECT,
            info_flags,
            owner_sid,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        )
    };

    // SAFETY: Free Win32-allocated `owner_sid` and `sd`.
    unsafe {
        if !owner_sid.is_null() {
            LocalFree(owner_sid);
        }
        LocalFree(sd);
    }

    if rc != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW failed on '{}': {}",
            path.display(),
            io::Error::from_raw_os_error(rc as i32)
        ));
    }

    Ok(())
}

/// Atomically creates a brand-new regular file (`CREATE_NEW`, exclusive `share_mode = 0`,
/// `FILE_FLAG_OPEN_REPARSE_POINT`) directly with the `SECURITY_ATTRIBUTES` specified by `sddl`,
/// eliminating any pre-ACL plaintext exposure window.
pub fn create_restricted_file_new(path: &Path, sddl: &str) -> io::Result<File> {
    if ensure_no_reparse_points(path).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Refusing reparse point/symlink path '{}'", path.display()),
        ));
    }

    let sddl_w = to_wide(sddl);
    let path_w = path_to_wide(path);

    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl_w` is valid NUL-terminated UTF-16; `sd` freed via `LocalFree` after `CreateFileW`.
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if sd_ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    // SAFETY: `path_w` and `sa` are valid for the synchronous `CreateFileW` call; `share_mode = 0`
    // denies concurrent read/write handles while creating/writing the file.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    // SAFETY: Free `sd` immediately after `CreateFileW`.
    unsafe { LocalFree(sd) };

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `handle` is an exclusive valid file handle owned solely by this `File`.
    Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
}

fn scrub_temp_file(path: &Path) {
    if is_reparse_point(path) {
        return;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_file() {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                let zeros = [0u8; 4096];
                let mut rem = meta.len();
                while rem > 0 {
                    let n = rem.min(zeros.len() as u64) as usize;
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    rem -= n as u64;
                }
                let _ = f.sync_all();
            }
        }
        let _ = fs::remove_file(path);
    }
}

/// Atomically writes `bytes` to `target` using a restricted-SDDL unique temporary file,
/// `sync_all()`, rename, and protected SDDL enforcement (plus optional Built-in Administrators owner).
pub fn write_restricted_file_atomic(
    target: &Path,
    bytes: &[u8],
    sddl: &str,
    set_owner_admins: bool,
) -> Result<(), String> {
    ensure_no_reparse_points(target)?;
    let parent = target
        .parent()
        .ok_or_else(|| format!("Target path '{}' has no parent directory", target.display()))?;
    ensure_no_reparse_points(parent)?;

    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let temp_path = parent.join(format!(".{stem}.{}.tmp", Uuid::new_v4().simple()));

    let mut file = create_restricted_file_new(&temp_path, sddl).map_err(|e| {
        format!(
            "Failed creating restricted temp file '{}': {e}",
            temp_path.display()
        )
    })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        scrub_temp_file(&temp_path);
        return Err(format!(
            "Failed writing restricted temp file '{}': {e}",
            temp_path.display()
        ));
    }
    drop(file);

    if let Err(err) = apply_protected_sddl(&temp_path, sddl, set_owner_admins) {
        scrub_temp_file(&temp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&temp_path, target) {
        scrub_temp_file(&temp_path);
        return Err(format!(
            "Failed committing restricted file '{}': {e}",
            target.display()
        ));
    }

    apply_protected_sddl(target, sddl, set_owner_admins)
}

/// Atomically writes `bytes` to `target` restricted exclusively to `SYSTEM`, `Administrators`,
/// and the current user SID (`D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})`).
pub fn write_restricted_file_current_user(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let sddl = build_current_user_restricted_sddl()
        .map_err(|e| format!("Failed resolving current user SID: {e}"))?;
    write_restricted_file_atomic(target, bytes, &sddl, false)
}

/// Verifies via kernel `GetNamedPipeServerProcessId` that the opened Named Pipe belongs to
/// `expected_server_pid` (defending clients against UAC-window pipe squatting).
pub fn verify_named_pipe_server_pid(pipe_file: &File, expected_server_pid: u32) -> io::Result<u32> {
    if expected_server_pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected_server_pid cannot be 0",
        ));
    }
    let mut server_pid: u32 = 0;
    let handle = pipe_file.as_raw_handle() as HANDLE;
    // SAFETY: `handle` is an open Named Pipe handle owned by `pipe_file`; `server_pid` is writable on stack.
    let ok = unsafe { GetNamedPipeServerProcessId(handle, &mut server_pid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if server_pid != expected_server_pid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Named pipe server PID mismatch: expected {expected_server_pid}, got {server_pid}"
            ),
        ));
    }
    Ok(server_pid)
}

/// Queries the full Win32 executable image path of a running process ID.
pub fn query_process_image_path(pid: u32) -> io::Result<PathBuf> {
    if pid == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PID cannot be 0",
        ));
    }
    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is checked for null and closed below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }

    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    // SAFETY: `handle` is open and valid; `buf` holds `size` u16 elements for `QueryFullProcessImageNameW`.
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size)
    };
    // SAFETY: Always close `handle`.
    unsafe { CloseHandle(handle) };

    if ok == 0 || size == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(PathBuf::from(String::from_utf16_lossy(
        &buf[..size as usize],
    )))
}
