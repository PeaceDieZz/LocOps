//! Windows system integration adapters (Registry, Shortcuts/AUMID, SCM `locops-caddy`,
//! Firewall `LocOps: *`, CryptoAPI CA trust, Toolhelp process shutdown, and unelevated relaunch)
//! with clean non-Windows stubs for cross-platform compilation and testing.

use std::path::{Path, PathBuf};

use crate::error::InstallerResult;
use crate::validation::{DetectedInstallInfo, InstallScope, UninstallArtifactsInfo};

pub const APP_PRODUCT_NAME: &str = "LocOps";
pub const APP_MANUFACTURER: &str = "LocOps";
pub const APP_BUNDLE_ID: &str = "com.locops.desktop";
pub const UNINST_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\LocOps";
pub const APP_REG_SUBKEY: &str = r"Software\LocOps\LocOps";
pub const CADDY_SERVICE_NAME: &str = "locops-caddy";
pub const CADDY_SERVICE_DISPLAY: &str = "LocOps Caddy Gateway";
pub const LOCOPS_FIREWALL_PREFIX: &str = "LocOps: ";
pub const INSTALL_STATE_FILENAME: &str = "install-state.json";
/// Protected DACL applied to All Users program folders and bundled Caddy directory:
/// Built-in Administrators + SYSTEM Full Control; Built-in Users & Authenticated Users Read+Execute (`FRFX`).
pub const PROTECTED_PROGRAM_DIR_SDDL: &str =
    "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BU)(A;OICI;FRFX;;;AU)";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedInstallState {
    pub scope: InstallScope,
    pub install_dir: String,
    pub version: String,
    pub bundled_caddy: bool,
    pub caddy_service: bool,
}

#[must_use]
pub fn normalize_dir_display(dir: &Path) -> String {
    let raw = dir.to_string_lossy();
    let is_win_drive = raw.len() >= 3
        && raw.as_bytes()[0].is_ascii_alphabetic()
        && raw.as_bytes()[1] == b':'
        && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/');
    if is_win_drive {
        let mut s = raw.replace('/', "\\");
        while s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        s
    } else {
        let mut s = raw.to_string();
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
        s
    }
}

#[must_use]
pub fn extract_dir_from_uninstall_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe_str = if let Some(after_open) = trimmed.strip_prefix('"') {
        let end_quote = after_open.find('"')?;
        &after_open[..end_quote]
    } else {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(idx) = lower.find(".exe") {
            let end_idx = idx + 4;
            let rest = &trimmed[end_idx..];
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                &trimmed[..end_idx]
            } else {
                trimmed.split_whitespace().next()?
            }
        } else {
            trimmed.split_whitespace().next()?
        }
    };

    let exe_trimmed = exe_str.trim();
    if exe_trimmed.is_empty() {
        return None;
    }
    if let Some(pos) = exe_trimmed.rfind(['\\', '/']) {
        let dir = &exe_trimmed[..pos];
        if dir.is_empty() {
            None
        } else {
            Some(normalize_dir_display(Path::new(dir)))
        }
    } else {
        None
    }
}

pub fn write_install_state_file(path: &Path, state: &PersistedInstallState) -> InstallerResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            crate::error::InstallerError::io(format!(
                "Failed creating install metadata directory '{}': {e}",
                parent.display()
            ))
        })?;
    }
    let bytes = serde_json::to_vec_pretty(state).map_err(|e| {
        crate::error::InstallerError::io(format!("Failed serializing install state metadata: {e}"))
    })?;
    std::fs::write(path, bytes).map_err(|e| {
        crate::error::InstallerError::io(format!(
            "Failed writing install metadata '{}': {e}",
            path.display()
        ))
    })
}

#[must_use]
pub fn read_install_state_file(path: &Path) -> Option<PersistedInstallState> {
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice::<PersistedInstallState>(&raw).ok()
}

#[must_use]
pub fn detect_install_from_state_files_with_probe<Fv, Fs>(
    all_users_state: &Path,
    current_user_state: &Path,
    mut read_exe_version: Fv,
    mut has_caddy_service: Fs,
) -> Option<DetectedInstallInfo>
where
    Fv: FnMut(&Path) -> Option<String>,
    Fs: FnMut() -> bool,
{
    for (state_path, expected_scope) in [
        (all_users_state, InstallScope::AllUsers),
        (current_user_state, InstallScope::CurrentUser),
    ] {
        let Some(state) = read_install_state_file(state_path) else {
            continue;
        };
        let dir_path = PathBuf::from(state.install_dir.trim());
        if !is_valid_installed_dir_on_disk(&dir_path) {
            continue;
        }
        let version = {
            let trimmed = state.version.trim();
            if trimmed.is_empty() {
                read_exe_version(&dir_path.join("locops-desktop.exe"))
            } else {
                Some(trimmed.to_string())
            }
        };
        let bundled_caddy = dir_path.join("caddy").join("caddy.exe").is_file();
        return Some(DetectedInstallInfo {
            scope: expected_scope,
            install_dir: normalize_dir_display(&dir_path),
            version,
            bundled_caddy,
            caddy_service_installed: has_caddy_service(),
        });
    }
    None
}

pub fn clear_readonly_attribute(path: &Path) {
    #[cfg(windows)]
    {
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                // On Windows `set_readonly(false)` only clears `FILE_ATTRIBUTE_READONLY`,
                // never widening ACL permissions.
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_mode(perms.mode() | 0o200);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
    }
}

/// Returns `true` only when `dir` actually contains an installed LocOps or uninstaller binary
/// (preventing stale registry keys or leftover Caddy binaries from triggering Maintenance mode).
#[must_use]
pub fn is_valid_installed_dir_on_disk(dir: &Path) -> bool {
    dir.join("locops-desktop.exe").is_file() || dir.join("uninstall.exe").is_file()
}

/// Fallback discovery when Windows Uninstall registry metadata is missing or cleared:
/// checks standard installation directories and validates an executable + PE version on disk.
#[must_use]
pub fn detect_install_from_standard_dirs_with_probe<Fv, Fs>(
    all_users_dir: &Path,
    current_user_dir: &Path,
    mut read_exe_version: Fv,
    mut has_caddy_service: Fs,
) -> Option<DetectedInstallInfo>
where
    Fv: FnMut(&Path) -> Option<String>,
    Fs: FnMut() -> bool,
{
    for (dir_path, scope) in [
        (all_users_dir, InstallScope::AllUsers),
        (current_user_dir, InstallScope::CurrentUser),
    ] {
        if !is_valid_installed_dir_on_disk(dir_path) {
            continue;
        }
        let desktop_exe = dir_path.join("locops-desktop.exe");
        let version = if desktop_exe.is_file() {
            read_exe_version(&desktop_exe)
        } else {
            None
        };
        let bundled_caddy = dir_path.join("caddy").join("caddy.exe").is_file();
        return Some(DetectedInstallInfo {
            scope,
            install_dir: dir_path.to_string_lossy().to_string(),
            version,
            bundled_caddy,
            caddy_service_installed: has_caddy_service(),
        });
    }
    None
}

#[cfg(windows)]
fn known_folder_path(folder_id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

    let mut raw: *mut u16 = std::ptr::null_mut();
    // SAFETY: `folder_id` is a valid `KNOWNFOLDERID`; Shell allocates `raw` and `CoTaskMemFree` frees it.
    let hr = unsafe { SHGetKnownFolderPath(folder_id, 0, std::ptr::null_mut(), &mut raw) };
    if hr != 0 || raw.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: `raw` is a NUL-terminated UTF-16 string allocated by `SHGetKnownFolderPath`.
    while unsafe { *raw.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: Slice spans `len` UTF-16 units before the NUL terminator.
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, len) });
    // SAFETY: Matches `SHGetKnownFolderPath`.
    unsafe { CoTaskMemFree(raw.cast()) };
    (!s.is_empty()).then(|| PathBuf::from(s))
}

#[must_use]
pub fn known_program_files_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = known_folder_path(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles) {
            return p;
        }
    }
    PathBuf::from(r"C:\Program Files")
}

#[must_use]
pub fn known_program_files_x86_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        known_folder_path(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFilesX86)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[must_use]
pub fn known_program_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = known_folder_path(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramData) {
            return p;
        }
    }
    PathBuf::from(r"C:\ProgramData")
}

#[must_use]
pub fn known_user_profiles_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = known_folder_path(&windows_sys::Win32::UI::Shell::FOLDERID_UserProfiles) {
            return p;
        }
    }
    PathBuf::from(r"C:\Users")
}

#[must_use]
pub fn known_common_programs_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = known_folder_path(&windows_sys::Win32::UI::Shell::FOLDERID_CommonPrograms)
        {
            return p;
        }
    }
    known_program_data_dir()
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
}

#[must_use]
pub fn known_public_desktop_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(p) = known_folder_path(&windows_sys::Win32::UI::Shell::FOLDERID_PublicDesktop) {
            return p;
        }
    }
    PathBuf::from(r"C:\Users\Public\Desktop")
}

#[must_use]
pub fn known_system32_dir() -> PathBuf {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut buf = vec![0u16; 512];
        // SAFETY: `buf` holds up to 512 UTF-16 code units.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len > 0 && len < buf.len() {
            let s = String::from_utf16_lossy(&buf[..len]);
            if !s.is_empty() {
                return PathBuf::from(s);
            }
        }
    }
    PathBuf::from(r"C:\Windows\System32")
}

#[must_use]
pub fn known_system_root_dir() -> PathBuf {
    let sys32 = known_system32_dir();
    sys32
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// Recursively removes `dir` after verifying that neither `dir` nor any descendant entry
/// is a symbolic link or NTFS reparse point / directory junction.
pub fn remove_dir_all_no_reparse(dir: &Path) -> InstallerResult<()> {
    crate::validation::ensure_no_reparse_points(dir)?;
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Ok(());
    };
    if !meta.is_dir() {
        return Err(crate::error::InstallerError::validation(format!(
            "Refusing non-directory target for recursive removal: '{}'",
            dir.display()
        )));
    }
    let entries = std::fs::read_dir(dir).map_err(|e| {
        crate::error::InstallerError::io(format!("Failed reading '{}': {e}", dir.display()))
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            crate::error::InstallerError::io(format!("Failed iterating '{}': {e}", dir.display()))
        })?;
        let path = entry.path();
        let entry_meta = std::fs::symlink_metadata(&path).map_err(|e| {
            crate::error::InstallerError::io(format!("Failed stating '{}': {e}", path.display()))
        })?;
        if entry_meta.file_type().is_symlink() || is_reparse_meta(&entry_meta) {
            return Err(crate::error::InstallerError::validation(format!(
                "Refusing symlink or junction reparse point at '{}'",
                path.display()
            )));
        }
        if entry_meta.is_dir() {
            remove_dir_all_no_reparse(&path)?;
        } else {
            clear_readonly_attribute(&path);
            std::fs::remove_file(&path).map_err(|e| {
                crate::error::InstallerError::io(format!(
                    "Failed deleting '{}': {e}",
                    path.display()
                ))
            })?;
        }
    }
    clear_readonly_attribute(dir);
    std::fs::remove_dir(dir).map_err(|e| {
        crate::error::InstallerError::io(format!("Failed removing '{}': {e}", dir.display()))
    })
}

#[cfg(windows)]
fn is_reparse_meta(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_meta(_meta: &std::fs::Metadata) -> bool {
    false
}

#[must_use]
pub fn default_current_user_install_dir() -> String {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join(APP_PRODUCT_NAME)
                .to_string_lossy()
                .to_string();
        }
    }
    r"C:\Users\User\AppData\Local\LocOps".to_string()
}

#[must_use]
pub fn default_all_users_install_dir() -> String {
    #[cfg(windows)]
    {
        known_program_files_dir()
            .join(APP_PRODUCT_NAME)
            .to_string_lossy()
            .to_string()
    }
    #[cfg(not(windows))]
    {
        r"C:\Program Files\LocOps".to_string()
    }
}

#[cfg(windows)]
pub fn harden_dll_search_path() {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    // SAFETY: Restricts implicit DLL search to System32, mitigating binary planting from Downloads/%TEMP%.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

#[cfg(not(windows))]
pub fn harden_dll_search_path() {}

#[cfg(windows)]
#[must_use]
pub fn detect_os_language() -> String {
    use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
    // SAFETY: Querying user UI LANGID with no parameters.
    let lang_id = unsafe { GetUserDefaultUILanguage() };
    let primary = lang_id & 0x03FF;
    if primary == 0x19 {
        "ru".to_string()
    } else {
        "en".to_string()
    }
}

#[cfg(not(windows))]
#[must_use]
pub fn detect_os_language() -> String {
    "en".to_string()
}

#[cfg(windows)]
pub use win32::*;

#[cfg(not(windows))]
pub use stub::*;

#[cfg(windows)]
mod win32 {
    use super::*;
    use windows::core::{Interface, GUID, PCWSTR};
    use windows::Win32::Foundation::PROPERTYKEY;
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
    use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, COINIT_MULTITHREADED, STGM_READ,
    };
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::VARIANT;
    use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink, SLGP_RAWPATH};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
        HWND, LPARAM, MAX_PATH, S_FALSE, S_OK,
    };
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_STORE_OPEN_EXISTING_FLAG,
        CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
        CERT_SYSTEM_STORE_LOCAL_MACHINE,
    };
    use windows_sys::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, GetFileSecurityW, GetSecurityDescriptorDacl,
        IsWellKnownSid, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinWorldSid,
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT, VS_FIXEDFILEINFO,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegFlushKey, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
        KEY_WOW64_64KEY, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW, SC_MANAGER_CONNECT,
        SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
        SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS,
        SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
        SERVICE_WIN32_OWN_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
        WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    };
    use windows_sys::Win32::UI::Shell::{
        SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNE_DELETE, SHCNE_UPDATEITEM, SHCNF_IDLIST,
        SHCNF_PATHW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, BringWindowToTop, EnumWindows, GetShellWindow, GetWindow,
        GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW, SetForegroundWindow,
        ShowWindow, ASFW_ANY, GW_OWNER, SW_RESTORE, SW_SHOWNORMAL, WM_CLOSE,
    };

    const PKEY_APP_USER_MODEL_ID: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID::from_u128(0x9F4C_2855_9F79_4B39_A8D0_E1D4_2DE1_D5F3),
        pid: 5,
    };

    struct ComGuard {
        uninit: bool,
    }

    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.uninit {
                // SAFETY: Matches successful `CoInitializeEx`.
                unsafe { CoUninitialize() };
            }
        }
    }

    fn init_com_sta() -> ComGuard {
        // SAFETY: STA initialization for ShellLink COM operations.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        ComGuard {
            uninit: hr.0 == S_OK || hr.0 == S_FALSE,
        }
    }

    fn init_com_mta() -> ComGuard {
        // SAFETY: MTA initialization for `INetFwPolicy2` COM operations.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        ComGuard {
            uninit: hr.0 == S_OK || hr.0 == S_FALSE,
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn normalize_path_cmp(p: &Path) -> String {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim()
            .trim_matches('"')
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }

    pub fn apply_admin_protected_program_dacl(dir: &Path) -> InstallerResult<()> {
        crate::validation::ensure_no_reparse_points(dir)?;
        if !dir.exists() {
            std::fs::create_dir_all(dir).map_err(|e| {
                crate::error::InstallerError::io(format!(
                    "Failed creating protected directory '{}': {e}",
                    dir.display()
                ))
            })?;
            crate::validation::ensure_no_reparse_points(dir)?;
        }
        apply_admin_protected_program_dacl_existing(dir)
    }

    pub fn apply_admin_protected_program_dacl_existing(path: &Path) -> InstallerResult<()> {
        crate::validation::ensure_no_reparse_points(path)?;
        // Protected DACL + Owner: Built-in Administrators owner (`S-1-5-32-544`),
        // Built-in Administrators + SYSTEM Full Control; Users & Authenticated Users Read+Execute.
        let sddl_w = to_wide_null(PROTECTED_PROGRAM_DIR_SDDL);
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut sd_size = 0u32;
        // SAFETY: `sddl_w` is NUL-terminated UTF-16 SDDL; `sd` receives a `LocalAlloc` buffer freed below.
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
            // SAFETY: Querying Win32 error immediately after failed SDDL conversion.
            let err_code = unsafe { GetLastError() };
            return Err(crate::error::InstallerError::system(format!(
                "Failed constructing protected program directory SDDL (code {err_code})"
            )));
        }

        let admin_sid_w = to_wide_null("S-1-5-32-544");
        let mut admin_sid: PSID = std::ptr::null_mut();
        // SAFETY: `admin_sid_w` is NUL-terminated UTF-16; `admin_sid` receives a `LocalAlloc` SID freed below.
        if unsafe { ConvertStringSidToSidW(admin_sid_w.as_ptr(), &mut admin_sid) } == 0
            || admin_sid.is_null()
        {
            // SAFETY: Querying Win32 error immediately after failed SID conversion and freeing `sd`.
            let err_code = unsafe { GetLastError() };
            // SAFETY: `sd` is non-null from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe { LocalFree(sd as HLOCAL) };
            return Err(crate::error::InstallerError::system(format!(
                "Failed resolving Administrators SID for ACL ownership (code {err_code})"
            )));
        }

        let mut dacl_present = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        // SAFETY: `sd` is an initialized security descriptor; reading its embedded DACL pointer.
        let ok_dacl = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok_dacl == 0 || dacl_present == 0 || dacl.is_null() {
            // SAFETY: Both `admin_sid` and `sd` are non-null `LocalAlloc` pointers.
            unsafe {
                LocalFree(admin_sid as HLOCAL);
                LocalFree(sd as HLOCAL);
            }
            return Err(crate::error::InstallerError::system(
                "Protected program SDDL descriptor is missing DACL",
            ));
        }

        let mut path_w = to_wide_null(&path.to_string_lossy());
        // SAFETY: `path_w`, `admin_sid`, and `dacl` are valid for the synchronous `SetNamedSecurityInfoW` call.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                admin_sid,
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        // SAFETY: Freeing `LocalAlloc` handles allocated above.
        unsafe {
            LocalFree(admin_sid as HLOCAL);
            LocalFree(sd as HLOCAL);
        }
        if rc != 0 {
            return Err(crate::error::InstallerError::system(format!(
                "Failed applying administrator-protected ACL on '{}' (code {rc})",
                path.display()
            )));
        }
        Ok(())
    }

    pub fn ensure_admin_only_ancestors_for_service(install_dir: &Path) -> InstallerResult<()> {
        use std::ffi::c_void;

        const FILE_WRITE_DATA: u32 = 0x0002;
        const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
        const FILE_DELETE_CHILD: u32 = 0x0040;
        const DELETE_MASK: u32 = 0x0001_0000;
        const WRITE_DAC_MASK: u32 = 0x0004_0000;
        const WRITE_OWNER_MASK: u32 = 0x0008_0000;
        const GENERIC_WRITE_MASK: u32 = 0x4000_0000;
        const GENERIC_ALL_MASK: u32 = 0x1000_0000;

        crate::validation::ensure_no_reparse_points(install_dir)?;

        let mut ancestor = install_dir.parent();
        while let Some(dir) = ancestor {
            if dir.as_os_str().is_empty() {
                break;
            }
            if !dir.exists() {
                ancestor = dir.parent();
                continue;
            }

            let is_drive_root = dir.parent().is_none();
            let dir_w = to_wide_null(&dir.to_string_lossy());
            let mut needed = 0u32;
            // SAFETY: Probing required security descriptor byte size for ancestor directory `dir_w`.
            unsafe {
                GetFileSecurityW(
                    dir_w.as_ptr(),
                    DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    0,
                    &mut needed,
                );
            }
            if needed == 0 {
                return Err(crate::error::InstallerError::system(format!(
                    "Failed inspecting ancestor permissions on '{}'",
                    dir.display()
                )));
            }
            let mut sd_buf = vec![0u8; needed as usize];
            // SAFETY: `sd_buf` is sized to `needed` bytes for receiving `SECURITY_DESCRIPTOR`.
            if unsafe {
                GetFileSecurityW(
                    dir_w.as_ptr(),
                    DACL_SECURITY_INFORMATION,
                    sd_buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            } == 0
            {
                return Err(crate::error::InstallerError::system(format!(
                    "Failed reading ancestor ACL on '{}'",
                    dir.display()
                )));
            }

            let sd = sd_buf.as_mut_ptr().cast::<c_void>() as PSECURITY_DESCRIPTOR;
            let mut dacl_present = 0i32;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut dacl_defaulted = 0i32;
            // SAFETY: `sd` is an initialized self-relative descriptor; `dacl` borrows inside `sd_buf`.
            if unsafe {
                GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
            } == 0
                || dacl_present == 0
                || dacl.is_null()
            {
                return Err(crate::error::InstallerError::validation(format!(
                    "Cannot install locops-caddy Windows service under '{}' because ancestor '{}' lacks an explicit DACL",
                    install_dir.display(),
                    dir.display()
                )));
            }

            let mut acl_info = ACL_SIZE_INFORMATION {
                AceCount: 0,
                AclBytesInUse: 0,
                AclBytesFree: 0,
            };
            // SAFETY: Reading `ACL_SIZE_INFORMATION` for valid non-null `dacl` in `sd_buf`.
            if unsafe {
                GetAclInformation(
                    dacl,
                    (&raw mut acl_info).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            } == 0
            {
                return Err(crate::error::InstallerError::system(format!(
                    "Failed inspecting ancestor ACL entries on '{}'",
                    dir.display()
                )));
            }

            let mut forbidden_mask = FILE_DELETE_CHILD
                | DELETE_MASK
                | WRITE_DAC_MASK
                | WRITE_OWNER_MASK
                | GENERIC_WRITE_MASK
                | GENERIC_ALL_MASK;
            if !is_drive_root {
                forbidden_mask |= FILE_WRITE_DATA | FILE_ADD_SUBDIRECTORY;
            }

            for idx in 0..acl_info.AceCount {
                let mut ace_ptr: *mut c_void = std::ptr::null_mut();
                // SAFETY: `idx < acl_info.AceCount`; `ace_ptr` points inside `dacl` in `sd_buf`.
                if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    continue;
                }
                // SAFETY: Inspecting leading `ACE_HEADER`; `SidStart` is accessed only after verifying `AceType == 0`.
                let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
                // Only inspect effective Allow ACEs on the ancestor itself (skip INHERIT_ONLY_ACE).
                if ace.Header.AceType != 0
                    || (u32::from(ace.Header.AceFlags) & INHERIT_ONLY_ACE) != 0
                {
                    continue;
                }
                let sid_ptr = (&raw const ace.SidStart) as PSID;
                // SAFETY: `sid_ptr` points to the trailing SID field of the allow ACE.
                let broad_non_admin = unsafe {
                    IsWellKnownSid(sid_ptr, WinWorldSid) != 0
                        || IsWellKnownSid(sid_ptr, WinAuthenticatedUserSid) != 0
                        || IsWellKnownSid(sid_ptr, WinBuiltinUsersSid) != 0
                };
                if broad_non_admin && (ace.Mask & forbidden_mask) != 0 {
                    return Err(crate::error::InstallerError::validation(format!(
                        "Cannot install locops-caddy Windows service under '{}': parent folder '{}' permits non-administrator write/rename/delete access. Use Program Files or another administrator-restricted folder.",
                        install_dir.display(),
                        dir.display()
                    )));
                }
            }

            ancestor = dir.parent();
        }
        Ok(())
    }

    pub(super) fn reg_read_sz_with_flags(
        root: HKEY,
        subkey: &str,
        name: &str,
        sam_flags: u32,
    ) -> Option<String> {
        let sub_w = to_wide_null(subkey);
        let name_w = to_wide_null(name);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: NUL-terminated UTF-16 registry lookup.
        let rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, sam_flags, &mut hkey) };
        if rc != 0 || hkey.is_null() {
            return None;
        }
        let mut val_type: u32 = 0;
        let mut byte_len: u32 = 0;
        // SAFETY: Querying registry value byte length for open `hkey` and NUL-terminated `name_w`.
        let rc_sz = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        let out = if rc_sz == 0 && val_type == REG_SZ && (2..=4096).contains(&byte_len) {
            let mut buf = vec![0u16; (byte_len as usize / 2) + 1];
            // SAFETY: `buf` byte capacity exceeds `byte_len` for receiving `REG_SZ` UTF-16 data.
            let rc_v = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    buf.as_mut_ptr().cast::<u8>(),
                    &mut byte_len,
                )
            };
            if rc_v == 0 {
                let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let s = String::from_utf16_lossy(&buf[..len])
                    .trim()
                    .trim_matches('"')
                    .to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(s)
                }
            } else {
                None
            }
        } else {
            None
        };
        // SAFETY: `hkey` was opened by `RegOpenKeyExW` above and is closed once here.
        unsafe { RegCloseKey(hkey) };
        out
    }

    pub(super) fn read_pe_file_version(exe_path: &Path) -> Option<String> {
        if !exe_path.is_file() {
            return None;
        }
        let exe_w = to_wide_null(&exe_path.to_string_lossy());
        let mut dummy_handle: u32 = 0;
        // SAFETY: Querying Win32 PE VERSIONINFO block size via dynamic System32 `version.dll`.
        let info_size = unsafe {
            crate::win_dyn::version::get_file_version_info_size_w(exe_w.as_ptr(), &mut dummy_handle)
                .unwrap_or(0)
        };
        if info_size == 0 {
            return None;
        }
        let mut buf = vec![0u8; info_size as usize];
        // SAFETY: `buf` has size `info_size` bytes to receive PE version info resource.
        let ok_info = unsafe {
            crate::win_dyn::version::get_file_version_info_w(
                exe_w.as_ptr(),
                0,
                info_size,
                buf.as_mut_ptr().cast(),
            )
        };
        if ok_info == 0 {
            return None;
        }
        let sub_w = to_wide_null("\\");
        let mut val_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut val_len: u32 = 0;
        // SAFETY: `buf` contains initialized VERSIONINFO bytes; `val_ptr` borrows into `buf`.
        let ok_query = unsafe {
            crate::win_dyn::version::ver_query_value_w(
                buf.as_ptr().cast(),
                sub_w.as_ptr(),
                &mut val_ptr,
                &mut val_len,
            )
        };
        if ok_query == 0
            || val_ptr.is_null()
            || (val_len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
        {
            return None;
        }
        // SAFETY: `VerQueryValueW` points to aligned `VS_FIXEDFILEINFO` inside `buf`.
        let fixed = unsafe { &*(val_ptr.cast::<VS_FIXEDFILEINFO>()) };
        if fixed.dwSignature != 0xFEEF_04BD {
            return None;
        }
        let major = (fixed.dwFileVersionMS >> 16) & 0xFFFF;
        let minor = fixed.dwFileVersionMS & 0xFFFF;
        let patch = (fixed.dwFileVersionLS >> 16) & 0xFFFF;
        let build = fixed.dwFileVersionLS & 0xFFFF;
        if build == 0 {
            Some(format!("{major}.{minor}.{patch}"))
        } else {
            Some(format!("{major}.{minor}.{patch}.{build}"))
        }
    }

    fn reg_write_sz(hkey: HKEY, name: &str, value: &str) -> InstallerResult<()> {
        let name_w = to_wide_null(name);
        let val_w = to_wide_null(value);
        let byte_len = (val_w.len() * std::mem::size_of::<u16>()) as u32;
        // SAFETY: `hkey` is open for write and `val_w` is NUL-terminated.
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_SZ,
                val_w.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if rc != 0 {
            Err(crate::error::InstallerError::system(format!(
                "Failed writing registry value '{name}' (code {rc})"
            )))
        } else {
            Ok(())
        }
    }

    fn reg_write_dword(hkey: HKEY, name: &str, value: u32) -> InstallerResult<()> {
        let name_w = to_wide_null(name);
        // SAFETY: `hkey` is open for write and `value` is 4 bytes (`REG_DWORD`).
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                (&raw const value).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if rc != 0 {
            Err(crate::error::InstallerError::system(format!(
                "Failed writing registry DWORD '{name}' (code {rc})"
            )))
        } else {
            Ok(())
        }
    }

    #[must_use]
    fn all_users_install_state_path() -> PathBuf {
        known_program_data_dir()
            .join(APP_PRODUCT_NAME)
            .join(INSTALL_STATE_FILENAME)
    }

    #[must_use]
    fn current_user_install_state_path() -> Option<PathBuf> {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|p| p.join(APP_BUNDLE_ID).join(INSTALL_STATE_FILENAME))
    }

    pub fn write_install_state(
        scope: InstallScope,
        install_dir: &Path,
        version: &str,
        bundled_caddy: bool,
        caddy_service: bool,
    ) -> InstallerResult<()> {
        let dir_str = normalize_dir_display(install_dir);
        let state = PersistedInstallState {
            scope,
            install_dir: dir_str,
            version: version.to_string(),
            bundled_caddy,
            caddy_service,
        };
        match scope {
            InstallScope::AllUsers => {
                let path = all_users_install_state_path();
                if let Some(parent) = path.parent() {
                    apply_admin_protected_program_dacl(parent)?;
                }
                write_install_state_file(&path, &state)?;
                if !crate::elevation::is_process_elevated() {
                    cleanup_stale_user_install_state(install_dir);
                }
            }
            InstallScope::CurrentUser => {
                if let Some(path) = current_user_install_state_path() {
                    write_install_state_file(&path, &state)?;
                }
            }
        }
        Ok(())
    }

    fn cleanup_stale_user_install_state(install_dir: &Path) {
        if let Some(cu_path) = current_user_install_state_path() {
            if let Some(stale) = read_install_state_file(&cu_path) {
                let stale_dir = PathBuf::from(stale.install_dir.trim());
                if !is_valid_installed_dir_on_disk(&stale_dir)
                    || normalize_path_cmp(&stale_dir) != normalize_path_cmp(install_dir)
                {
                    let _ = std::fs::remove_file(&cu_path);
                }
            }
        }
    }

    pub fn remove_user_install_state() {
        if let Some(cu_path) = current_user_install_state_path() {
            if std::fs::symlink_metadata(&cu_path).is_ok()
                && crate::validation::ensure_no_reparse_points(&cu_path).is_ok()
            {
                clear_readonly_attribute(&cu_path);
                let _ = std::fs::remove_file(&cu_path);
            }
        }
    }

    pub fn remove_install_state(is_all_users: bool, include_user_scope: bool) {
        if include_user_scope {
            remove_user_install_state();
        }
        if is_all_users || crate::elevation::is_process_elevated() {
            let au_path = all_users_install_state_path();
            if std::fs::symlink_metadata(&au_path).is_ok()
                && crate::validation::ensure_no_reparse_points(&au_path).is_ok()
            {
                clear_readonly_attribute(&au_path);
                let _ = std::fs::remove_file(&au_path);
            }
            if let Some(parent) = au_path.parent() {
                let _ = std::fs::remove_dir(parent);
            }
        }
    }

    #[must_use]
    pub(super) fn read_shortcut_target_exe(shortcut_path: &Path) -> Option<PathBuf> {
        if !shortcut_path.is_file() {
            return None;
        }
        let _com = init_com_sta();
        // SAFETY: Read-only COM inspection of an existing Start Menu `.lnk` target path.
        unsafe {
            let link =
                CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
            let persist = Interface::cast::<IPersistFile>(&link).ok()?;
            let lnk_w = to_wide_null(&shortcut_path.to_string_lossy());
            persist.Load(PCWSTR(lnk_w.as_ptr()), STGM_READ).ok()?;
            let mut target_buf = vec![0u16; MAX_PATH as usize + 1];
            link.GetPath(&mut target_buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
                .ok()?;
            let len = target_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(target_buf.len());
            let resolved = String::from_utf16_lossy(&target_buf[..len])
                .trim()
                .to_string();
            if resolved.is_empty() {
                None
            } else {
                Some(PathBuf::from(resolved))
            }
        }
    }

    #[must_use]
    fn detect_install_from_start_menu_shortcuts() -> Option<DetectedInstallInfo> {
        let mut roots: Vec<(PathBuf, InstallScope)> = Vec::new();
        if let Some(prog_data) = std::env::var_os("ProgramData").map(PathBuf::from) {
            roots.push((
                prog_data
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
                InstallScope::AllUsers,
            ));
        }
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            roots.push((
                appdata
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs"),
                InstallScope::CurrentUser,
            ));
        }

        for (programs, scope) in roots {
            for lnk in [
                programs.join("LocOps").join("LocOps.lnk"),
                programs.join("LocOps.lnk"),
            ] {
                let Some(target_exe) = read_shortcut_target_exe(&lnk) else {
                    continue;
                };
                let is_desktop_exe = target_exe
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case("locops-desktop.exe"));
                if !is_desktop_exe {
                    continue;
                }
                let Some(dir_path) = target_exe.parent() else {
                    continue;
                };
                if !is_valid_installed_dir_on_disk(dir_path) {
                    continue;
                }
                let version = read_pe_file_version(&target_exe);
                let bundled_caddy = dir_path.join("caddy").join("caddy.exe").is_file();
                return Some(DetectedInstallInfo {
                    scope,
                    install_dir: normalize_dir_display(dir_path),
                    version,
                    bundled_caddy,
                    caddy_service_installed: is_caddy_service_installed(),
                });
            }
        }
        None
    }

    #[must_use]
    pub fn inspect_existing_install() -> Option<DetectedInstallInfo> {
        // 1. Windows Registry (HKLM then HKCU, 64-bit view then 32-bit WOW64 view)
        for view_flag in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let sam = KEY_READ | view_flag;
            for (hive, scope) in [
                (HKEY_LOCAL_MACHINE, InstallScope::AllUsers),
                (HKEY_CURRENT_USER, InstallScope::CurrentUser),
            ] {
                let uninst_str =
                    reg_read_sz_with_flags(hive, UNINST_SUBKEY, "UninstallString", sam);
                let install_loc =
                    reg_read_sz_with_flags(hive, UNINST_SUBKEY, "InstallLocation", sam)
                        .or_else(|| reg_read_sz_with_flags(hive, APP_REG_SUBKEY, "", sam))
                        .or_else(|| {
                            uninst_str
                                .as_deref()
                                .and_then(extract_dir_from_uninstall_string)
                        });
                if uninst_str.is_some() || install_loc.is_some() {
                    if let Some(dir) = install_loc {
                        let dir_path = PathBuf::from(&dir);
                        if !is_valid_installed_dir_on_disk(&dir_path) {
                            continue;
                        }
                        let bundled_caddy = dir_path.join("caddy").join("caddy.exe").is_file();
                        let caddy_service_installed = is_caddy_service_installed();
                        let version =
                            reg_read_sz_with_flags(hive, UNINST_SUBKEY, "DisplayVersion", sam)
                                .or_else(|| {
                                    reg_read_sz_with_flags(hive, APP_REG_SUBKEY, "Version", sam)
                                })
                                .or_else(|| {
                                    read_pe_file_version(&dir_path.join("locops-desktop.exe"))
                                });
                        return Some(DetectedInstallInfo {
                            scope,
                            install_dir: normalize_dir_display(&dir_path),
                            version,
                            bundled_caddy,
                            caddy_service_installed,
                        });
                    }
                }
            }
        }

        // 2. Durable install-state.json metadata (supports any custom directory)
        if let Some(cu_state) = current_user_install_state_path() {
            let au_state = all_users_install_state_path();
            if let Some(found) = detect_install_from_state_files_with_probe(
                &au_state,
                &cu_state,
                read_pe_file_version,
                is_caddy_service_installed,
            ) {
                return Some(found);
            }
        } else {
            let au_state = all_users_install_state_path();
            if let Some(found) = detect_install_from_state_files_with_probe(
                &au_state,
                Path::new(""),
                read_pe_file_version,
                is_caddy_service_installed,
            ) {
                return Some(found);
            }
        }

        // 3. Start Menu LocOps.lnk target fallback (also covers custom install directories)
        if let Some(found) = detect_install_from_start_menu_shortcuts() {
            return Some(found);
        }

        // 4. Fallback: standard installation directories on disk
        let all_users_dir = PathBuf::from(default_all_users_install_dir());
        let current_user_dir = PathBuf::from(default_current_user_install_dir());
        detect_install_from_standard_dirs_with_probe(
            &all_users_dir,
            &current_user_dir,
            read_pe_file_version,
            is_caddy_service_installed,
        )
    }

    #[must_use]
    pub fn is_caddy_service_installed() -> bool {
        let svc_w = to_wide_null(CADDY_SERVICE_NAME);
        // SAFETY: Opening read-only SCM status handle and closing all handles.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return false;
            }
            let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_STATUS);
            let exists = !svc.is_null();
            if exists {
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(scm);
            exists
        }
    }

    #[must_use]
    pub fn is_caddy_service_running() -> bool {
        let svc_w = to_wide_null(CADDY_SERVICE_NAME);
        // SAFETY: Querying `locops-caddy` state cleanly.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return false;
            }
            let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_STATUS);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return false;
            }
            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0u32;
            let ok = QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&raw mut ssp).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            );
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            ok != 0 && ssp.dwCurrentState != SERVICE_STOPPED
        }
    }

    pub fn stop_caddy_service_sync() -> InstallerResult<bool> {
        let svc_w = to_wide_null(CADDY_SERVICE_NAME);
        // SAFETY: Querying and stopping `locops-caddy` synchronously via SCM.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(crate::error::InstallerError::system(
                    "Failed connecting to Windows Service Control Manager",
                ));
            }
            let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(false);
                }
                return Err(crate::error::InstallerError::system(format!(
                    "Failed opening service '{CADDY_SERVICE_NAME}' (code {err})"
                )));
            }

            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut needed = 0u32;
            let ok_q = QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&raw mut ssp).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            );
            if ok_q != 0 && ssp.dwCurrentState == SERVICE_STOPPED {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Ok(false);
            }

            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            while std::time::Instant::now() < deadline {
                let ok_poll = QueryServiceStatusEx(
                    svc,
                    SC_STATUS_PROCESS_INFO,
                    (&raw mut ssp).cast::<u8>(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut needed,
                );
                if ok_poll != 0 && ssp.dwCurrentState == SERVICE_STOPPED {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return Ok(true);
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }

            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            Err(crate::error::InstallerError::system(
                "Timed out waiting for locops-caddy service to stop",
            ))
        }
    }

    pub fn install_or_update_caddy_service(
        install_dir: &Path,
        start_after: bool,
    ) -> InstallerResult<()> {
        ensure_admin_only_ancestors_for_service(install_dir)?;
        let caddy_exe = install_dir.join("caddy").join("caddy.exe");
        let bootstrap_json = install_dir.join("caddy").join("caddy.bootstrap.json");
        if !caddy_exe.is_file() {
            return Err(crate::error::InstallerError::io(format!(
                "Cannot register service: missing '{}'",
                caddy_exe.display()
            )));
        }

        let cmd_line = format!(
            "\"{}\" run --config \"{}\" --resume",
            caddy_exe.display(),
            bootstrap_json.display()
        );
        let svc_w = to_wide_null(CADDY_SERVICE_NAME);
        let disp_w = to_wide_null(CADDY_SERVICE_DISPLAY);
        let bin_w = to_wide_null(&cmd_line);

        // SAFETY: Creating/updating `locops-caddy` Windows service with validated quoted paths.
        unsafe {
            let scm = OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT,
            );
            if scm.is_null() {
                return Err(crate::error::InstallerError::system(format!(
                    "Failed opening SCM to register service (code {})",
                    GetLastError()
                )));
            }

            let existing = OpenServiceW(
                scm,
                svc_w.as_ptr(),
                SERVICE_ALL_ACCESS | SERVICE_CHANGE_CONFIG,
            );
            let svc = if existing.is_null() {
                let created = CreateServiceW(
                    scm,
                    svc_w.as_ptr(),
                    disp_w.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                );
                if created.is_null() {
                    let err = GetLastError();
                    CloseServiceHandle(scm);
                    return Err(crate::error::InstallerError::system(format!(
                        "CreateServiceW('{CADDY_SERVICE_NAME}') failed (code {err})"
                    )));
                }
                created
            } else {
                let ok_cfg = ChangeServiceConfigW(
                    existing,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    bin_w.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    disp_w.as_ptr(),
                );
                if ok_cfg == 0 {
                    let err = GetLastError();
                    CloseServiceHandle(existing);
                    CloseServiceHandle(scm);
                    return Err(crate::error::InstallerError::system(format!(
                        "ChangeServiceConfigW('{CADDY_SERVICE_NAME}') failed (code {err})"
                    )));
                }
                existing
            };

            if start_after {
                let ok_start = StartServiceW(svc, 0, std::ptr::null());
                if ok_start == 0 {
                    let err = GetLastError();
                    // ERROR_SERVICE_ALREADY_RUNNING = 1056
                    if err != 1056 {
                        CloseServiceHandle(svc);
                        CloseServiceHandle(scm);
                        return Err(crate::error::InstallerError::system(format!(
                            "StartServiceW('{CADDY_SERVICE_NAME}') failed (code {err})"
                        )));
                    }
                }
            }

            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        Ok(())
    }

    pub fn start_caddy_service_if_present() -> InstallerResult<()> {
        let svc_w = to_wide_null(CADDY_SERVICE_NAME);
        // SAFETY: Starting `locops-caddy` if installed.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(crate::error::InstallerError::system(
                    "Failed opening SCM to start locops-caddy",
                ));
            }
            let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS);
            if svc.is_null() {
                CloseServiceHandle(scm);
                return Ok(());
            }
            let ok = StartServiceW(svc, 0, std::ptr::null());
            if ok == 0 {
                let err = GetLastError();
                if err != 1056 {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return Err(crate::error::InstallerError::system(format!(
                        "Failed restarting locops-caddy service (code {err})"
                    )));
                }
            }
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        Ok(())
    }

    pub fn remove_caddy_service_sync() -> InstallerResult<()> {
        let _ = stop_caddy_service_sync()?;
        let svc_w = to_wide_null(CADDY_SERVICE_NAME);
        // SAFETY: Deleting `locops-caddy` service via SCM.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return Err(crate::error::InstallerError::system(
                    "Failed opening SCM to remove locops-caddy",
                ));
            }
            let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_ALL_ACCESS);
            if svc.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(());
                }
                return Err(crate::error::InstallerError::system(format!(
                    "Failed opening locops-caddy for deletion (code {err})"
                )));
            }
            let ok = DeleteService(svc);
            let err = if ok == 0 { GetLastError() } else { 0 };
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if ok == 0
                && err != ERROR_SERVICE_DOES_NOT_EXIST
                && err != ERROR_SERVICE_MARKED_FOR_DELETE
            {
                return Err(crate::error::InstallerError::system(format!(
                    "DeleteService('{CADDY_SERVICE_NAME}') failed (code {err})"
                )));
            }
        }
        Ok(())
    }

    pub fn stop_running_processes_in_dir(install_dir: &Path) -> InstallerResult<()> {
        let target_exe = install_dir.join("locops-desktop.exe");
        let target_helper = install_dir.join("locops-helper.exe");
        let target_caddy = install_dir.join("caddy").join("caddy.exe");
        let targets = [
            normalize_path_cmp(&target_exe),
            normalize_path_cmp(&target_helper),
            normalize_path_cmp(&target_caddy),
        ];

        // 1. Politely close top-level windows belonging to matching PIDs
        let matching_pids = find_pids_matching_paths(&targets);
        if matching_pids.is_empty() {
            return Ok(());
        }

        struct EnumCtx {
            pids: Vec<u32>,
        }
        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> windows_sys::core::BOOL {
            let ctx = &*(lparam as *const EnumCtx);
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if ctx.pids.contains(&pid) {
                let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            1
        }
        let ctx = EnumCtx {
            pids: matching_pids.clone(),
        };
        // SAFETY: Posting `WM_CLOSE` to top-level windows of target install directory processes.
        unsafe {
            let _ = EnumWindows(Some(enum_cb), (&raw const ctx) as LPARAM);
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            if find_pids_matching_paths(&targets).is_empty() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        // 2. Force-terminate any straggler processes verified to match `<install_dir>\...`
        for pid in find_pids_matching_paths(&targets) {
            if pid == std::process::id() {
                continue;
            }
            // SAFETY: Terminating verified child/app binary inside `install_dir` only.
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !handle.is_null() {
                    let _ = TerminateProcess(handle, 0);
                    CloseHandle(handle);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        Ok(())
    }

    fn find_pids_matching_paths(normalized_targets: &[String]) -> Vec<u32> {
        let mut out = Vec::new();
        let current_pid = std::process::id();
        // SAFETY: Toolhelp process snapshot read-only enumeration.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap == (-1isize as _) {
                return out;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid = entry.th32ProcessID;
                    if pid != 0 && pid != current_pid {
                        if let Some(img_path) = query_process_image_path(pid) {
                            let norm = normalize_path_cmp(&img_path);
                            if normalized_targets.contains(&norm) {
                                out.push(pid);
                            }
                        }
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out
    }

    fn query_process_image_path(pid: u32) -> Option<PathBuf> {
        // SAFETY: Querying process image path with `PROCESS_QUERY_LIMITED_INFORMATION`.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            if ok != 0 && len > 0 {
                Some(PathBuf::from(String::from_utf16_lossy(
                    &buf[..len as usize],
                )))
            } else {
                None
            }
        }
    }

    pub fn write_install_registry(
        scope: InstallScope,
        install_dir: &Path,
        version: &str,
        bundled_caddy: bool,
        caddy_service: bool,
    ) -> InstallerResult<()> {
        let root = match scope {
            InstallScope::AllUsers => HKEY_LOCAL_MACHINE,
            InstallScope::CurrentUser => HKEY_CURRENT_USER,
        };
        let write_sam = KEY_WRITE | KEY_WOW64_64KEY;
        let read_sam = KEY_READ | KEY_WOW64_64KEY;

        let uninst_w = to_wide_null(UNINST_SUBKEY);
        let mut hkey: HKEY = std::ptr::null_mut();
        let mut disp = 0u32;
        // SAFETY: Creating/updating standard Windows Uninstall key in the 64-bit registry view.
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                uninst_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                write_sam,
                std::ptr::null(),
                &mut hkey,
                &mut disp,
            )
        };
        if rc != 0 || hkey.is_null() {
            return Err(crate::error::InstallerError::system(format!(
                "Failed writing Uninstall registry key (code {rc})"
            )));
        }

        let dir_str = normalize_dir_display(install_dir);
        let dir_clean_path = PathBuf::from(&dir_str);
        let desktop_exe = dir_clean_path.join("locops-desktop.exe");
        let uninstall_exe = dir_clean_path.join("uninstall.exe");
        let estimated_kb = compute_dir_size_kb(&dir_clean_path).max(16_384);

        let write_uninst_res = (|| -> InstallerResult<()> {
            reg_write_sz(hkey, "DisplayName", APP_PRODUCT_NAME)?;
            reg_write_sz(hkey, "DisplayVersion", version)?;
            reg_write_sz(hkey, "Publisher", APP_MANUFACTURER)?;
            reg_write_sz(hkey, "InstallLocation", &dir_str)?;
            reg_write_sz(
                hkey,
                "DisplayIcon",
                &format!("\"{}\"", desktop_exe.display()),
            )?;
            reg_write_sz(
                hkey,
                "UninstallString",
                &format!("\"{}\" --uninstall", uninstall_exe.display()),
            )?;
            reg_write_sz(
                hkey,
                "QuietUninstallString",
                &format!("\"{}\" --uninstall", uninstall_exe.display()),
            )?;
            reg_write_sz(hkey, "MainBinaryName", "locops-desktop.exe")?;
            reg_write_dword(hkey, "NoModify", 1)?;
            reg_write_dword(hkey, "NoRepair", 1)?;
            reg_write_dword(hkey, "EstimatedSize", estimated_kb)?;
            // SAFETY: Flushing open registry key `hkey` before closing.
            let _ = unsafe { RegFlushKey(hkey) };
            Ok(())
        })();
        // SAFETY: Closing `hkey` opened by `RegCreateKeyExW`.
        unsafe { RegCloseKey(hkey) };
        write_uninst_res?;

        let app_w = to_wide_null(APP_REG_SUBKEY);
        let mut h_app: HKEY = std::ptr::null_mut();
        // SAFETY: `app_w` is NUL-terminated UTF-16 subkey path under valid `root`.
        let rc_app = unsafe {
            RegCreateKeyExW(
                root,
                app_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                write_sam,
                std::ptr::null(),
                &mut h_app,
                &mut disp,
            )
        };
        if rc_app != 0 || h_app.is_null() {
            return Err(crate::error::InstallerError::system(format!(
                "Failed writing LocOps registry metadata (code {rc_app})"
            )));
        }
        let write_app_res = (|| -> InstallerResult<()> {
            reg_write_sz(h_app, "", &dir_str)?;
            reg_write_sz(h_app, "Version", version)?;
            reg_write_dword(h_app, "BundledCaddy", u32::from(bundled_caddy))?;
            reg_write_dword(h_app, "CaddyService", u32::from(caddy_service))?;
            // SAFETY: Flushing open registry key `h_app` before closing.
            let _ = unsafe { RegFlushKey(h_app) };
            Ok(())
        })();
        // SAFETY: Closing `h_app` opened by `RegCreateKeyExW`.
        unsafe { RegCloseKey(h_app) };
        write_app_res?;

        // Read-back verification ensures Windows did not silently redirect or drop registration.
        let verified_loc = reg_read_sz_with_flags(root, UNINST_SUBKEY, "InstallLocation", read_sam);
        let verified_ver = reg_read_sz_with_flags(root, UNINST_SUBKEY, "DisplayVersion", read_sam);
        let verified_app_loc = reg_read_sz_with_flags(root, APP_REG_SUBKEY, "", read_sam);
        let verified_app_ver = reg_read_sz_with_flags(root, APP_REG_SUBKEY, "Version", read_sam);
        if verified_loc.as_deref() != Some(dir_str.as_str())
            || verified_ver.as_deref() != Some(version)
            || verified_app_loc.as_deref() != Some(dir_str.as_str())
            || verified_app_ver.as_deref() != Some(version)
        {
            return Err(crate::error::InstallerError::system(format!(
                "Registry verification failed after writing Uninstall metadata (expected '{}' v{}, got uninst '{:?}' v{:?}, app '{:?}' v{:?})",
                dir_str, version, verified_loc, verified_ver, verified_app_loc, verified_app_ver
            )));
        }

        // Remove stale per-user registry metadata when switching to AllUsers in non-elevated context
        // (elevated workers defer per-user cleanup back to the caller process).
        if scope == InstallScope::AllUsers && !crate::elevation::is_process_elevated() {
            cleanup_stale_user_registry(install_dir);
        }

        Ok(())
    }

    fn cleanup_stale_user_registry(install_dir: &Path) {
        let read_sam = KEY_READ | KEY_WOW64_64KEY;
        let stale_cu_loc = reg_read_sz_with_flags(
            HKEY_CURRENT_USER,
            UNINST_SUBKEY,
            "InstallLocation",
            read_sam,
        )
        .or_else(|| reg_read_sz_with_flags(HKEY_CURRENT_USER, APP_REG_SUBKEY, "", read_sam));
        if let Some(cu_dir) = stale_cu_loc {
            let cu_path = PathBuf::from(&cu_dir);
            if !is_valid_installed_dir_on_disk(&cu_path)
                || normalize_path_cmp(&cu_path) != normalize_path_cmp(install_dir)
            {
                remove_user_install_registry();
            }
        }
    }

    pub fn remove_user_install_registry() {
        let uninst_w = to_wide_null(UNINST_SUBKEY);
        let app_w = to_wide_null(APP_REG_SUBKEY);
        let uninst_parent_w = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Uninstall");
        let app_parent_w = to_wide_null(r"Software\LocOps");
        let leaf_w = to_wide_null("LocOps");
        // SAFETY: Deleting only LocOps's own HKCU uninstall/metadata keys.
        unsafe {
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, uninst_w.as_ptr());
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, app_w.as_ptr());
            for (parent_w, leaf) in [(&uninst_parent_w, &leaf_w), (&app_parent_w, &leaf_w)] {
                let mut h_parent: HKEY = std::ptr::null_mut();
                if RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    parent_w.as_ptr(),
                    0,
                    KEY_WRITE | KEY_WOW64_32KEY,
                    &mut h_parent,
                ) == 0
                    && !h_parent.is_null()
                {
                    let _ = RegDeleteTreeW(h_parent, leaf.as_ptr());
                    RegCloseKey(h_parent);
                }
            }
        }
    }

    pub fn remove_install_registry(is_all_users: bool, include_user_scope: bool) {
        if include_user_scope {
            remove_user_install_registry();
        }
        if !is_all_users {
            return;
        }
        let uninst_w = to_wide_null(UNINST_SUBKEY);
        let app_w = to_wide_null(APP_REG_SUBKEY);
        let uninst_parent_w = to_wide_null(r"Software\Microsoft\Windows\CurrentVersion\Uninstall");
        let app_parent_w = to_wide_null(r"Software\LocOps");
        let leaf_w = to_wide_null("LocOps");
        // SAFETY: Deleting only LocOps's own HKLM Uninstall and metadata keys.
        unsafe {
            let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, uninst_w.as_ptr());
            let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, app_w.as_ptr());

            for (parent_w, leaf) in [(&uninst_parent_w, &leaf_w), (&app_parent_w, &leaf_w)] {
                let mut h_parent: HKEY = std::ptr::null_mut();
                if RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    parent_w.as_ptr(),
                    0,
                    KEY_WRITE | KEY_WOW64_32KEY,
                    &mut h_parent,
                ) == 0
                    && !h_parent.is_null()
                {
                    let _ = RegDeleteTreeW(h_parent, leaf.as_ptr());
                    RegCloseKey(h_parent);
                }
            }
        }
    }

    fn compute_dir_size_kb(dir: &Path) -> u32 {
        let mut total_bytes = 0u64;
        fn walk(p: &Path, total: &mut u64) {
            if let Ok(rd) = std::fs::read_dir(p) {
                for entry in rd.flatten() {
                    let ep = entry.path();
                    if let Ok(meta) = std::fs::symlink_metadata(&ep) {
                        if meta.is_dir() {
                            walk(&ep, total);
                        } else if meta.is_file() {
                            *total = total.saturating_add(meta.len());
                        }
                    }
                }
            }
        }
        walk(dir, &mut total_bytes);
        (total_bytes / 1024).min(u32::MAX as u64) as u32
    }

    pub fn create_shortcuts(
        scope: InstallScope,
        install_dir: &Path,
        create_start_menu: bool,
        create_desktop: bool,
        skip_user_profile_ops: bool,
    ) -> InstallerResult<()> {
        let target_exe = install_dir.join("locops-desktop.exe");
        let programs_dir = match scope {
            InstallScope::AllUsers => Some(known_common_programs_dir()),
            InstallScope::CurrentUser => std::env::var_os("APPDATA").map(|b| {
                PathBuf::from(b)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
            }),
        };

        // When installing AllUsers outside an elevated worker, clean stale per-user `LocOps.lnk`
        // left by older runs (never touching `LocOps (Portable).lnk`). Elevated workers defer
        // `%APPDATA%` writes to `cleanup_stale_user_artifacts_after_all_users_install`.
        if scope == InstallScope::AllUsers && !skip_user_profile_ops {
            remove_stale_per_user_start_menu_shortcuts();
        }

        if create_start_menu {
            if let Some(dir) = programs_dir {
                let lnk = dir.join("LocOps").join("LocOps.lnk");
                write_lnk_with_aumid(&lnk, &target_exe, APP_BUNDLE_ID, APP_PRODUCT_NAME)?;
            }
        }

        if create_desktop {
            let desktop = match scope {
                InstallScope::AllUsers => Some(known_public_desktop_dir()),
                InstallScope::CurrentUser => std::env::var_os("USERPROFILE")
                    .map(PathBuf::from)
                    .map(|p| p.join("Desktop")),
            };
            if let Some(d) = desktop {
                let lnk = d.join("LocOps.lnk");
                write_lnk_with_aumid(&lnk, &target_exe, APP_BUNDLE_ID, APP_PRODUCT_NAME)?;
            }
        }

        if skip_user_profile_ops {
            notify_shell_system_only(&target_exe);
        } else {
            notify_shell_icon_refresh(&target_exe);
        }
        Ok(())
    }

    fn remove_stale_per_user_start_menu_shortcuts() {
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            let user_programs = appdata
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs");
            for stale in [
                user_programs.join("LocOps.lnk"),
                user_programs.join("LocOps").join("LocOps.lnk"),
            ] {
                if std::fs::symlink_metadata(&stale).is_ok()
                    && crate::validation::ensure_no_reparse_points(&stale).is_ok()
                    && std::fs::remove_file(&stale).is_ok()
                {
                    notify_shell_delete(&stale);
                }
            }
        }
    }

    pub fn cleanup_stale_user_artifacts_after_all_users_install(install_dir: &Path) {
        remove_stale_per_user_start_menu_shortcuts();
        cleanup_stale_user_install_state(install_dir);
        cleanup_stale_user_registry(install_dir);
        notify_shell_icon_refresh(&install_dir.join("locops-desktop.exe"));
    }

    pub fn remove_user_install_metadata(install_dir_if_all_users: Option<&Path>) {
        let _ = install_dir_if_all_users;
        remove_user_install_registry();
        remove_user_install_state();
    }

    pub fn remove_user_app_data() -> InstallerResult<()> {
        for data_dir in app_data_dirs() {
            if std::fs::symlink_metadata(&data_dir).is_ok() {
                remove_dir_all_no_reparse(&data_dir)?;
            }
        }
        Ok(())
    }

    fn notify_shell_system_only(target_exe: &Path) {
        let target_w = to_wide_null(&target_exe.to_string_lossy());
        // SAFETY: Synchronously notifying Windows Shell of updated binary icon and associations.
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEITEM as i32,
                SHCNF_PATHW,
                target_w.as_ptr().cast(),
                std::ptr::null(),
            );
            SHChangeNotify(
                SHCNE_ASSOCCHANGED as i32,
                SHCNF_IDLIST,
                std::ptr::null(),
                std::ptr::null(),
            );
        }
    }

    /// Notifies Windows Explorer / Taskbar to drop stale cached icons for `target_exe`
    /// and updates any pinned Quick Launch / TaskBar `.lnk` shortcuts pointing to LocOps.
    pub fn notify_shell_icon_refresh(target_exe: &Path) {
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            let taskbar_dir = appdata
                .join("Microsoft")
                .join("Internet Explorer")
                .join("Quick Launch")
                .join("User Pinned")
                .join("TaskBar");
            if taskbar_dir.is_dir()
                && crate::validation::ensure_no_reparse_points(&taskbar_dir).is_ok()
            {
                if let Ok(entries) = std::fs::read_dir(&taskbar_dir) {
                    for entry in entries.flatten() {
                        let lnk_path = entry.path();
                        let is_lnk = lnk_path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
                        if is_lnk && crate::validation::ensure_no_reparse_points(&lnk_path).is_ok()
                        {
                            refresh_pinned_taskbar_shortcut(&lnk_path, target_exe);
                        }
                    }
                }
            }
        }

        notify_shell_system_only(target_exe);
    }

    fn refresh_pinned_taskbar_shortcut(shortcut_path: &Path, target_exe: &Path) {
        let _com = init_com_sta();
        // SAFETY: Inspecting pinned `.lnk` target and refreshing its icon location when it launches LocOps.
        unsafe {
            let Ok(link) =
                CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER)
            else {
                return;
            };
            let Ok(persist) = Interface::cast::<IPersistFile>(&link) else {
                return;
            };
            let lnk_w = to_wide_null(&shortcut_path.to_string_lossy());
            if persist.Load(PCWSTR(lnk_w.as_ptr()), STGM_READ).is_err() {
                return;
            }
            let mut target_buf = vec![0u16; MAX_PATH as usize + 1];
            if link
                .GetPath(&mut target_buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
                .is_err()
            {
                return;
            }
            let len = target_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(target_buf.len());
            let current_target = PathBuf::from(String::from_utf16_lossy(&target_buf[..len]));
            let matches_desktop = current_target
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("locops-desktop.exe"));
            if !matches_desktop {
                return;
            }

            let new_target_w = to_wide_null(&target_exe.to_string_lossy());
            let _ = link.SetPath(PCWSTR(new_target_w.as_ptr()));
            let _ = link.SetIconLocation(PCWSTR(new_target_w.as_ptr()), 0);
            if persist.Save(PCWSTR(lnk_w.as_ptr()), true).is_ok() {
                SHChangeNotify(
                    SHCNE_UPDATEITEM as i32,
                    SHCNF_PATHW,
                    lnk_w.as_ptr().cast(),
                    std::ptr::null(),
                );
            }
        }
    }

    fn remove_shortcut_candidates(candidates: Vec<PathBuf>) {
        for lnk in candidates {
            if std::fs::symlink_metadata(&lnk).is_ok()
                && crate::validation::ensure_no_reparse_points(&lnk).is_ok()
                && std::fs::remove_file(&lnk).is_ok()
            {
                notify_shell_delete(&lnk);
                if let Some(parent) = lnk.parent() {
                    if parent.file_name().is_some_and(|n| n == "LocOps") {
                        let _ = std::fs::remove_dir(parent);
                    }
                }
            }
        }
    }

    pub fn remove_user_shortcuts() {
        let mut candidates = Vec::new();
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            let p = appdata
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs");
            candidates.push(p.join("LocOps").join("LocOps.lnk"));
            candidates.push(p.join("LocOps.lnk"));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            candidates.push(profile.join("Desktop").join("LocOps.lnk"));
        }
        remove_shortcut_candidates(candidates);
    }

    pub fn remove_machine_shortcuts() {
        let p = known_common_programs_dir();
        let candidates = vec![
            p.join("LocOps").join("LocOps.lnk"),
            p.join("LocOps.lnk"),
            known_public_desktop_dir().join("LocOps.lnk"),
        ];
        remove_shortcut_candidates(candidates);
    }

    pub fn remove_shortcuts(is_all_users: bool, include_user_scope: bool) {
        if include_user_scope {
            remove_user_shortcuts();
        }
        if is_all_users {
            remove_machine_shortcuts();
        }
    }

    pub(super) fn write_lnk_with_aumid(
        shortcut_path: &Path,
        target_exe: &Path,
        aumid: &str,
        description: &str,
    ) -> InstallerResult<()> {
        if let Some(parent) = shortcut_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                crate::error::InstallerError::io(format!(
                    "Failed creating shortcut folder '{}': {e}",
                    parent.display()
                ))
            })?;
        }

        let _com = init_com_sta();
        // SAFETY: Creating `ShellLink` COM object with `IPropertyStore` AUMID and saving `.lnk`.
        unsafe {
            let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| {
                    crate::error::InstallerError::system(format!("ShellLink COM error: {e}"))
                })?;

            let target_w = to_wide_null(&target_exe.to_string_lossy());
            link.SetPath(PCWSTR(target_w.as_ptr())).map_err(|e| {
                crate::error::InstallerError::system(format!("ShellLink::SetPath failed: {e}"))
            })?;

            if let Some(work_dir) = target_exe.parent() {
                let work_w = to_wide_null(&work_dir.to_string_lossy());
                let _ = link.SetWorkingDirectory(PCWSTR(work_w.as_ptr()));
            }
            let desc_w = to_wide_null(description);
            let _ = link.SetDescription(PCWSTR(desc_w.as_ptr()));
            let _ = link.SetIconLocation(PCWSTR(target_w.as_ptr()), 0);

            let props: IPropertyStore = Interface::cast(&link).map_err(|e| {
                crate::error::InstallerError::system(format!("IPropertyStore cast failed: {e}"))
            })?;
            let pv = PROPVARIANT::from(aumid);
            props.SetValue(&PKEY_APP_USER_MODEL_ID, &pv).map_err(|e| {
                crate::error::InstallerError::system(format!("SetValue(AUMID) failed: {e}"))
            })?;
            props.Commit().map_err(|e| {
                crate::error::InstallerError::system(format!("PropertyStore::Commit failed: {e}"))
            })?;

            let persist: IPersistFile = Interface::cast(&link).map_err(|e| {
                crate::error::InstallerError::system(format!("IPersistFile cast failed: {e}"))
            })?;
            let lnk_w = to_wide_null(&shortcut_path.to_string_lossy());
            persist.Save(PCWSTR(lnk_w.as_ptr()), true).map_err(|e| {
                crate::error::InstallerError::system(format!("IPersistFile::Save failed: {e}"))
            })?;

            SHChangeNotify(
                SHCNE_UPDATEITEM as i32,
                SHCNF_PATHW,
                lnk_w.as_ptr().cast(),
                std::ptr::null(),
            );
        }
        Ok(())
    }

    #[cfg(test)]
    #[must_use]
    pub(super) fn read_lnk_aumid(shortcut_path: &Path) -> Option<String> {
        let _com = init_com_sta();
        // SAFETY: Read-only COM inspection of `PKEY_APP_USER_MODEL_ID` from `.lnk`.
        unsafe {
            let link =
                CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
            let persist = Interface::cast::<IPersistFile>(&link).ok()?;
            let lnk_w = to_wide_null(&shortcut_path.to_string_lossy());
            persist.Load(PCWSTR(lnk_w.as_ptr()), STGM_READ).ok()?;
            let props = Interface::cast::<IPropertyStore>(&link).ok()?;
            let pv = props.GetValue(&PKEY_APP_USER_MODEL_ID).ok()?;
            let val = pv.to_string();
            if val.is_empty() {
                None
            } else {
                Some(val)
            }
        }
    }

    fn notify_shell_delete(path: &Path) {
        let w = to_wide_null(&path.to_string_lossy());
        // SAFETY: Valid UTF-16 path passed synchronously to `SHChangeNotify`.
        unsafe {
            SHChangeNotify(
                SHCNE_DELETE as i32,
                SHCNF_PATHW,
                w.as_ptr().cast(),
                std::ptr::null(),
            );
        }
    }

    #[must_use]
    pub fn has_locops_firewall_rules() -> bool {
        enumerate_locops_firewall_rule_names()
            .map(|names| !names.is_empty())
            .unwrap_or(false)
    }

    pub fn remove_locops_firewall_rules() -> InstallerResult<usize> {
        let _com = init_com_mta();
        let names = enumerate_locops_firewall_rule_names()?;
        if names.is_empty() {
            return Ok(0);
        }
        // SAFETY: Enumerated rule names are removed via COM `INetFwPolicy2::get_Rules()->Remove()`.
        unsafe {
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| {
                    crate::error::InstallerError::system(format!(
                        "Failed instantiating NetFwPolicy2: {e}"
                    ))
                })?;
            let rules = policy.Rules().map_err(|e| {
                crate::error::InstallerError::system(format!(
                    "Failed obtaining firewall rules: {e}"
                ))
            })?;
            let mut removed = 0usize;
            for name in names {
                let bstr = windows::core::BSTR::from(&name);
                if rules.Remove(&bstr).is_ok() {
                    removed += 1;
                }
            }
            Ok(removed)
        }
    }

    fn enumerate_locops_firewall_rule_names() -> InstallerResult<Vec<String>> {
        let _com = init_com_mta();
        // SAFETY: Read-only COM enumeration of Windows Firewall rules via `INetFwPolicy2`.
        unsafe {
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                .map_err(|e| {
                    crate::error::InstallerError::system(format!(
                        "Failed instantiating NetFwPolicy2: {e}"
                    ))
                })?;
            let rules = policy.Rules().map_err(|e| {
                crate::error::InstallerError::system(format!("Failed reading firewall rules: {e}"))
            })?;
            let enum_unknown = rules._NewEnum().map_err(|e| {
                crate::error::InstallerError::system(format!(
                    "Failed enumerating firewall rules: {e}"
                ))
            })?;
            let enum_var: IEnumVARIANT = Interface::cast(&enum_unknown).map_err(|e| {
                crate::error::InstallerError::system(format!(
                    "Failed casting firewall enumerator: {e}"
                ))
            })?;

            let mut matched = Vec::new();
            let mut batch: [VARIANT; 1] = [VARIANT::default()];
            loop {
                let mut fetched = 0u32;
                let hr = enum_var.Next(&mut batch, &mut fetched);
                if hr.is_err() || fetched == 0 {
                    break;
                }
                if batch[0].Anonymous.Anonymous.vt == windows::Win32::System::Variant::VT_DISPATCH {
                    if let Some(disp) = batch[0].Anonymous.Anonymous.Anonymous.pdispVal.as_ref() {
                        if let Ok(rule) = Interface::cast::<
                            windows::Win32::NetworkManagement::WindowsFirewall::INetFwRule,
                        >(disp)
                        {
                            if let Ok(name_bstr) = rule.Name() {
                                let name = name_bstr.to_string();
                                if name.starts_with(LOCOPS_FIREWALL_PREFIX) {
                                    matched.push(name);
                                }
                            }
                        }
                    }
                }
                batch[0] = VARIANT::default();
            }
            Ok(matched)
        }
    }

    #[must_use]
    pub fn inspect_ca_trust_stores() -> (bool, bool) {
        (
            store_has_caddy_ca(CERT_SYSTEM_STORE_CURRENT_USER),
            store_has_caddy_ca(CERT_SYSTEM_STORE_LOCAL_MACHINE),
        )
    }

    fn store_has_caddy_ca(store_location_flag: u32) -> bool {
        let root_w = to_wide_null("Root");
        // SAFETY: Read-only enumeration of Windows Root certificate store via dynamic System32 `crypt32.dll`.
        unsafe {
            let store = crate::win_dyn::crypt32::cert_open_store(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                store_location_flag | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG,
                root_w.as_ptr().cast(),
            );
            if store.is_null() {
                return false;
            }
            let mut found = false;
            let mut ctx: *const CERT_CONTEXT = std::ptr::null();
            loop {
                ctx = crate::win_dyn::crypt32::cert_enum_certificates_in_store(store, ctx);
                if ctx.is_null() {
                    break;
                }
                if cert_subject_matches_caddy(ctx) {
                    found = true;
                    crate::win_dyn::crypt32::cert_free_certificate_context(ctx);
                    break;
                }
            }
            crate::win_dyn::crypt32::cert_close_store(store, 0);
            found
        }
    }

    pub fn revoke_ca_trust_in_stores(
        remove_user: bool,
        remove_machine: bool,
    ) -> InstallerResult<bool> {
        if remove_user {
            delete_caddy_ca_from_store(CERT_SYSTEM_STORE_CURRENT_USER)?;
        }
        if remove_machine {
            delete_caddy_ca_from_store(CERT_SYSTEM_STORE_LOCAL_MACHINE)?;
        }
        let (still_user, still_machine) = inspect_ca_trust_stores();
        Ok(!still_user && !still_machine)
    }

    fn delete_caddy_ca_from_store(store_location_flag: u32) -> InstallerResult<()> {
        let root_w = to_wide_null("Root");
        // SAFETY: Opening Root store and deleting matching `Caddy Local Authority` certs cleanly.
        unsafe {
            let store = crate::win_dyn::crypt32::cert_open_store(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                store_location_flag | CERT_STORE_OPEN_EXISTING_FLAG,
                root_w.as_ptr().cast(),
            );
            if store.is_null() {
                return Ok(());
            }

            // Collect matching duplicate contexts first so deletion never skips items
            let mut ctx: *const CERT_CONTEXT = std::ptr::null();
            let mut to_delete: Vec<*const CERT_CONTEXT> = Vec::new();
            loop {
                ctx = crate::win_dyn::crypt32::cert_enum_certificates_in_store(store, ctx);
                if ctx.is_null() {
                    break;
                }
                if cert_subject_matches_caddy(ctx) {
                    let dup = crate::win_dyn::crypt32::cert_duplicate_certificate_context(ctx);
                    if !dup.is_null() {
                        to_delete.push(dup);
                    }
                }
            }

            for item in to_delete {
                let _ = crate::win_dyn::crypt32::cert_delete_certificate_from_store(item);
            }
            crate::win_dyn::crypt32::cert_close_store(store, 0);
        }
        Ok(())
    }

    unsafe fn cert_subject_matches_caddy(ctx: *const CERT_CONTEXT) -> bool {
        let mut buf = [0u16; 512];
        let chars = crate::win_dyn::crypt32::cert_get_name_string_w(
            ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        if chars <= 1 {
            return false;
        }
        let subject = String::from_utf16_lossy(&buf[..(chars as usize - 1)]);
        subject.contains("Caddy Local Authority")
    }

    #[must_use]
    pub fn app_data_dirs() -> Vec<PathBuf> {
        let mut out = Vec::new();
        for env_key in ["APPDATA", "LOCALAPPDATA"] {
            if let Some(base) = std::env::var_os(env_key).map(PathBuf::from) {
                out.push(base.join(APP_BUNDLE_ID));
            }
        }
        out
    }

    #[must_use]
    pub fn inspect_uninstall_artifacts(install_dir: &Path) -> UninstallArtifactsInfo {
        let detected = inspect_existing_install();
        let norm_dir = normalize_path_cmp(install_dir);
        let is_all_users = detected
            .as_ref()
            .map(|d| d.scope == InstallScope::AllUsers)
            .unwrap_or_else(|| norm_dir.contains("\\program files"));
        let installed_version = detected.and_then(|d| d.version);

        let has_app_data = app_data_dirs().iter().any(|p| p.exists());
        let has_caddy_service = is_caddy_service_installed();
        let has_bundled_caddy = install_dir.join("caddy").join("caddy.exe").is_file();
        let has_firewall_rules = has_locops_firewall_rules();
        let (has_user_ca_cert, has_machine_ca_cert) = inspect_ca_trust_stores();

        UninstallArtifactsInfo {
            install_dir: install_dir.to_string_lossy().to_string(),
            is_all_users,
            installed_version,
            has_app_data,
            has_caddy_service,
            has_bundled_caddy,
            has_firewall_rules,
            has_user_ca_cert,
            has_machine_ca_cert,
        }
    }

    pub fn launch_locops_unelevated(exe_path: &Path, extra_args: &[String]) -> InstallerResult<()> {
        launch_locops_unelevated_with_pid(exe_path, extra_args).map(|_| ())
    }

    pub fn launch_locops_unelevated_with_pid(
        exe_path: &Path,
        extra_args: &[String],
    ) -> InstallerResult<Option<u32>> {
        if !crate::elevation::is_process_elevated() {
            let mut cmd = std::process::Command::new(exe_path);
            if !extra_args.is_empty() {
                cmd.args(extra_args);
            }
            let child = cmd.spawn().map_err(|e| {
                crate::error::InstallerError::io(format!(
                    "Failed launching '{}': {e}",
                    exe_path.display()
                ))
            })?;
            let pid = child.id();
            // SAFETY: Grant foreground activation permission to the freshly spawned desktop process.
            unsafe {
                let _ = AllowSetForegroundWindow(pid);
            }
            return Ok(Some(pid));
        }

        // Process is elevated (e.g. All Users install or `/P /UPDATE /R` admin):
        // Duplicate the non-elevated Explorer shell token so LocOps Desktop runs as standard user.
        if let Ok(pid) = try_launch_via_shell_token(exe_path, extra_args) {
            return Ok(Some(pid));
        }

        // Fallback: resolve %SystemRoot%\explorer.exe dynamically
        // SAFETY: Allow any spawned desktop window via Explorer fallback to take foreground.
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
        }
        let sys_root = known_system_root_dir();
        let explorer = sys_root.join("explorer.exe");
        std::process::Command::new(explorer)
            .arg(exe_path)
            .spawn()
            .map_err(|e| {
                crate::error::InstallerError::system(format!(
                    "Failed launching '{}' via explorer fallback: {e}",
                    exe_path.display()
                ))
            })?;
        Ok(None)
    }

    /// Waits briefly for a newly launched child PID to show its main window while this installer
    /// still owns Windows foreground rights, then brings that window to the foreground.
    pub fn wait_and_activate_process_window(pid: u32, max_wait: std::time::Duration) {
        if pid == 0 {
            return;
        }

        struct FindCtx {
            target_pid: u32,
            found: HWND,
        }

        unsafe extern "system" fn enum_find_cb(
            hwnd: HWND,
            lparam: LPARAM,
        ) -> windows_sys::core::BOOL {
            let ctx = &mut *(lparam as *mut FindCtx);
            let mut win_pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut win_pid);
            if win_pid == ctx.target_pid
                && IsWindowVisible(hwnd) != 0
                && GetWindow(hwnd, GW_OWNER).is_null()
            {
                ctx.found = hwnd;
                return 0;
            }
            1
        }

        let deadline = std::time::Instant::now() + max_wait;
        while std::time::Instant::now() < deadline {
            let mut ctx = FindCtx {
                target_pid: pid,
                found: std::ptr::null_mut(),
            };
            // SAFETY: Enumerating top-level windows to locate the child app's visible main HWND.
            unsafe {
                let _ = EnumWindows(Some(enum_find_cb), (&raw mut ctx) as LPARAM);
            }
            if !ctx.found.is_null() {
                // SAFETY: Grant foreground rights and raise the child window before installer exits.
                unsafe {
                    let _ = AllowSetForegroundWindow(pid);
                    let show_cmd = if IsIconic(ctx.found) != 0 {
                        SW_RESTORE
                    } else {
                        SW_SHOWNORMAL
                    };
                    let _ = ShowWindow(ctx.found, show_cmd);
                    let _ = BringWindowToTop(ctx.found);
                    let _ = SetForegroundWindow(ctx.found);
                }
                std::thread::sleep(std::time::Duration::from_millis(80));
                return;
            }

            // Stop waiting early if the spawned process already exited.
            // SAFETY: Non-blocking liveness check on the child PID.
            let exited = unsafe {
                let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
                if handle.is_null() {
                    false
                } else {
                    let wait_rc = WaitForSingleObject(handle, 0);
                    CloseHandle(handle);
                    wait_rc == 0
                }
            };
            if exited {
                return;
            }

            std::thread::sleep(std::time::Duration::from_millis(40));
        }
    }

    fn quote_windows_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
            return arg.to_string();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            } else {
                out.push_str(&"\\".repeat(backslashes));
                out.push(ch);
                backslashes = 0;
            }
        }
        out.push_str(&"\\".repeat(backslashes * 2));
        out.push('"');
        out
    }

    fn try_launch_via_shell_token(exe_path: &Path, extra_args: &[String]) -> InstallerResult<u32> {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Security::{
            DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ADJUST_DEFAULT,
            TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{
            CreateProcessWithTokenW, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION,
            STARTF_USESHOWWINDOW, STARTUPINFOW,
        };

        // SAFETY: Duplicating Explorer shell's medium-integrity primary token to drop admin privileges cleanly.
        unsafe {
            let shell_hwnd = GetShellWindow();
            if shell_hwnd.is_null() {
                return Err(crate::error::InstallerError::system(
                    "No desktop shell window",
                ));
            }
            let mut shell_pid = 0u32;
            GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
            if shell_pid == 0 {
                return Err(crate::error::InstallerError::system("Shell PID missing"));
            }

            let shell_proc = OpenProcess(PROCESS_QUERY_INFORMATION, 0, shell_pid);
            if shell_proc.is_null() {
                return Err(crate::error::InstallerError::system(
                    "OpenProcess(shell) failed",
                ));
            }

            let mut shell_token: HANDLE = std::ptr::null_mut();
            let ok_tok = OpenProcessToken(shell_proc, TOKEN_DUPLICATE, &mut shell_token);
            CloseHandle(shell_proc);
            if ok_tok == 0 || shell_token.is_null() {
                return Err(crate::error::InstallerError::system(
                    "OpenProcessToken(shell) failed",
                ));
            }

            let mut primary_token: HANDLE = std::ptr::null_mut();
            let ok_dup = DuplicateTokenEx(
                shell_token,
                TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                std::ptr::null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary_token,
            );
            CloseHandle(shell_token);
            if ok_dup == 0 || primary_token.is_null() {
                return Err(crate::error::InstallerError::system(
                    "DuplicateTokenEx failed",
                ));
            }

            let exe_w = to_wide_null(&exe_path.to_string_lossy());
            let mut cmd_str = quote_windows_arg(&exe_path.to_string_lossy());
            for a in extra_args {
                cmd_str.push(' ');
                cmd_str.push_str(&quote_windows_arg(a));
            }
            let mut cmd_w = to_wide_null(&cmd_str);
            let work_dir = exe_path.parent().unwrap_or(exe_path);
            let work_w = to_wide_null(&work_dir.to_string_lossy());

            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_SHOWNORMAL as u16;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

            let ok_spawn = CreateProcessWithTokenW(
                primary_token,
                0,
                exe_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                0,
                std::ptr::null(),
                work_w.as_ptr(),
                &si,
                &mut pi,
            );
            CloseHandle(primary_token);
            if ok_spawn == 0 {
                return Err(crate::error::InstallerError::system(
                    "CreateProcessWithTokenW failed",
                ));
            }
            let pid = pi.dwProcessId;
            let _ = AllowSetForegroundWindow(pid);
            if !pi.hThread.is_null() {
                CloseHandle(pi.hThread);
            }
            if !pi.hProcess.is_null() {
                CloseHandle(pi.hProcess);
            }
            Ok(pid)
        }
    }

    pub fn wait_for_pid_exit(pid: u32, max_wait: std::time::Duration) {
        if pid == 0 {
            return;
        }
        // SAFETY: Waiting for parent GUI uninstaller PID to terminate before deleting locked files/folder.
        unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if !handle.is_null() {
                let timeout_ms = max_wait.as_millis().min(u32::MAX as u128) as u32;
                let _ = WaitForSingleObject(handle, timeout_ms);
                CloseHandle(handle);
            }
        }
    }

    pub fn spawn_finalize_cleanup(
        install_dir: &Path,
        _is_all_users: bool,
        wait_pid: Option<u32>,
    ) -> InstallerResult<()> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
        use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

        let current_exe = std::env::current_exe().map_err(|e| {
            crate::error::InstallerError::system(format!("Failed resolving current exe: {e}"))
        })?;
        crate::validation::ensure_no_reparse_points(&current_exe)?;

        let cleanup_dir = if crate::elevation::is_process_elevated() {
            // Admin-only `%SystemRoot%\Temp\locops-cleanup-<uuid>` created atomically with a
            // protected Administrators/SYSTEM DACL whenever running elevated.
            let sys_temp = known_system_root_dir().join("Temp");
            crate::validation::ensure_no_reparse_points(&sys_temp)?;
            if !sys_temp.is_dir() {
                std::fs::create_dir_all(&sys_temp).map_err(|e| {
                    crate::error::InstallerError::io(format!(
                        "Failed ensuring elevated Temp folder '{}': {e}",
                        sys_temp.display()
                    ))
                })?;
                crate::validation::ensure_no_reparse_points(&sys_temp)?;
            }
            let dir = sys_temp.join(format!("locops-cleanup-{}", uuid::Uuid::new_v4()));
            let sddl_w = to_wide_null("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)");
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let mut sd_size = 0u32;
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
                    "Failed constructing admin-only SDDL for cleanup directory",
                ));
            }
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let dir_w = to_wide_null(&dir.to_string_lossy());
            // SAFETY: Creating directory atomically with admin-only `SECURITY_ATTRIBUTES`.
            let ok = unsafe { CreateDirectoryW(dir_w.as_ptr(), &sa) };
            let err = if ok == 0 {
                // SAFETY: Reading Win32 error immediately after failed `CreateDirectoryW`.
                unsafe { GetLastError() }
            } else {
                0
            };
            // SAFETY: `sd` is a valid non-null descriptor allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe { LocalFree(sd as HLOCAL) };
            if ok == 0 {
                return Err(crate::error::InstallerError::io(format!(
                    "Failed creating admin-restricted cleanup dir '{}' (Win32 error {err})",
                    dir.display()
                )));
            }
            dir
        } else {
            let restricted = crate::elevation::create_restricted_temp_dir("locops-cleanup-")?;
            let path = restricted.path().to_path_buf();
            // Do not delete on drop — the spawned child handles cleanup on exit
            std::mem::forget(restricted);
            path
        };

        let temp_exe = cleanup_dir.join("locops-cleanup.exe");
        std::fs::copy(&current_exe, &temp_exe).map_err(|e| {
            crate::error::InstallerError::io(format!("Failed staging final cleanup binary: {e}"))
        })?;
        let mut temp_dll: Option<PathBuf> = None;
        if let Some(src_dll) = current_exe.parent().map(|p| p.join("WebView2Loader.dll")) {
            if src_dll.is_file() {
                crate::validation::ensure_no_reparse_points(&src_dll)?;
                let dst_dll = cleanup_dir.join("WebView2Loader.dll");
                std::fs::copy(&src_dll, &dst_dll).map_err(|e| {
                    crate::error::InstallerError::io(format!(
                        "Failed staging WebView2Loader.dll for final cleanup: {e}"
                    ))
                })?;
                temp_dll = Some(dst_dll);
            }
        }

        let mut cmd = std::process::Command::new(&temp_exe);
        cmd.arg("--finalize-cleanup")
            .arg("--install-dir")
            .arg(install_dir);
        if let Some(pid) = wait_pid.filter(|&p| p > 0) {
            cmd.arg("--wait-pid").arg(pid.to_string());
        }
        cmd.spawn().map_err(|e| {
            crate::error::InstallerError::system(format!(
                "Failed launching final cleanup helper: {e}"
            ))
        })?;

        schedule_file_delete_on_reboot(&temp_exe);
        if let Some(dll_path) = temp_dll {
            schedule_file_delete_on_reboot(&dll_path);
        }
        schedule_file_delete_on_reboot(&cleanup_dir);
        Ok(())
    }

    pub fn schedule_file_delete_on_reboot(path: &Path) {
        let path_w = to_wide_null(&path.to_string_lossy());
        // SAFETY: Valid UTF-16 file path marked for OS deletion on reboot.
        unsafe {
            let _ = MoveFileExW(
                path_w.as_ptr(),
                std::ptr::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            );
        }
    }

    pub fn schedule_temp_self_cleanup_on_exit() {
        if let Ok(exe) = std::env::current_exe() {
            let is_temp_cleanup = exe
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("locops-cleanup-"));
            if !is_temp_cleanup {
                return;
            }
            let exe_w = to_wide_null(&exe.to_string_lossy());
            // SAFETY: Valid UTF-16 self temp copy path marked for OS cleanup after process exit.
            unsafe {
                let _ = MoveFileExW(
                    exe_w.as_ptr(),
                    std::ptr::null(),
                    MOVEFILE_DELAY_UNTIL_REBOOT,
                );
                if let Some(parent) = exe.parent() {
                    let parent_w = to_wide_null(&parent.to_string_lossy());
                    let _ = MoveFileExW(
                        parent_w.as_ptr(),
                        std::ptr::null(),
                        MOVEFILE_DELAY_UNTIL_REBOOT,
                    );
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod stub {
    use super::*;

    #[must_use]
    pub fn inspect_existing_install() -> Option<DetectedInstallInfo> {
        None
    }

    #[must_use]
    pub fn is_caddy_service_installed() -> bool {
        false
    }

    #[must_use]
    pub fn is_caddy_service_running() -> bool {
        false
    }

    pub fn stop_caddy_service_sync() -> InstallerResult<bool> {
        Ok(false)
    }

    pub fn install_or_update_caddy_service(
        _install_dir: &Path,
        _start_after: bool,
    ) -> InstallerResult<()> {
        Ok(())
    }

    pub fn start_caddy_service_if_present() -> InstallerResult<()> {
        Ok(())
    }

    pub fn remove_caddy_service_sync() -> InstallerResult<()> {
        Ok(())
    }

    pub fn stop_running_processes_in_dir(_install_dir: &Path) -> InstallerResult<()> {
        Ok(())
    }

    pub fn write_install_registry(
        _scope: InstallScope,
        _install_dir: &Path,
        _version: &str,
        _bundled_caddy: bool,
        _caddy_service: bool,
    ) -> InstallerResult<()> {
        Ok(())
    }

    pub fn write_install_state(
        _scope: InstallScope,
        _install_dir: &Path,
        _version: &str,
        _bundled_caddy: bool,
        _caddy_service: bool,
    ) -> InstallerResult<()> {
        Ok(())
    }

    pub fn remove_install_registry(_is_all_users: bool, _include_user_scope: bool) {}

    pub fn remove_install_state(_is_all_users: bool, _include_user_scope: bool) {}

    pub fn create_shortcuts(
        _scope: InstallScope,
        _install_dir: &Path,
        _create_start_menu: bool,
        _create_desktop: bool,
        _skip_user_profile_ops: bool,
    ) -> InstallerResult<()> {
        Ok(())
    }

    pub fn remove_user_shortcuts() {}

    pub fn remove_machine_shortcuts() {}

    pub fn remove_shortcuts(_is_all_users: bool, _include_user_scope: bool) {}

    pub fn cleanup_stale_user_artifacts_after_all_users_install(_install_dir: &Path) {}

    pub fn remove_user_install_metadata(_install_dir_if_all_users: Option<&Path>) {}

    pub fn remove_user_app_data() -> InstallerResult<()> {
        Ok(())
    }

    pub fn notify_shell_icon_refresh(_target_exe: &Path) {}

    #[must_use]
    pub fn has_locops_firewall_rules() -> bool {
        false
    }

    pub fn remove_locops_firewall_rules() -> InstallerResult<usize> {
        Ok(0)
    }

    #[must_use]
    pub fn inspect_ca_trust_stores() -> (bool, bool) {
        (false, false)
    }

    pub fn revoke_ca_trust_in_stores(
        _remove_user: bool,
        _remove_machine: bool,
    ) -> InstallerResult<bool> {
        Ok(true)
    }

    #[must_use]
    pub fn app_data_dirs() -> Vec<PathBuf> {
        Vec::new()
    }

    #[must_use]
    pub fn inspect_uninstall_artifacts(install_dir: &Path) -> UninstallArtifactsInfo {
        UninstallArtifactsInfo {
            install_dir: install_dir.to_string_lossy().to_string(),
            is_all_users: false,
            installed_version: None,
            has_app_data: false,
            has_caddy_service: false,
            has_bundled_caddy: false,
            has_firewall_rules: false,
            has_user_ca_cert: false,
            has_machine_ca_cert: false,
        }
    }

    pub fn launch_locops_unelevated(
        _exe_path: &Path,
        _extra_args: &[String],
    ) -> InstallerResult<()> {
        Ok(())
    }

    pub fn launch_locops_unelevated_with_pid(
        _exe_path: &Path,
        _extra_args: &[String],
    ) -> InstallerResult<Option<u32>> {
        Ok(None)
    }

    pub fn wait_and_activate_process_window(_pid: u32, _max_wait: std::time::Duration) {}

    pub fn apply_admin_protected_program_dacl(_dir: &Path) -> InstallerResult<()> {
        Ok(())
    }

    pub fn apply_admin_protected_program_dacl_existing(_path: &Path) -> InstallerResult<()> {
        Ok(())
    }

    pub fn ensure_admin_only_ancestors_for_service(_install_dir: &Path) -> InstallerResult<()> {
        Ok(())
    }

    pub fn wait_for_pid_exit(_pid: u32, _max_wait: std::time::Duration) {}

    pub fn spawn_finalize_cleanup(
        _install_dir: &Path,
        _is_all_users: bool,
        _wait_pid: Option<u32>,
    ) -> InstallerResult<()> {
        Ok(())
    }

    pub fn schedule_file_delete_on_reboot(_path: &Path) {}

    pub fn schedule_temp_self_cleanup_on_exit() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn installed_dir_on_disk_check_requires_locops_or_uninstaller_binary() {
        let dir = tempdir().unwrap();
        let caddy_dir = dir.path().join("caddy");
        std::fs::create_dir_all(&caddy_dir).unwrap();
        std::fs::write(caddy_dir.join("caddy.exe"), b"caddy").unwrap();
        assert!(!is_valid_installed_dir_on_disk(dir.path()));

        std::fs::write(dir.path().join("uninstall.exe"), b"uninst").unwrap();
        assert!(is_valid_installed_dir_on_disk(dir.path()));

        std::fs::remove_file(dir.path().join("uninstall.exe")).unwrap();
        std::fs::write(dir.path().join("locops-desktop.exe"), b"desktop").unwrap();
        assert!(is_valid_installed_dir_on_disk(dir.path()));
    }

    #[test]
    fn standard_dirs_fallback_requires_valid_binary_and_skips_orphaned_caddy() {
        let base = tempdir().unwrap();
        let all_users = base.path().join("ProgramFilesLocOps");
        let cur_user = base.path().join("LocalAppDataLocOps");
        std::fs::create_dir_all(all_users.join("caddy")).unwrap();
        std::fs::write(all_users.join("caddy").join("caddy.exe"), b"caddy").unwrap();
        std::fs::create_dir_all(&cur_user).unwrap();

        // Only orphaned Caddy binary present -> must NOT be detected as LocOps install
        assert!(detect_install_from_standard_dirs_with_probe(
            &all_users,
            &cur_user,
            |_| Some("0.8.4".into()),
            || true
        )
        .is_none());

        // Add locops-desktop.exe in Current User folder -> detects CurrentUser with probed PE version
        std::fs::write(cur_user.join("locops-desktop.exe"), b"exe").unwrap();
        let cu = detect_install_from_standard_dirs_with_probe(
            &all_users,
            &cur_user,
            |_| Some("0.8.2".into()),
            || false,
        )
        .expect("should detect CurrentUser installation on disk");
        assert_eq!(cu.scope, InstallScope::CurrentUser);
        assert_eq!(cu.version.as_deref(), Some("0.8.2"));
        assert!(!cu.bundled_caddy);

        // Add locops-desktop.exe in All Users folder -> prioritizes AllUsers
        std::fs::write(all_users.join("locops-desktop.exe"), b"exe").unwrap();
        let au = detect_install_from_standard_dirs_with_probe(
            &all_users,
            &cur_user,
            |_| Some("0.8.4".into()),
            || true,
        )
        .expect("should detect AllUsers installation on disk");
        assert_eq!(au.scope, InstallScope::AllUsers);
        assert_eq!(au.version.as_deref(), Some("0.8.4"));
        assert!(au.bundled_caddy);
        assert!(au.caddy_service_installed);
    }

    #[test]
    fn extracts_install_dir_from_uninstall_string_variants() {
        assert_eq!(
            extract_dir_from_uninstall_string(r#""D:\My Folder\LocOps\uninstall.exe" --uninstall"#)
                .as_deref(),
            Some(r"D:\My Folder\LocOps")
        );
        assert_eq!(
            extract_dir_from_uninstall_string(r#"D:\Apps\LocOps\uninstall.exe --uninstall"#)
                .as_deref(),
            Some(r"D:\Apps\LocOps")
        );
        assert_eq!(extract_dir_from_uninstall_string("   "), None);
    }

    #[test]
    fn state_file_detects_arbitrary_custom_install_dir_and_rejects_stale_records() {
        let base = tempdir().unwrap();
        let custom_dir = base.path().join("CustomFolder").join("LocOps");
        let au_state = base.path().join("ProgramData").join("install-state.json");
        let cu_state = base.path().join("LocalAppData").join("install-state.json");

        // Write state pointing to an empty/nonexistent custom dir -> must NOT report installed
        write_install_state_file(
            &cu_state,
            &PersistedInstallState {
                scope: InstallScope::CurrentUser,
                install_dir: custom_dir.to_string_lossy().to_string(),
                version: "0.8.4".to_string(),
                bundled_caddy: true,
                caddy_service: false,
            },
        )
        .unwrap();
        assert!(detect_install_from_state_files_with_probe(
            &au_state,
            &cu_state,
            |_| None,
            || false
        )
        .is_none());

        // Populate custom install dir with valid binary + bundled caddy -> detects custom dir
        std::fs::create_dir_all(custom_dir.join("caddy")).unwrap();
        std::fs::write(custom_dir.join("locops-desktop.exe"), b"exe").unwrap();
        std::fs::write(custom_dir.join("caddy").join("caddy.exe"), b"caddy").unwrap();

        let detected = detect_install_from_state_files_with_probe(
            &au_state,
            &cu_state,
            |_| Some("0.8.4".into()),
            || false,
        )
        .expect("custom install dir must be detected via install-state.json");
        assert_eq!(detected.scope, InstallScope::CurrentUser);
        assert_eq!(detected.version.as_deref(), Some("0.8.4"));
        assert!(detected.bundled_caddy);
        assert!(!detected.caddy_service_installed);
        assert_eq!(detected.install_dir, normalize_dir_display(&custom_dir));
    }

    #[cfg(windows)]
    #[test]
    fn win32_registry_64bit_roundtrip_writes_reads_and_cleans_up() {
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, HKEY, HKEY_CURRENT_USER, KEY_READ,
            KEY_WOW64_64KEY, KEY_WRITE, REG_OPTION_NON_VOLATILE,
        };

        let subkey = format!(r"Software\LocOps-UnitTest-{}", uuid::Uuid::new_v4());
        struct Cleanup<'a>(&'a str);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let w: Vec<u16> = self.0.encode_utf16().chain(std::iter::once(0)).collect();
                unsafe {
                    let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
                }
            }
        }
        let _guard = Cleanup(&subkey);

        let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let mut disp = 0u32;
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE | KEY_WOW64_64KEY,
                std::ptr::null(),
                &mut hkey,
                &mut disp,
            )
        };
        assert_eq!(rc, 0);
        assert!(!hkey.is_null());

        let name_w: Vec<u16> = "DisplayVersion\0".encode_utf16().collect();
        let val_w: Vec<u16> = "0.8.4\0".encode_utf16().collect();
        let rc_set = unsafe {
            windows_sys::Win32::System::Registry::RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                windows_sys::Win32::System::Registry::REG_SZ,
                val_w.as_ptr().cast(),
                (val_w.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };
        assert_eq!(rc_set, 0);

        let read_back = win32::reg_read_sz_with_flags(
            HKEY_CURRENT_USER,
            &subkey,
            "DisplayVersion",
            KEY_READ | KEY_WOW64_64KEY,
        );
        assert_eq!(read_back.as_deref(), Some("0.8.4"));
    }

    #[cfg(windows)]
    #[test]
    fn win32_pe_file_version_reads_system_pe_and_rejects_dummy() {
        let dir = tempdir().unwrap();
        let dummy = dir.path().join("not_an_exe.exe");
        std::fs::write(&dummy, b"plain text").unwrap();
        assert!(win32::read_pe_file_version(&dummy).is_none());

        let sys32 = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("System32")
            .join("kernel32.dll");
        if sys32.is_file() {
            let ver = win32::read_pe_file_version(&sys32).expect("kernel32.dll has PE version");
            assert!(ver.split('.').count() >= 3);
        }
    }

    #[cfg(windows)]
    #[test]
    fn protected_program_dir_sddl_parses_cleanly_with_win32_api() {
        use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

        let sddl_w: Vec<u16> = PROTECTED_PROGRAM_DIR_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut sd_size = 0u32;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        };
        assert_ne!(
            ok, 0,
            "PROTECTED_PROGRAM_DIR_SDDL must be valid Windows SDDL"
        );
        assert!(!sd.is_null());
        unsafe {
            LocalFree(sd as HLOCAL);
        }
    }

    #[cfg(windows)]
    #[test]
    fn win32_write_lnk_with_aumid_round_trips_without_heap_corruption() {
        let dir = tempdir().unwrap();
        let target_exe = dir.path().join("locops-desktop.exe");
        std::fs::write(&target_exe, b"stub").unwrap();

        let start_lnk = dir.path().join("StartMenu").join("LocOps.lnk");
        let desktop_lnk = dir.path().join("Desktop").join("LocOps.lnk");

        win32::write_lnk_with_aumid(&start_lnk, &target_exe, APP_BUNDLE_ID, APP_PRODUCT_NAME)
            .expect("Start Menu shortcut write must succeed without heap corruption");
        win32::write_lnk_with_aumid(&desktop_lnk, &target_exe, APP_BUNDLE_ID, APP_PRODUCT_NAME)
            .expect("Desktop shortcut write must succeed cleanly on consecutive calls");

        let expected_norm = target_exe.to_string_lossy().to_ascii_lowercase();
        for lnk in [&start_lnk, &desktop_lnk] {
            assert!(lnk.is_file(), "Expected shortcut file at {}", lnk.display());
            let read_target = win32::read_shortcut_target_exe(lnk)
                .expect("Shortcut target path should read back");
            assert_eq!(
                read_target.to_string_lossy().to_ascii_lowercase(),
                expected_norm
            );
            assert_eq!(
                win32::read_lnk_aumid(lnk).as_deref(),
                Some(APP_BUNDLE_ID),
                "Expected persisted AUMID on {}",
                lnk.display()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn service_ancestor_acl_check_accepts_program_files_and_rejects_user_writable_parent() {
        use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR,
        };

        let pf_locops = known_program_files_dir().join("LocOps");
        if known_program_files_dir().exists() {
            assert!(
                win32::ensure_admin_only_ancestors_for_service(&pf_locops).is_ok(),
                "Program Files\\LocOps ancestors should be accepted for locops-caddy service"
            );
        }

        let dir = tempdir().unwrap();
        let writable_parent = dir.path().join("UsersWritable");
        std::fs::create_dir_all(&writable_parent).unwrap();
        let sddl_w: Vec<u16> = "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;BU)\0"
            .encode_utf16()
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut sd_size = 0u32;
        let ok_sd = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        };
        assert_ne!(ok_sd, 0);
        let parent_w: Vec<u16> = writable_parent
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let ok_acl = unsafe {
            SetFileSecurityW(
                parent_w.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                sd,
            )
        };
        unsafe { LocalFree(sd as HLOCAL) };
        assert_ne!(ok_acl, 0);

        let err = win32::ensure_admin_only_ancestors_for_service(&writable_parent.join("LocOps"))
            .unwrap_err();
        assert_eq!(err.code, crate::error::InstallerErrorCode::Validation);
    }
}
