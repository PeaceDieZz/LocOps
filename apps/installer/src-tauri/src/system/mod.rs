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
mod acl;
#[cfg(windows)]
mod firewall;
#[cfg(windows)]
mod hosts;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod registry;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod shortcuts;
#[cfg(not(windows))]
mod stub;
#[cfg(test)]
mod tests;

#[cfg(windows)]
pub use acl::*;
#[cfg(windows)]
pub use firewall::*;
#[cfg(windows)]
pub use hosts::*;
#[cfg(windows)]
pub use process::*;
#[cfg(windows)]
pub use registry::*;
#[cfg(windows)]
pub use service::*;
#[cfg(windows)]
pub use shortcuts::*;

#[cfg(not(windows))]
pub use stub::*;

#[cfg(windows)]
mod win32_shared {
    use super::*;
    pub(super) use windows::core::{Interface, GUID, PCWSTR};
    pub(super) use windows::Win32::Foundation::PROPERTYKEY;
    pub(super) use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, NetFwPolicy2,
    };
    pub(super) use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
    pub(super) use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, COINIT_MULTITHREADED, STGM_READ,
    };
    pub(super) use windows::Win32::System::Ole::IEnumVARIANT;
    pub(super) use windows::Win32::System::Variant::VARIANT;
    pub(super) use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
    pub(super) use windows::Win32::UI::Shell::{IShellLinkW, ShellLink, SLGP_RAWPATH};
    pub(super) use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_SERVICE_DOES_NOT_EXIST,
        ERROR_SERVICE_MARKED_FOR_DELETE, HLOCAL, HWND, LPARAM, MAX_PATH, S_FALSE, S_OK,
    };
    pub(super) use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    pub(super) use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_STORE_OPEN_EXISTING_FLAG,
        CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
        CERT_SYSTEM_STORE_LOCAL_MACHINE,
    };
    pub(super) use windows_sys::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, GetFileSecurityW, GetSecurityDescriptorDacl,
        IsWellKnownSid, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinWorldSid,
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID,
    };
    pub(super) use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT, VS_FIXEDFILEINFO,
    };
    pub(super) use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    pub(super) use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegFlushKey, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY,
        KEY_WOW64_64KEY, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    pub(super) use windows_sys::Win32::System::Services::{
        ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
        OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW, SC_MANAGER_CONNECT,
        SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
        SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_QUERY_STATUS,
        SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
        SERVICE_WIN32_OWN_PROCESS,
    };
    pub(super) use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
        WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    };
    pub(super) use windows_sys::Win32::UI::Shell::{
        SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNE_DELETE, SHCNE_UPDATEITEM, SHCNF_IDLIST,
        SHCNF_PATHW,
    };
    pub(super) use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, BringWindowToTop, EnumWindows, GetShellWindow, GetWindow,
        GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW, SetForegroundWindow,
        ShowWindow, ASFW_ANY, GW_OWNER, SW_RESTORE, SW_SHOWNORMAL, WM_CLOSE,
    };

    pub(super) const PKEY_APP_USER_MODEL_ID: PROPERTYKEY = PROPERTYKEY {
        fmtid: GUID::from_u128(0x9F4C_2855_9F79_4B39_A8D0_E1D4_2DE1_D5F3),
        pid: 5,
    };

    pub(super) struct ComGuard {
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

    pub(super) fn init_com_sta() -> ComGuard {
        // SAFETY: STA initialization for ShellLink COM operations.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        ComGuard {
            uninit: hr.0 == S_OK || hr.0 == S_FALSE,
        }
    }

    pub(super) fn init_com_mta() -> ComGuard {
        // SAFETY: MTA initialization for `INetFwPolicy2` COM operations.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        ComGuard {
            uninit: hr.0 == S_OK || hr.0 == S_FALSE,
        }
    }

    pub(super) fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn normalize_path_cmp(p: &Path) -> String {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim()
            .trim_matches('"')
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }
}

#[cfg(all(test, windows))]
mod win32 {
    pub(super) use super::acl::ensure_admin_only_ancestors_for_service;
    pub(super) use super::registry::{read_pe_file_version, reg_read_sz_with_flags};
    pub(super) use super::shortcuts::{
        read_lnk_aumid, read_shortcut_target_exe, write_lnk_with_aumid,
    };
}
