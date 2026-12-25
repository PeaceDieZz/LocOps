//! Windows 10/11 desktop notification identity (AUMID + Start Menu shortcut) and Win32 balloon fallback.
//!
//! Ensures both portable builds (`dist-bin/locops-desktop.exe`) and future installed builds register
//! cleanly with Windows Action Center without conflicting shortcuts or overwriting an installed instance.

use std::path::{Path, PathBuf};

use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{MAX_PATH, PROPERTYKEY};
use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, STGM_READ,
};
use windows::Win32::System::Variant::VT_LPWSTR;
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink, SLGP_RAWPATH};
use windows_sys::Win32::Foundation::{S_FALSE, S_OK};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::UI::Shell::{
    SHChangeNotify, SetCurrentProcessExplicitAppUserModelID, Shell_NotifyIconW, NIF_ICON, NIF_INFO,
    NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, SHCNE_DELETE, SHCNE_UPDATEITEM,
    SHCNF_PATHW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, LoadIconW, LoadImageW, HICON, IDI_APPLICATION, IMAGE_ICON, LR_DEFAULTSIZE,
    LR_LOADFROMFILE,
};

use super::to_wide_null;

/// Resolved Windows AppUserModelID and shortcut metadata for the running executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsAumidRegistration {
    pub aumid: String,
    pub display_name: String,
    pub is_portable_isolated: bool,
    pub shortcut_path: Option<PathBuf>,
}

const PKEY_APP_USER_MODEL_ID: PROPERTYKEY = PROPERTYKEY {
    fmtid: GUID::from_u128(0x9F4C_2855_9F79_4B39_A8D0_E1D4_2DE1_D5F3),
    pid: 5,
};

struct ComApartmentGuard {
    should_uninit: bool,
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Matches a successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

fn ensure_sta_com() -> ComApartmentGuard {
    // SAFETY: Standard STA initialization on current thread with null reserved param.
    let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let code = hr.0;
    ComApartmentGuard {
        should_uninit: code == S_OK || code == S_FALSE,
    }
}

/// Returns `true` when `exe_path` appears to live inside a standard Windows installer location.
#[must_use]
pub fn is_installed_exe_location(exe_path: &Path) -> bool {
    let normalized = exe_path.to_string_lossy().to_ascii_lowercase();
    if normalized.contains("\\program files\\")
        || normalized.contains("\\program files (x86)\\")
        || normalized.contains("\\appdata\\local\\programs\\")
        || normalized.contains("\\appdata\\local\\locops\\")
    {
        return true;
    }

    exe_path
        .parent()
        .is_some_and(|dir| dir.join("uninstall.exe").is_file())
}

fn normalize_path_cmp(path: &Path) -> String {
    let s = path.to_string_lossy().trim().to_ascii_lowercase();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn read_shortcut_target(shortcut_path: &Path) -> Option<PathBuf> {
    if !shortcut_path.is_file() {
        return None;
    }
    let _com = ensure_sta_com();
    // SAFETY: Creating standard `ShellLink` COM class and querying `IPersistFile`.
    let link: IShellLinkW =
        unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()? };
    let persist: IPersistFile = windows::core::Interface::cast(&link).ok()?;
    let wide_path = to_wide_null(&shortcut_path.to_string_lossy());
    // SAFETY: `wide_path` is NUL-terminated UTF-16; COM `IPersistFile::Load` reads from it synchronously.
    unsafe {
        persist.Load(PCWSTR(wide_path.as_ptr()), STGM_READ).ok()?;
    }

    let mut target_buf = vec![0u16; MAX_PATH as usize + 1];
    // SAFETY: `target_buf` is a mutable UTF-16 buffer of size `MAX_PATH + 1`; `GetPath` writes at most that many code units.
    unsafe {
        link.GetPath(&mut target_buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
            .ok()?;
    }
    let len = target_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(target_buf.len());
    let target_str = String::from_utf16_lossy(&target_buf[..len]);
    let trimmed = target_str.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn read_shortcut_aumid(shortcut_path: &Path) -> Option<String> {
    if !shortcut_path.is_file() {
        return None;
    }
    let _com = ensure_sta_com();
    // SAFETY: Loading shortcut `IPropertyStore` read-only.
    let link: IShellLinkW =
        unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()? };
    let persist: IPersistFile = windows::core::Interface::cast(&link).ok()?;
    let wide_path = to_wide_null(&shortcut_path.to_string_lossy());
    // SAFETY: `wide_path` is NUL-terminated UTF-16; `IPersistFile::Load` reads it synchronously.
    unsafe {
        persist.Load(PCWSTR(wide_path.as_ptr()), STGM_READ).ok()?;
    }
    let props: IPropertyStore = windows::core::Interface::cast(&link).ok()?;
    // SAFETY: `PKEY_APP_USER_MODEL_ID` is a static COM property key; `GetValue` initializes `PROPVARIANT` cleared on drop.
    let val = unsafe { props.GetValue(&PKEY_APP_USER_MODEL_ID).ok()? };
    // SAFETY: Reading the initialized `PROPVARIANT` union only when `vt == VT_LPWSTR` and checking for null before decoding.
    unsafe {
        if val.Anonymous.Anonymous.vt == VT_LPWSTR {
            let pwstr = val.Anonymous.Anonymous.Anonymous.pwszVal;
            if pwstr.is_null() {
                None
            } else {
                let s = pwstr.to_string().ok().unwrap_or_default();
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
        } else {
            let fallback = val.to_string();
            let trimmed = fallback.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    }
}

fn read_shortcut_icon_location(shortcut_path: &Path) -> Option<(PathBuf, i32)> {
    if !shortcut_path.is_file() {
        return None;
    }
    let _com = ensure_sta_com();
    // SAFETY: Reading icon location from an existing Start Menu `.lnk` shortcut via `IShellLinkW`.
    let link: IShellLinkW =
        unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()? };
    let persist: IPersistFile = windows::core::Interface::cast(&link).ok()?;
    let wide_path = to_wide_null(&shortcut_path.to_string_lossy());
    // SAFETY: `wide_path` is NUL-terminated UTF-16; `IPersistFile::Load` reads it synchronously.
    unsafe {
        persist.Load(PCWSTR(wide_path.as_ptr()), STGM_READ).ok()?;
    }

    let mut icon_buf = vec![0u16; MAX_PATH as usize + 1];
    let mut icon_idx: i32 = 0;
    // SAFETY: `icon_buf` is a mutable UTF-16 buffer of size `MAX_PATH + 1` and `icon_idx` is a valid out pointer.
    unsafe {
        link.GetIconLocation(&mut icon_buf, &mut icon_idx).ok()?;
    }
    let len = icon_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(icon_buf.len());
    let icon_str = String::from_utf16_lossy(&icon_buf[..len]);
    let trimmed = icon_str.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some((PathBuf::from(trimmed), icon_idx))
    }
}

fn is_valid_win32_icon_source(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    matches!(
        path.extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_ascii_lowercase())
            .as_deref(),
        Some("ico" | "exe" | "dll")
    )
}

fn write_start_menu_shortcut(
    shortcut_path: &Path,
    target_exe: &Path,
    aumid: &str,
    description: &str,
    shortcut_icon_ico: Option<&Path>,
) -> Result<(), String> {
    if let Some(parent) = shortcut_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed creating Start Menu folder '{}': {e}",
                parent.display()
            )
        })?;
    }

    let _com = ensure_sta_com();
    // SAFETY: Creating `ShellLink` COM object on STA thread and writing shortcut properties atomically.
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("CoCreateInstance(ShellLink) failed: {e}"))?;

        let target_w = to_wide_null(&target_exe.to_string_lossy());
        link.SetPath(PCWSTR(target_w.as_ptr()))
            .map_err(|e| format!("IShellLinkW::SetPath failed: {e}"))?;

        if let Some(work_dir) = target_exe.parent() {
            let work_w = to_wide_null(&work_dir.to_string_lossy());
            let _ = link.SetWorkingDirectory(PCWSTR(work_w.as_ptr()));
        }

        let desc_w = to_wide_null(description);
        let _ = link.SetDescription(PCWSTR(desc_w.as_ptr()));

        let icon_target = shortcut_icon_ico
            .filter(|p| is_valid_win32_icon_source(p))
            .unwrap_or(target_exe);
        let icon_w = to_wide_null(&icon_target.to_string_lossy());
        let _ = link.SetIconLocation(PCWSTR(icon_w.as_ptr()), 0);

        let props: IPropertyStore = windows::core::Interface::cast(&link)
            .map_err(|e| format!("Cast ShellLink -> IPropertyStore failed: {e}"))?;
        let pv = PROPVARIANT::from(aumid);
        props
            .SetValue(&PKEY_APP_USER_MODEL_ID, &pv)
            .map_err(|e| format!("IPropertyStore::SetValue(AUMID) failed: {e}"))?;
        props
            .Commit()
            .map_err(|e| format!("IPropertyStore::Commit failed: {e}"))?;

        let persist: IPersistFile = windows::core::Interface::cast(&link)
            .map_err(|e| format!("Cast ShellLink -> IPersistFile failed: {e}"))?;
        let shortcut_w = to_wide_null(&shortcut_path.to_string_lossy());
        persist
            .Save(PCWSTR(shortcut_w.as_ptr()), true)
            .map_err(|e| format!("IPersistFile::Save failed: {e}"))?;

        // Notify Explorer / Start Menu so updated shortcut icons render immediately without relogin.
        SHChangeNotify(
            SHCNE_UPDATEITEM as i32,
            SHCNF_PATHW,
            shortcut_w.as_ptr().cast(),
            std::ptr::null(),
        );
    }

    Ok(())
}

fn write_hkcu_aumid_registry(
    aumid: &str,
    display_name: &str,
    icon_path: Option<&Path>,
) -> Result<(), String> {
    let subkey = format!(r"Software\Classes\AppUserModelId\{aumid}");
    let subkey_w = to_wide_null(&subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    let mut disp: u32 = 0;

    // SAFETY: `subkey_w` is NUL-terminated UTF-16 and `hkey` receives an owned registry key closed below.
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            &mut disp,
        )
    };
    if rc != 0 || hkey.is_null() {
        return Err(format!("RegCreateKeyExW failed for '{subkey}' (code {rc})"));
    }

    let write_sz = |name: &str, val: &str| -> Result<(), String> {
        let name_w = to_wide_null(name);
        let val_w = to_wide_null(val);
        let byte_len = (val_w.len() * std::mem::size_of::<u16>()) as u32;
        // SAFETY: `hkey` is open; `name_w` and `val_w` are NUL-terminated UTF-16 slices.
        let res = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_SZ,
                val_w.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if res != 0 {
            Err(format!("RegSetValueExW('{name}') failed (code {res})"))
        } else {
            Ok(())
        }
    };

    let res = (|| -> Result<(), String> {
        write_sz("DisplayName", display_name)?;
        if let Some(icon) = icon_path.filter(|p| p.is_file()) {
            write_sz("IconUri", &icon.to_string_lossy())?;
        }
        let show_name = to_wide_null("ShowInSettings");
        let show_val: u32 = 1;
        // SAFETY: `hkey` is open and `show_val` is 4 bytes matching `REG_DWORD`.
        let dword_rc = unsafe {
            RegSetValueExW(
                hkey,
                show_name.as_ptr(),
                0,
                REG_DWORD,
                (&raw const show_val).cast::<u8>(),
                std::mem::size_of::<u32>() as u32,
            )
        };
        if dword_rc != 0 {
            return Err(format!(
                "RegSetValueExW('ShowInSettings') failed (code {dword_rc})"
            ));
        }
        Ok(())
    })();

    // SAFETY: `hkey` was opened by `RegCreateKeyExW`.
    unsafe { RegCloseKey(hkey) };
    res
}

/// Chooses active AUMID & Start Menu shortcut without clobbering an installed copy of LocOps.
///
/// Non-installed (portable) builds always use an isolated `.portable` AUMID and `LocOps (Portable).lnk`
/// shortcut so they never hijack the canonical Start Menu `LocOps.lnk` shortcut if an installer is
/// run later.
pub(crate) fn resolve_identity_decision(
    current_exe: &Path,
    base_aumid: &str,
    base_display_name: &str,
    user_programs_dir: Option<&Path>,
    _existing_installed_targets: &[PathBuf],
) -> (String, String, Option<PathBuf>, bool) {
    let current_is_installed = is_installed_exe_location(current_exe);

    if current_is_installed {
        return (
            base_aumid.to_string(),
            base_display_name.to_string(),
            None,
            false,
        );
    }

    let aumid = format!("{base_aumid}.portable");
    let display = format!("{base_display_name} (Portable)");
    let shortcut = user_programs_dir.map(|d| d.join(format!("{display}.lnk")));
    (aumid, display, shortcut, true)
}

/// Registers the process AUMID, HKCU notification metadata, and idempotent Start Menu shortcut on Windows.
///
/// Pass a `.ico`/`.exe` path in `shortcut_icon_ico` (used for `IShellLinkW::SetIconLocation`, which rejects `.png`)
/// and an optional `.png`/`.ico` path in `toast_icon_png` (used for HKCU `AppUserModelId\...\IconUri`).
pub fn register_windows_aumid(
    base_aumid: &str,
    display_name: &str,
    shortcut_icon_ico: Option<&Path>,
    toast_icon_png: Option<&Path>,
) -> Result<WindowsAumidRegistration, String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("Failed resolving current_exe: {e}"))?;

    let appdata_programs = std::env::var_os("APPDATA").map(PathBuf::from).map(|p| {
        p.join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
    });
    let programdata_programs = std::env::var_os("ProgramData").map(PathBuf::from).map(|p| {
        p.join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
    });

    let mut existing_targets = Vec::new();
    for dir in [programdata_programs.as_ref(), appdata_programs.as_ref()]
        .into_iter()
        .flatten()
    {
        for candidate in [
            dir.join(format!("{display_name}.lnk")),
            dir.join(display_name).join(format!("{display_name}.lnk")),
        ] {
            if let Some(target) = read_shortcut_target(&candidate) {
                existing_targets.push(target);
            }
        }
    }

    let (active_aumid, active_display_name, shortcut_opt, is_portable_isolated) =
        resolve_identity_decision(
            &current_exe,
            base_aumid,
            display_name,
            appdata_programs.as_deref(),
            &existing_targets,
        );

    // When running from an installed copy, clean up any stale per-user canonical shortcut
    // left behind by an older portable run so Start Menu resolution points to the installer target.
    if is_installed_exe_location(&current_exe) {
        if let Some(ref programs_dir) = appdata_programs {
            let stale_user_lnk = programs_dir.join(format!("{display_name}.lnk"));
            if let Some(target) = read_shortcut_target(&stale_user_lnk) {
                if !is_installed_exe_location(&target)
                    && normalize_path_cmp(&target) != normalize_path_cmp(&current_exe)
                    && std::fs::remove_file(&stale_user_lnk).is_ok()
                {
                    let lnk_w = to_wide_null(&stale_user_lnk.to_string_lossy());
                    // SAFETY: `lnk_w` is NUL-terminated UTF-16 passed synchronously to `SHChangeNotify`.
                    unsafe {
                        SHChangeNotify(
                            SHCNE_DELETE as i32,
                            SHCNF_PATHW,
                            lnk_w.as_ptr().cast(),
                            std::ptr::null(),
                        );
                    }
                }
            }
        }
    }

    let wide_aumid = to_wide_null(&active_aumid);
    // SAFETY: `wide_aumid` is NUL-terminated UTF-16.
    let hr = unsafe { SetCurrentProcessExplicitAppUserModelID(wide_aumid.as_ptr()) };
    if hr != 0 {
        tracing::warn!(hresult = hr, aumid = %active_aumid, "SetCurrentProcessExplicitAppUserModelID returned non-zero HRESULT");
    }

    let registry_icon = toast_icon_png
        .filter(|p| p.is_file())
        .or_else(|| shortcut_icon_ico.filter(|p| p.is_file()));
    write_hkcu_aumid_registry(&active_aumid, &active_display_name, registry_icon)?;

    if let Some(ref shortcut_path) = shortcut_opt {
        let existing_target = read_shortcut_target(shortcut_path);
        let existing_aumid = read_shortcut_aumid(shortcut_path);
        let existing_icon = read_shortcut_icon_location(shortcut_path);
        let expected_icon = shortcut_icon_ico
            .filter(|p| is_valid_win32_icon_source(p))
            .unwrap_or(&current_exe);
        let needs_write = existing_target
            .as_ref()
            .is_none_or(|t| normalize_path_cmp(t) != normalize_path_cmp(&current_exe))
            || existing_aumid.as_deref() != Some(active_aumid.as_str())
            || existing_icon.as_ref().is_none_or(|(p, idx)| {
                normalize_path_cmp(p) != normalize_path_cmp(expected_icon) || *idx != 0
            });

        if needs_write {
            if let Err(err) = write_start_menu_shortcut(
                shortcut_path,
                &current_exe,
                &active_aumid,
                &active_display_name,
                shortcut_icon_ico,
            ) {
                tracing::warn!(
                    shortcut = %shortcut_path.display(),
                    error = %err,
                    "Failed updating Start Menu shortcut for Windows notifications"
                );
            }
        }
    }

    Ok(WindowsAumidRegistration {
        aumid: active_aumid,
        display_name: active_display_name,
        is_portable_isolated,
        shortcut_path: shortcut_opt,
    })
}

fn copy_wide_trunc(dst: &mut [u16], text: &str) {
    if dst.is_empty() {
        return;
    }
    let mut idx = 0usize;
    let max_chars = dst.len() - 1;
    for unit in text.encode_utf16() {
        if idx >= max_chars {
            break;
        }
        dst[idx] = unit;
        idx += 1;
    }
    dst[idx] = 0;
}

/// Fallback Win32 notification balloon via `Shell_NotifyIconW` (`NIF_INFO`) when WinRT toast fails.
pub fn send_windows_balloon_fallback(
    title: &str,
    body: &str,
    icon_ico_path: Option<&Path>,
) -> Result<(), String> {
    let icon_id = std::process::id() ^ 0x4C4F_4350;
    // SAFETY: Zero-initialized `NOTIFYICONDATAW` with `cbSize` set cleanly.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.uID = icon_id;
    nid.uFlags = NIF_INFO | NIF_ICON | NIF_TIP;
    nid.dwInfoFlags = NIIF_INFO;

    let mut custom_hicon_addr: usize = 0;
    if let Some(ico) = icon_ico_path.filter(|p| is_valid_win32_icon_source(p)) {
        let wide_ico = to_wide_null(&ico.to_string_lossy());
        // SAFETY: Loading icon resource from validated `.ico`/`.exe` file; handle is destroyed after cleanup.
        let handle = unsafe {
            LoadImageW(
                std::ptr::null_mut(),
                wide_ico.as_ptr(),
                IMAGE_ICON,
                0,
                0,
                LR_LOADFROMFILE | LR_DEFAULTSIZE,
            )
        };
        if !handle.is_null() {
            nid.hIcon = handle as HICON;
            custom_hicon_addr = handle as usize;
        }
    }
    if nid.hIcon.is_null() {
        // SAFETY: Loading stock `IDI_APPLICATION` icon requires no destroy call.
        nid.hIcon = unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) };
    }
    copy_wide_trunc(&mut nid.szTip, "LocOps");
    copy_wide_trunc(&mut nid.szInfoTitle, title);
    copy_wide_trunc(&mut nid.szInfo, body);

    // SAFETY: `nid` points to a stack `NOTIFYICONDATAW` valid for the synchronous `Shell_NotifyIconW` call.
    let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
    if ok == 0 {
        if custom_hicon_addr != 0 {
            // SAFETY: Cleaning up failed custom HICON loaded above via `LoadImageW`.
            unsafe {
                DestroyIcon(custom_hicon_addr as HICON);
            }
        }
        return Err("Shell_NotifyIconW(NIM_ADD) balloon notification failed".to_string());
    }

    // Remove the temporary fallback notify icon after Action Center captures the notification.
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(7));
        // SAFETY: `NOTIFYICONDATAW` is a plain C struct where all-zero initialization is valid before setting `cbSize`.
        let mut del_nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        del_nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        del_nid.uID = icon_id;
        // SAFETY: Valid `NOTIFYICONDATAW` cleanup call and custom `DestroyIcon` match.
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &del_nid);
            if custom_hicon_addr != 0 {
                DestroyIcon(custom_hicon_addr as HICON);
            }
        }
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_portable_vs_installed_identity_resolution() {
        let dir = tempfile::tempdir().expect("tempdir");
        let programs_dir = dir.path().join("Programs");
        let portable_exe = dir.path().join("dist-bin").join("locops-desktop.exe");
        std::fs::create_dir_all(portable_exe.parent().unwrap()).unwrap();
        std::fs::write(&portable_exe, b"").unwrap();

        // 1. Portable executable always receives isolated .portable identity even if no installer is present
        let (aumid, name, shortcut, isolated) = resolve_identity_decision(
            &portable_exe,
            "com.locops.desktop",
            "LocOps",
            Some(&programs_dir),
            &[],
        );
        assert_eq!(aumid, "com.locops.desktop.portable");
        assert_eq!(name, "LocOps (Portable)");
        assert!(isolated);
        assert_eq!(shortcut, Some(programs_dir.join("LocOps (Portable).lnk")));

        // 2. Installed executables receive canonical identity and do not create a portable shortcut
        let installed_exe = dir
            .path()
            .join("AppData")
            .join("Local")
            .join("LocOps")
            .join("locops-desktop.exe");
        let (inst_aumid, inst_name, inst_shortcut, inst_isolated) = resolve_identity_decision(
            &installed_exe,
            "com.locops.desktop",
            "LocOps",
            Some(&programs_dir),
            &[],
        );
        assert_eq!(inst_aumid, "com.locops.desktop");
        assert_eq!(inst_name, "LocOps");
        assert!(!inst_isolated);
        assert!(inst_shortcut.is_none());

        // 2. Installed copy exists under Program Files -> portable isolates itself cleanly
        let installed_fake_path = PathBuf::from(r"C:\Program Files\LocOps\locops-desktop.exe");
        assert!(is_installed_exe_location(&installed_fake_path));
        let per_user_nsis_path =
            PathBuf::from(r"C:\Users\Alice\AppData\Local\LocOps\locops-desktop.exe");
        assert!(is_installed_exe_location(&per_user_nsis_path));
        assert!(!is_installed_exe_location(&portable_exe));

        // Sibling uninstall.exe also identifies an installed copy cleanly
        let uninstaller_dir = dir.path().join("custom-install");
        std::fs::create_dir_all(&uninstaller_dir).unwrap();
        let uninstaller_exe = uninstaller_dir.join("locops-desktop.exe");
        std::fs::write(&uninstaller_exe, b"").unwrap();
        std::fs::write(uninstaller_dir.join("uninstall.exe"), b"").unwrap();
        assert!(is_installed_exe_location(&uninstaller_exe));
        // Simulate existing installed exe using tempdir path containing `\Program Files\`
        let sim_installed = dir
            .path()
            .join("Program Files")
            .join("LocOps")
            .join("locops-desktop.exe");
        std::fs::create_dir_all(sim_installed.parent().unwrap()).unwrap();
        std::fs::write(&sim_installed, b"").unwrap();

        let (iso_aumid, iso_name, iso_shortcut, is_iso) = resolve_identity_decision(
            &portable_exe,
            "com.locops.desktop",
            "LocOps",
            Some(&programs_dir),
            &[sim_installed],
        );
        assert_eq!(iso_aumid, "com.locops.desktop.portable");
        assert_eq!(iso_name, "LocOps (Portable)");
        assert!(is_iso);
        assert_eq!(
            iso_shortcut,
            Some(programs_dir.join("LocOps (Portable).lnk"))
        );
    }

    #[test]
    fn test_write_and_read_start_menu_shortcut_aumid_does_not_corrupt_heap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let shortcut_path = dir.path().join("Programs").join("LocOps (Portable).lnk");
        let target_exe = std::env::current_exe().expect("current_exe");
        let aumid = "com.locops.desktop.test.aumid";

        write_start_menu_shortcut(&shortcut_path, &target_exe, aumid, "LocOps Test", None)
            .expect("first write_start_menu_shortcut should succeed");
        // Write a second time to catch any allocator/PROPVARIANT cleanup corruption across calls.
        write_start_menu_shortcut(&shortcut_path, &target_exe, aumid, "LocOps Test", None)
            .expect("second write_start_menu_shortcut should succeed");

        assert!(shortcut_path.is_file());
        assert_eq!(read_shortcut_aumid(&shortcut_path).as_deref(), Some(aumid));
    }
}
