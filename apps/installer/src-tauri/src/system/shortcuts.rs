use super::registry::{
    all_users_install_state_path, cleanup_stale_user_install_state, cleanup_stale_user_registry,
    current_user_install_state_path, read_pe_file_version, reg_read_sz_with_flags,
};
use super::service::is_caddy_service_installed;
use super::win32_shared::*;
use super::*;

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
            let uninst_str = reg_read_sz_with_flags(hive, UNINST_SUBKEY, "UninstallString", sam);
            let install_loc = reg_read_sz_with_flags(hive, UNINST_SUBKEY, "InstallLocation", sam)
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
                            .or_else(|| read_pe_file_version(&dir_path.join("locops-desktop.exe")));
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
        if taskbar_dir.is_dir() && crate::validation::ensure_no_reparse_points(&taskbar_dir).is_ok()
        {
            if let Ok(entries) = std::fs::read_dir(&taskbar_dir) {
                for entry in entries.flatten() {
                    let lnk_path = entry.path();
                    let is_lnk = lnk_path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
                    if is_lnk && crate::validation::ensure_no_reparse_points(&lnk_path).is_ok() {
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
        let Ok(link) = CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER)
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
        let link: IShellLinkW =
            CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(|e| {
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
