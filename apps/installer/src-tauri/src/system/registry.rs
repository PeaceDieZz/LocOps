use super::win32_shared::*;
use super::*;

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
pub(super) fn all_users_install_state_path() -> PathBuf {
    known_program_data_dir()
        .join(APP_PRODUCT_NAME)
        .join(INSTALL_STATE_FILENAME)
}

#[must_use]
pub(super) fn current_user_install_state_path() -> Option<PathBuf> {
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

pub(super) fn cleanup_stale_user_install_state(install_dir: &Path) {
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

pub(super) fn cleanup_stale_user_registry(install_dir: &Path) {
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
