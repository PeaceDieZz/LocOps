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
        extract_dir_from_uninstall_string(r#"D:\Apps\LocOps\uninstall.exe --uninstall"#).as_deref(),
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
    assert!(
        detect_install_from_state_files_with_probe(&au_state, &cu_state, |_| None, || false)
            .is_none()
    );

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
            // SAFETY: NUL-terminated UTF-16 subkey path passed to Win32 `RegDeleteTreeW` for test cleanup.
            unsafe {
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
            }
        }
    }
    let _guard = Cleanup(&subkey);

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    let mut disp = 0u32;
    // SAFETY: NUL-terminated UTF-16 registry subkey passed to `RegCreateKeyExW` with valid out-pointers.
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
    // SAFETY: Open HKEY handle and NUL-terminated UTF-16 buffers with matching byte length passed to `RegSetValueExW`.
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
    // SAFETY: Closing the registry handle opened by `RegCreateKeyExW`.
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
    // SAFETY: NUL-terminated UTF-16 SDDL string and valid out-pointers passed to `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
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
    // SAFETY: Freeing the security descriptor buffer allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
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
        let read_target =
            win32::read_shortcut_target_exe(lnk).expect("Shortcut target path should read back");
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
    // SAFETY: NUL-terminated UTF-16 SDDL string and valid out-pointers passed to `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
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
    // SAFETY: Valid UTF-16 path and Win32-allocated security descriptor passed to `SetFileSecurityW`.
    let ok_acl = unsafe {
        SetFileSecurityW(
            parent_w.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        )
    };
    // SAFETY: Freeing the security descriptor buffer allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe { LocalFree(sd as HLOCAL) };
    assert_ne!(ok_acl, 0);

    let err = win32::ensure_admin_only_ancestors_for_service(&writable_parent.join("LocOps"))
        .unwrap_err();
    assert_eq!(err.code, crate::error::InstallerErrorCode::Validation);
}
