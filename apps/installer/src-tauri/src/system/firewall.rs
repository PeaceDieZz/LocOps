use super::service::is_caddy_service_installed;
use super::shortcuts::inspect_existing_install;
use super::win32_shared::*;
use super::*;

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
            crate::error::InstallerError::system(format!("Failed obtaining firewall rules: {e}"))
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
            crate::error::InstallerError::system(format!("Failed enumerating firewall rules: {e}"))
        })?;
        let enum_var: IEnumVARIANT = Interface::cast(&enum_unknown).map_err(|e| {
            crate::error::InstallerError::system(format!("Failed casting firewall enumerator: {e}"))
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

pub fn revoke_ca_trust_in_stores(remove_user: bool, remove_machine: bool) -> InstallerResult<bool> {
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
    let managed_hosts_entries = inspect_managed_hosts_count();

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
        managed_hosts_entries,
    }
}
