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
pub fn inspect_managed_hosts_count() -> usize {
    0
}

pub fn remove_managed_hosts_block() -> InstallerResult<usize> {
    Ok(0)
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
        managed_hosts_entries: 0,
    }
}

pub fn launch_locops_unelevated(_exe_path: &Path, _extra_args: &[String]) -> InstallerResult<()> {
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
