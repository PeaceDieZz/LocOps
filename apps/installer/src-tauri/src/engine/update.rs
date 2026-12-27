use std::path::{Path, PathBuf};

use crate::elevation::{is_process_elevated, run_elevated_worker};
use crate::error::{InstallerError, InstallerResult};
use crate::payload::{
    extract_verified_files, verify_and_read_manifest, write_uninstaller_from_payload,
};
use crate::system;
use crate::validation::{
    ensure_no_reparse_points, validate_install_directory, ElevatedWorkerPlan, ElevatedWorkerTask,
    InstallScope,
};

use super::normalize_cmp;

/// Executes unattended signed updates invoked by Tauri Updater (`/P /UPDATE /R` or `--silent-update`)
/// cleanly before WebView2 initializes.
pub fn execute_headless_update(
    installer_exe: &Path,
    install_dir_override: Option<PathBuf>,
    relaunch: bool,
    extra_args: &[String],
) -> InstallerResult<()> {
    let detected = system::inspect_existing_install();
    let install_dir = install_dir_override
        .or_else(|| detected.as_ref().map(|d| PathBuf::from(&d.install_dir)))
        .ok_or_else(|| {
            InstallerError::validation(
                "Cannot determine existing LocOps installation directory for update",
            )
        })?;
    let install_dir = validate_install_directory(&install_dir.to_string_lossy())?;
    ensure_no_reparse_points(&install_dir)?;

    let is_all_users = detected
        .as_ref()
        .filter(|d| normalize_cmp(Path::new(&d.install_dir)) == normalize_cmp(&install_dir))
        .map(|d| d.scope == InstallScope::AllUsers)
        .unwrap_or_else(|| {
            install_dir
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("\\program files")
        });
    let include_caddy = install_dir.join("caddy").join("caddy.exe").is_file();
    let lang = system::detect_os_language();

    if is_all_users && !is_process_elevated() {
        let worker_plan = ElevatedWorkerPlan {
            task: ElevatedWorkerTask::HeadlessUpdate {
                install_dir: install_dir.to_string_lossy().to_string(),
                is_all_users,
                include_caddy,
                language: lang,
            },
            caller_pid: Some(std::process::id()),
        };
        let res = run_elevated_worker(installer_exe, &worker_plan)?;
        if !res.success {
            return Err(InstallerError::system(
                res.error_message
                    .unwrap_or_else(|| "Elevated headless update failed".to_string()),
            ));
        }
    } else {
        execute_headless_update_local(installer_exe, &install_dir, is_all_users, include_caddy)?;
    }

    if relaunch {
        let target_exe = install_dir.join("locops-desktop.exe");
        if target_exe.is_file() {
            system::launch_locops_unelevated(&target_exe, extra_args)?;
        }
    }
    Ok(())
}

pub(super) fn execute_headless_update_local(
    installer_exe: &Path,
    install_dir: &Path,
    is_all_users: bool,
    include_caddy: bool,
) -> InstallerResult<()> {
    let dir = validate_install_directory(&install_dir.to_string_lossy())?;
    ensure_no_reparse_points(&dir)?;
    if is_all_users {
        system::apply_admin_protected_program_dacl(&dir)?;
    }
    let _ = verify_and_read_manifest(installer_exe)?;

    system::stop_running_processes_in_dir(&dir)?;
    let mut caddy_was_running = false;
    if include_caddy && is_process_elevated() && system::is_caddy_service_running() {
        caddy_was_running = system::stop_caddy_service_sync()?;
    }

    let manifest_res = (|| -> InstallerResult<crate::payload::PayloadManifest> {
        let m = extract_verified_files(installer_exe, &dir, include_caddy, |_, _, _| {})?;
        write_uninstaller_from_payload(installer_exe, &dir.join("uninstall.exe"))?;
        if is_all_users {
            system::apply_admin_protected_program_dacl(&dir)?;
            for rel in [
                "locops-desktop.exe",
                "locops-helper.exe",
                "uninstall.exe",
                "WebView2Loader.dll",
                "caddy/caddy.exe",
                "caddy/caddy.bootstrap.json",
            ] {
                let target = dir.join(rel);
                if target.exists() {
                    system::apply_admin_protected_program_dacl_existing(&target)?;
                }
            }
        }
        Ok(m)
    })();

    let manifest = match manifest_res {
        Ok(m) => m,
        Err(err) => {
            if caddy_was_running {
                let _ = system::start_caddy_service_if_present();
            }
            return Err(err);
        }
    };

    if caddy_was_running {
        system::start_caddy_service_if_present()?;
    }

    let scope = if is_all_users {
        InstallScope::AllUsers
    } else {
        InstallScope::CurrentUser
    };
    system::notify_shell_icon_refresh(&dir.join("locops-desktop.exe"));
    let service_installed = is_process_elevated() && system::is_caddy_service_installed();
    system::write_install_registry(
        scope,
        &dir,
        &manifest.version,
        include_caddy,
        service_installed,
    )?;
    system::write_install_state(
        scope,
        &dir,
        &manifest.version,
        include_caddy,
        service_installed,
    )?;
    Ok(())
}
