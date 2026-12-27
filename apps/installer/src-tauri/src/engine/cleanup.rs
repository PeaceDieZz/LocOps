use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{InstallerError, InstallerResult};
use crate::system;
use crate::validation::{
    ensure_no_reparse_points, validate_install_directory, ElevatedWorkerPlan, ElevatedWorkerResult,
    ElevatedWorkerTask,
};

use super::install::execute_install_local;
use super::uninstall::execute_uninstall_local;
use super::update::execute_headless_update_local;

/// Runs detached after the uninstall UI finishes so `<install_dir>\uninstall.exe` and the empty
/// `<install_dir>` folder can be removed cleanly as soon as the GUI process exits.
pub fn execute_finalize_cleanup(install_dir: &Path, wait_pid: Option<u32>) {
    let Ok(valid_dir) = validate_install_directory(&install_dir.to_string_lossy()) else {
        return;
    };
    if ensure_no_reparse_points(&valid_dir).is_err() {
        return;
    }

    if let Some(pid) = wait_pid {
        system::wait_for_pid_exit(pid, std::time::Duration::from_secs(300));
    }

    // Re-verify after waiting for parent exit so a post-wait junction swap cannot redirect cleanup.
    if ensure_no_reparse_points(&valid_dir).is_err() {
        return;
    }

    finalize_cleanup_in_dir(&valid_dir);
    system::schedule_temp_self_cleanup_on_exit();
}

fn is_non_reparse_file(path: &Path) -> bool {
    ensure_no_reparse_points(path).is_ok() && fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

fn is_non_reparse_dir(path: &Path) -> bool {
    ensure_no_reparse_points(path).is_ok() && fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

fn finalize_cleanup_in_dir(valid_dir: &Path) {
    if !is_non_reparse_dir(valid_dir) {
        return;
    }
    let uninst = valid_dir.join("uninstall.exe");
    let wv2_dll = valid_dir.join("WebView2Loader.dll");
    let desktop_exists = fs::symlink_metadata(valid_dir.join("locops-desktop.exe")).is_ok();
    for _ in 0..60 {
        if ensure_no_reparse_points(valid_dir).is_err() {
            return;
        }
        if is_non_reparse_file(&uninst) {
            system::clear_readonly_attribute(&uninst);
        }
        let uninst_done = ensure_no_reparse_points(&uninst).is_err()
            || fs::symlink_metadata(&uninst).is_err()
            || (is_non_reparse_file(&uninst) && fs::remove_file(&uninst).is_ok());

        if !desktop_exists && is_non_reparse_file(&wv2_dll) {
            system::clear_readonly_attribute(&wv2_dll);
        }
        let dll_done = desktop_exists
            || ensure_no_reparse_points(&wv2_dll).is_err()
            || fs::symlink_metadata(&wv2_dll).is_err()
            || (is_non_reparse_file(&wv2_dll) && fs::remove_file(&wv2_dll).is_ok());
        if uninst_done && dll_done {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    if !desktop_exists && is_non_reparse_dir(valid_dir) {
        for attempt in 0..20 {
            if ensure_no_reparse_points(valid_dir).is_err() {
                return;
            }
            system::clear_readonly_attribute(valid_dir);
            match fs::remove_dir(valid_dir) {
                Ok(()) => break,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) if attempt < 19 && err.kind() == std::io::ErrorKind::PermissionDenied => {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                }
                Err(_) => break,
            }
        }
    }

    if is_non_reparse_file(&uninst) {
        system::schedule_file_delete_on_reboot(&uninst);
    }
    if !desktop_exists && is_non_reparse_file(&wv2_dll) {
        system::schedule_file_delete_on_reboot(&wv2_dll);
    }
    if !desktop_exists && is_non_reparse_dir(valid_dir) {
        let dir_only_holds_deferred = fs::read_dir(valid_dir)
            .map(|rd| {
                rd.flatten().all(|e| {
                    let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                    name == "uninstall.exe" || name == "webview2loader.dll"
                })
            })
            .unwrap_or(false);
        if dir_only_holds_deferred && is_non_reparse_dir(valid_dir) {
            system::schedule_file_delete_on_reboot(valid_dir);
        }
    }
}

/// Runs inside a short-lived elevated child worker (`--elevated-plan ... --elevated-result ...`).
pub fn execute_elevated_worker(plan_path: &Path, result_path: &Path) -> InstallerResult<()> {
    crate::elevation::verify_elevated_worker_paths(plan_path, result_path)?;

    let current_exe = std::env::current_exe().map_err(|e| {
        InstallerError::system(format!("Failed resolving elevated worker executable: {e}"))
    })?;
    let raw = crate::elevation::read_bounded_no_reparse_file(plan_path, 256 * 1024)?;
    let worker_plan: ElevatedWorkerPlan = serde_json::from_slice(&raw)
        .map_err(|e| InstallerError::validation(format!("Invalid elevated worker plan: {e}")))?;

    let mut logs = Vec::new();
    let mut ca_clean = true;
    let exec_res: InstallerResult<()> = match &worker_plan.task {
        ElevatedWorkerTask::Install(plan) => {
            execute_install_local(&current_exe, plan, true, &mut |_, _, line| {
                logs.push(line.to_string())
            })
        }
        ElevatedWorkerTask::Uninstall(plan) => execute_uninstall_local(
            plan,
            true,
            true,
            worker_plan.caller_pid,
            &mut |_, _, line| logs.push(line.to_string()),
        )
        .map(|clean| ca_clean = clean),
        ElevatedWorkerTask::HeadlessUpdate {
            install_dir,
            is_all_users,
            include_caddy,
            ..
        } => {
            let dir = PathBuf::from(install_dir);
            execute_headless_update_local(&current_exe, &dir, *is_all_users, *include_caddy)
        }
    };

    let result = match exec_res {
        Ok(()) => ElevatedWorkerResult {
            success: true,
            error_message: None,
            logs,
            ca_revocation_complete: ca_clean,
        },
        Err(err) => ElevatedWorkerResult {
            success: false,
            error_message: Some(err.message),
            logs,
            ca_revocation_complete: false,
        },
    };

    let bytes = serde_json::to_vec_pretty(&result)
        .map_err(|e| InstallerError::io(format!("Failed serializing worker result: {e}")))?;
    crate::elevation::write_new_no_reparse_file(result_path, &bytes)?;
    if result.success {
        Ok(())
    } else {
        Err(InstallerError::system(
            result
                .error_message
                .unwrap_or_else(|| "Elevated worker failed".to_string()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::super::remove_file_with_retry;
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn uninstall_local_removes_core_binaries_while_preserving_caddy_when_opt_out() {
        let base = tempdir().unwrap();
        let fake_app = base.path().join("LocOps");
        let caddy_dir = fake_app.join("caddy");
        fs::create_dir_all(&caddy_dir).unwrap();
        fs::write(fake_app.join("locops-desktop.exe"), b"desktop").unwrap();
        fs::write(fake_app.join("locops-helper.exe"), b"helper").unwrap();
        fs::write(caddy_dir.join("caddy.exe"), b"caddy").unwrap();

        // Test file deletion logic directly using `remove_file_with_retry` + opt-out guard
        // (full `execute_uninstall_local` also checks non-temp policy via `validate_uninstall_directory`).
        assert!(remove_file_with_retry(&fake_app.join("locops-desktop.exe")).is_ok());
        assert!(!fake_app.join("locops-desktop.exe").exists());
        assert!(caddy_dir.join("caddy.exe").is_file());
    }

    #[test]
    fn finalize_cleanup_removes_uninstaller_and_locops_folder_while_preserving_parent_and_caddy() {
        let base = tempdir().unwrap();
        let parent_folder = base.path().join("folder");
        let install_dir = parent_folder.join("LocOps");
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("uninstall.exe"), b"uninst").unwrap();
        fs::write(install_dir.join("WebView2Loader.dll"), b"dll").unwrap();

        finalize_cleanup_in_dir(&install_dir);
        assert!(!install_dir.exists(), "LocOps folder should be removed");
        assert!(parent_folder.is_dir(), "parent folder must remain intact");

        // When locops-desktop.exe is still present, WebView2Loader.dll and directory stay intact.
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("locops-desktop.exe"), b"desktop").unwrap();
        fs::write(install_dir.join("uninstall.exe"), b"uninst").unwrap();
        fs::write(install_dir.join("WebView2Loader.dll"), b"dll").unwrap();

        finalize_cleanup_in_dir(&install_dir);
        assert!(!install_dir.join("uninstall.exe").exists());
        assert!(install_dir.join("WebView2Loader.dll").is_file());
        assert!(install_dir.is_dir());

        // When user kept bundled caddy, LocOps\caddy\caddy.exe and LocOps dir remain intact.
        fs::remove_file(install_dir.join("locops-desktop.exe")).unwrap();
        fs::create_dir_all(install_dir.join("caddy")).unwrap();
        fs::write(install_dir.join("caddy").join("caddy.exe"), b"caddy").unwrap();
        fs::write(install_dir.join("uninstall.exe"), b"uninst").unwrap();

        finalize_cleanup_in_dir(&install_dir);
        assert!(!install_dir.join("uninstall.exe").exists());
        assert!(!install_dir.join("WebView2Loader.dll").exists());
        assert!(install_dir.join("caddy").join("caddy.exe").is_file());
        assert!(install_dir.is_dir());
    }
}
