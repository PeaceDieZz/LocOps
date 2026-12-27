//! High-level installer, uninstaller, headless updater, and elevated worker orchestration.

mod cleanup;
mod install;
mod uninstall;
mod update;

use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::InstallerMode;
use crate::error::{InstallerError, InstallerErrorCode, InstallerResult};
use crate::payload::{read_trailer, verify_and_read_manifest};
use crate::system;
use crate::validation::{compare_versions, InstallerContextSnapshot, VersionRelation};

pub use cleanup::{execute_elevated_worker, execute_finalize_cleanup};
pub use install::run_install_workflow;
pub use uninstall::run_uninstall_workflow;
pub use update::execute_headless_update;

pub(super) fn msg(lang: &str, en: &'static str, ru: &'static str) -> String {
    if lang == "ru" {
        ru.to_string()
    } else {
        en.to_string()
    }
}

pub(super) fn normalize_cmp(p: &Path) -> String {
    p.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub(super) fn remove_file_with_retry(path: &Path) -> InstallerResult<()> {
    for attempt in 0..15 {
        system::clear_readonly_attribute(path);
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if attempt < 14 && err.kind() == std::io::ErrorKind::PermissionDenied => {
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            Err(err) => {
                return Err(InstallerError::io(format!(
                    "Failed removing '{}': {err}",
                    path.display()
                )));
            }
        }
    }
    Err(InstallerError::io(format!(
        "Timed out trying to remove '{}'",
        path.display()
    )))
}

pub(super) fn remove_empty_dir_with_retry(dir: &Path) {
    for attempt in 0..10 {
        system::clear_readonly_attribute(dir);
        match fs::remove_dir(dir) {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) if attempt < 9 && err.kind() == std::io::ErrorKind::PermissionDenied => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(_) => return,
        }
    }
}

/// Builds the initial UI snapshot for `installer_get_context`.
pub fn build_context_snapshot(
    mode: &InstallerMode,
    current_exe: &Path,
) -> InstallerResult<InstallerContextSnapshot> {
    let app_version = env!("CARGO_PKG_VERSION").to_string();
    let has_trailer = read_trailer(current_exe)?.is_some();
    let (payload_version, payload_caddy_version) = if has_trailer {
        match verify_and_read_manifest(current_exe) {
            Ok((_, m)) => (Some(m.version), Some(m.caddy_version)),
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    let os_language = system::detect_os_language();
    let existing_install = system::inspect_existing_install();
    let candidate_ver = payload_version.as_deref().unwrap_or(app_version.as_str());
    let version_relation = existing_install
        .as_ref()
        .map(|existing| compare_versions(existing.version.as_deref(), candidate_ver))
        .unwrap_or(VersionRelation::Fresh);

    match mode {
        InstallerMode::InteractiveUninstall { install_dir, .. } => {
            let resolved_dir = install_dir
                .clone()
                .or_else(|| {
                    existing_install
                        .as_ref()
                        .map(|d| PathBuf::from(&d.install_dir))
                })
                .or_else(|| current_exe.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from(system::default_current_user_install_dir()));
            let uninstall_artifacts = Some(system::inspect_uninstall_artifacts(&resolved_dir));
            Ok(InstallerContextSnapshot {
                app_version,
                payload_version,
                payload_caddy_version,
                has_payload: has_trailer,
                mode: "uninstall".to_string(),
                os_language,
                current_user_default_dir: system::default_current_user_install_dir(),
                all_users_default_dir: system::default_all_users_install_dir(),
                existing_install,
                version_relation,
                uninstall_artifacts,
            })
        }
        _ => {
            let uninstall_artifacts = existing_install
                .as_ref()
                .map(|d| system::inspect_uninstall_artifacts(&PathBuf::from(&d.install_dir)));
            Ok(InstallerContextSnapshot {
                app_version,
                payload_version,
                payload_caddy_version,
                has_payload: has_trailer,
                mode: "install".to_string(),
                os_language,
                current_user_default_dir: system::default_current_user_install_dir(),
                all_users_default_dir: system::default_all_users_install_dir(),
                existing_install,
                version_relation,
                uninstall_artifacts,
            })
        }
    }
}

/// Checks if the current process exits with `ElevationCancelled`.
#[must_use]
pub fn is_cancelled(err: &InstallerError) -> bool {
    err.code == InstallerErrorCode::ElevationCancelled
}
