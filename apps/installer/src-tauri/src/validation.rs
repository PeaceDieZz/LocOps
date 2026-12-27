//! Pure cross-platform contract types, path validation, semver comparison, and reparse guards.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{InstallerError, InstallerResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallScope {
    CurrentUser,
    AllUsers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionRelation {
    Fresh,
    Upgrade,
    Same,
    Downgrade,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedInstallInfo {
    pub scope: InstallScope,
    pub install_dir: String,
    pub version: Option<String>,
    pub bundled_caddy: bool,
    pub caddy_service_installed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallArtifactsInfo {
    pub install_dir: String,
    pub is_all_users: bool,
    pub installed_version: Option<String>,
    pub has_app_data: bool,
    pub has_caddy_service: bool,
    pub has_bundled_caddy: bool,
    pub has_firewall_rules: bool,
    pub has_user_ca_cert: bool,
    pub has_machine_ca_cert: bool,
    #[serde(default)]
    pub managed_hosts_entries: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallerContextSnapshot {
    pub app_version: String,
    pub payload_version: Option<String>,
    pub payload_caddy_version: Option<String>,
    pub has_payload: bool,
    pub mode: String, // "install" | "uninstall"
    pub os_language: String,
    pub current_user_default_dir: String,
    pub all_users_default_dir: String,
    pub existing_install: Option<DetectedInstallInfo>,
    pub version_relation: VersionRelation,
    pub uninstall_artifacts: Option<UninstallArtifactsInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallPlan {
    pub scope: InstallScope,
    pub install_dir: String,
    pub install_caddy: bool,
    pub install_caddy_service: bool,
    pub create_start_menu_shortcut: bool,
    pub create_desktop_shortcut: bool,
    pub language: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UninstallPlan {
    pub install_dir: String,
    pub is_all_users: bool,
    pub remove_app_data: bool,
    pub remove_caddy_service: bool,
    pub remove_bundled_caddy: bool,
    pub remove_firewall_rules: bool,
    pub revoke_local_ca: bool,
    #[serde(default)]
    pub remove_managed_hosts_entries: bool,
    pub language: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ElevatedWorkerTask {
    Install(InstallPlan),
    Uninstall(UninstallPlan),
    HeadlessUpdate {
        install_dir: String,
        is_all_users: bool,
        include_caddy: bool,
        language: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElevatedWorkerPlan {
    pub task: ElevatedWorkerTask,
    #[serde(default)]
    pub caller_pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElevatedWorkerResult {
    pub success: bool,
    pub error_message: Option<String>,
    pub logs: Vec<String>,
    pub ca_revocation_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallerProgressEvent {
    pub phase: String,  // "install" | "uninstall"
    pub status: String, // "running" | "done" | "error" | "cancelled"
    pub step: String,
    pub percent: u8,
    pub log_line: Option<String>,
    pub error_message: Option<String>,
    pub install_dir: Option<String>,
}

/// Validates a target installation directory against traversal, ADS colons, root/system paths,
/// temp paths, 8.3 short aliases (where resolvable), and excessive length.
pub fn validate_install_directory(raw: &str) -> InstallerResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(InstallerError::validation(
            "Installation directory cannot be empty",
        ));
    }
    if trimmed.len() > 240 || trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(InstallerError::validation(
            "Installation directory path is invalid or exceeds 240 characters",
        ));
    }
    if trimmed.starts_with(r"\\") {
        return Err(InstallerError::validation(
            "UNC/network and Win32 device paths are not supported for installation",
        ));
    }

    // Reject NTFS Alternate Data Streams (`C:\foo:bar` or `/foo:bar`) after optional drive colon at index 1.
    let colon_check = if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        &trimmed[2..]
    } else {
        trimmed
    };
    if colon_check.contains(':') {
        return Err(InstallerError::validation(
            "Installation directory cannot contain ':' or alternate data streams",
        ));
    }

    let path = PathBuf::from(trimmed);
    if !is_absolute_clean_path(&path) {
        return Err(InstallerError::validation(
            "Installation directory must be an absolute path without '..' segments",
        ));
    }

    // Canonicalize the deepest existing ancestor to defeat 8.3 short paths (`PROGRA~1`) or junction aliases
    let resolved_for_policy = resolve_deepest_existing_canonical(&path);

    for candidate_str in [
        normalize_slashes_lower(trimmed),
        normalize_slashes_lower(&resolved_for_policy.to_string_lossy()),
    ] {
        let stripped = candidate_str.strip_prefix("//?/").unwrap_or(&candidate_str);
        let trimmed_end = stripped.trim_end_matches('/');

        // Reject drive roots like "c:" or "c:/"
        if trimmed_end.len() <= 2 && trimmed_end.ends_with(':') {
            return Err(InstallerError::validation(
                "Cannot install directly into a drive root",
            ));
        }

        let mut forbidden_exact = vec![
            "c:/program files".to_string(),
            "c:/program files (x86)".to_string(),
            "c:/programdata".to_string(),
            "c:/users".to_string(),
            "/usr".to_string(),
            "/etc".to_string(),
            "/var".to_string(),
            "/bin".to_string(),
            "/sbin".to_string(),
            "/lib".to_string(),
        ];
        #[cfg(windows)]
        {
            for p in [
                Some(crate::system::known_program_files_dir()),
                crate::system::known_program_files_x86_dir(),
                Some(crate::system::known_program_data_dir()),
                Some(crate::system::known_user_profiles_dir()),
            ]
            .into_iter()
            .flatten()
            {
                let norm = normalize_slashes_lower(&p.to_string_lossy())
                    .trim_end_matches('/')
                    .to_string();
                if !norm.is_empty() {
                    forbidden_exact.push(norm);
                }
            }
        }
        if forbidden_exact.iter().any(|root| root == trimmed_end) {
            return Err(InstallerError::validation(
                "Please select a dedicated LocOps subfolder instead of a system root directory",
            ));
        }

        // Forbidden system directory trees (anything under %SystemRoot% / Windows, /tmp, ProgramData\Microsoft)
        let mut forbidden_prefixes: Vec<String> = vec![
            "c:/windows".to_string(),
            "c:/programdata/microsoft".to_string(),
            "/tmp".to_string(),
            "/var/tmp".to_string(),
        ];
        #[cfg(windows)]
        {
            let sys_root = crate::system::known_system_root_dir();
            let pd_ms = crate::system::known_program_data_dir().join("Microsoft");
            for p in [sys_root, pd_ms] {
                let norm = normalize_slashes_lower(&p.to_string_lossy())
                    .trim_end_matches('/')
                    .to_string();
                if !norm.is_empty() {
                    forbidden_prefixes.push(norm);
                }
            }
        }
        if let Some(tr) = std::env::temp_dir().to_str() {
            let tnorm = normalize_slashes_lower(tr)
                .trim_end_matches('/')
                .to_string();
            if !tnorm.is_empty() {
                forbidden_prefixes.push(tnorm);
            }
        }
        for env_key in ["SystemRoot", "WINDIR", "TMP", "TEMP"] {
            if let Some(val) = std::env::var_os(env_key).and_then(|v| v.into_string().ok()) {
                let norm = normalize_slashes_lower(&val)
                    .trim_end_matches('/')
                    .to_string();
                if !norm.is_empty() {
                    forbidden_prefixes.push(norm);
                }
            }
        }

        for prefix in forbidden_prefixes {
            if trimmed_end == prefix || trimmed_end.starts_with(&format!("{prefix}/")) {
                return Err(InstallerError::validation(
                    "Cannot install inside a Windows system or temporary directory",
                ));
            }
        }
    }

    Ok(normalize_canonical_install_dir(trimmed))
}

fn normalize_canonical_install_dir(trimmed: &str) -> PathBuf {
    let is_win_drive = trimmed.len() >= 3
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
        && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/');
    if is_win_drive {
        let mut s = trimmed.replace('/', "\\");
        while s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        PathBuf::from(s)
    } else {
        let mut s = trimmed.to_string();
        while s.len() > 1 && s.ends_with('/') {
            s.pop();
        }
        PathBuf::from(s)
    }
}

fn resolve_deepest_existing_canonical(path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut tail_parts = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return path.to_path_buf();
        };
        tail_parts.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return path.to_path_buf();
        };
        existing = parent.to_path_buf();
    }
    let Ok(mut canon) = std::fs::canonicalize(&existing) else {
        return path.to_path_buf();
    };
    for part in tail_parts.into_iter().rev() {
        canon.push(part);
    }
    canon
}

/// Validates an installation plan before executing file writes or elevation.
pub fn validate_install_plan(plan: &InstallPlan) -> InstallerResult<PathBuf> {
    let dir = validate_install_directory(&plan.install_dir)?;
    if plan.install_caddy_service && !plan.install_caddy {
        return Err(InstallerError::validation(
            "Cannot install locops-caddy Windows service without bundled Caddy",
        ));
    }
    if plan.install_caddy_service && plan.scope != InstallScope::AllUsers {
        return Err(InstallerError::validation(
            "Installing locops-caddy Windows service requires All Users scope",
        ));
    }
    if plan.scope == InstallScope::AllUsers || plan.install_caddy_service {
        let mut user_roots = vec!["c:/users".to_string()];
        #[cfg(windows)]
        {
            user_roots.push(
                normalize_slashes_lower(
                    &crate::system::known_user_profiles_dir().to_string_lossy(),
                )
                .trim_end_matches('/')
                .to_string(),
            );
            for env_key in ["USERPROFILE", "LOCALAPPDATA", "APPDATA", "PUBLIC"] {
                if let Some(val) = std::env::var_os(env_key).and_then(|v| v.into_string().ok()) {
                    let norm = normalize_slashes_lower(&val)
                        .trim_end_matches('/')
                        .to_string();
                    if !norm.is_empty() {
                        user_roots.push(norm);
                    }
                }
            }
        }
        let canon = resolve_deepest_existing_canonical(&dir);
        for candidate in [
            normalize_slashes_lower(&dir.to_string_lossy()),
            normalize_slashes_lower(&canon.to_string_lossy()),
        ] {
            let trimmed = candidate
                .strip_prefix("//?/")
                .unwrap_or(&candidate)
                .trim_end_matches('/');
            for root in &user_roots {
                if trimmed == root || trimmed.starts_with(&format!("{root}/")) {
                    return Err(InstallerError::validation(
                        "All Users installation cannot target a C:\\Users subdirectory",
                    ));
                }
            }
        }
    }
    Ok(dir)
}

/// Validates an uninstallation target path so arbitrary directories can never be deleted.
pub fn validate_uninstall_directory(raw: &str) -> InstallerResult<PathBuf> {
    let dir = validate_install_directory(raw)?;
    let exe_exists = dir.join("locops-desktop.exe").is_file();
    let uninst_exists = dir.join("uninstall.exe").is_file();
    if !exe_exists && !uninst_exists {
        return Err(InstallerError::validation(format!(
            "Directory '{}' does not look like a LocOps installation",
            dir.display()
        )));
    }
    Ok(dir)
}

/// Checks that `path` and every existing ancestor do not contain symlinks/junctions/reparse points.
pub fn ensure_no_reparse_points(path: &Path) -> InstallerResult<()> {
    let mut current: Option<&Path> = Some(path);
    while let Some(p) = current {
        if let Ok(meta) = std::fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(InstallerError::validation(format!(
                    "Refusing symlink or junction reparse point at '{}'",
                    p.display()
                )));
            }
        }
        current = p.parent();
        // Stop before Windows drive root like `C:\`
        if let Some(parent) = current {
            if parent.parent().is_none() {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

fn is_absolute_clean_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let is_win_abs = raw.len() >= 3
        && raw.as_bytes()[0].is_ascii_alphabetic()
        && raw.as_bytes()[1] == b':'
        && (raw.as_bytes()[2] == b'\\' || raw.as_bytes()[2] == b'/');
    if !is_win_abs && !path.is_absolute() {
        return false;
    }

    let has_parent_segment = raw.split(['\\', '/']).any(|seg| seg == "..")
        || path.components().any(|c| matches!(c, Component::ParentDir));
    !has_parent_segment
}

fn normalize_slashes_lower(s: &str) -> String {
    s.replace('\\', "/").to_ascii_lowercase()
}

/// Compares installed version vs candidate installer version (`Fresh`, `Upgrade`, `Same`, `Downgrade`).
#[must_use]
pub fn compare_versions(installed: Option<&str>, candidate: &str) -> VersionRelation {
    let Some(installed_raw) = installed.map(str::trim).filter(|s| !s.is_empty()) else {
        return VersionRelation::Fresh;
    };
    let inst = parse_semver_tuple(installed_raw);
    let cand = parse_semver_tuple(candidate.trim());
    match cand.cmp(&inst) {
        std::cmp::Ordering::Greater => VersionRelation::Upgrade,
        std::cmp::Ordering::Equal => VersionRelation::Same,
        std::cmp::Ordering::Less => VersionRelation::Downgrade,
    }
}

fn parse_semver_tuple(v: &str) -> (u64, u64, u64, bool, String) {
    let stripped = v.trim().trim_start_matches('v').trim_start_matches('V');
    let (core, pre) = match stripped.split_once('-') {
        Some((c, p)) => (c, p.to_string()),
        None => (stripped, String::new()),
    };
    let mut parts = core.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    // Stable release (empty pre) > pre-release (`is_stable = true > false`)
    let is_stable = pre.is_empty();
    (major, minor, patch, is_stable, pre)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rejects_unsafe_install_directories_and_accepts_valid_ones() {
        for bad in [
            "",
            "relative\\LocOps",
            "C:\\LocOps\\..\\Windows",
            "C:\\",
            "C:\\Program Files",
            "C:\\Windows\\System32",
            "C:\\Windows\\System32\\LocOps",
            "C:\\Windows\\Temp\\LocOps",
            "C:\\ProgramData\\Microsoft\\LocOps",
            "C:\\Apps\\LocOps:stream",
            "\\\\server\\share\\LocOps",
            "/usr",
            "/etc",
            "/tmp/locops",
        ] {
            assert!(
                validate_install_directory(bad).is_err(),
                "must reject '{bad}'"
            );
        }

        let temp_target = std::env::temp_dir().join("LocOpsBad");
        assert!(validate_install_directory(&temp_target.to_string_lossy()).is_err());

        assert!(validate_install_directory(r"C:\Program Files\LocOps").is_ok());
        assert!(validate_install_directory(r"D:\Apps\LocOps").is_ok());
        assert_eq!(
            validate_install_directory(r"D:\folder\LocOps\").unwrap(),
            PathBuf::from(r"D:\folder\LocOps")
        );
        assert_eq!(
            validate_install_directory("D:/folder/LocOps/").unwrap(),
            PathBuf::from(r"D:\folder\LocOps")
        );
    }

    #[test]
    fn validates_install_plan_service_and_scope_invariants() {
        let plan_bad_scope = InstallPlan {
            scope: InstallScope::CurrentUser,
            install_dir: r"D:\Apps\LocOps".to_string(),
            install_caddy: true,
            install_caddy_service: true,
            create_start_menu_shortcut: true,
            create_desktop_shortcut: false,
            language: "en".to_string(),
        };
        assert!(validate_install_plan(&plan_bad_scope).is_err());

        let plan_bad_caddy = InstallPlan {
            scope: InstallScope::AllUsers,
            install_dir: r"C:\Program Files\LocOps".to_string(),
            install_caddy: false,
            install_caddy_service: true,
            create_start_menu_shortcut: true,
            create_desktop_shortcut: false,
            language: "ru".to_string(),
        };
        assert!(validate_install_plan(&plan_bad_caddy).is_err());

        let plan_bad_users_all_users = InstallPlan {
            scope: InstallScope::AllUsers,
            install_dir: r"C:\Users\Alice\LocOps".to_string(),
            install_caddy: true,
            install_caddy_service: true,
            create_start_menu_shortcut: true,
            create_desktop_shortcut: false,
            language: "en".to_string(),
        };
        assert!(validate_install_plan(&plan_bad_users_all_users).is_err());

        let plan_ok = InstallPlan {
            scope: InstallScope::AllUsers,
            install_dir: r"C:\Program Files\LocOps".to_string(),
            install_caddy: true,
            install_caddy_service: true,
            create_start_menu_shortcut: true,
            create_desktop_shortcut: true,
            language: "ru".to_string(),
        };
        assert!(validate_install_plan(&plan_ok).is_ok());
    }

    #[test]
    fn validate_uninstall_requires_locops_binary_marker_beyond_temp_guard() {
        // Place temporary test folder under the test binary's target dir (outside %SystemRoot% and %TEMP%)
        // so the full `validate_uninstall_directory` runs end-to-end down to the binary marker check.
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let dir = tempfile::tempdir_in(&exe_dir).unwrap();
        let target = dir.path().join("LocOps");
        std::fs::create_dir_all(&target).unwrap();

        let err_res = validate_uninstall_directory(&target.to_string_lossy());
        assert!(
            err_res.is_err(),
            "empty directory without locops-desktop.exe or uninstall.exe must fail"
        );
        assert!(
            err_res
                .unwrap_err()
                .message
                .contains("does not look like a LocOps installation"),
            "error must specifically report missing binary marker"
        );

        std::fs::write(target.join("locops-desktop.exe"), b"exe").unwrap();
        let ok_res = validate_uninstall_directory(&target.to_string_lossy());
        assert!(
            ok_res.is_ok(),
            "directory '{}' containing locops-desktop.exe should pass marker validation, got: {:?}",
            target.display(),
            ok_res
        );
    }

    #[test]
    fn ensure_no_reparse_points_rejects_symlink_targets_and_ancestors() {
        let dir = tempdir().unwrap();
        let real_dir = dir.path().join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link_dir = dir.path().join("link_dir");

        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&real_dir, &link_dir).is_ok();
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_dir(&real_dir, &link_dir).is_ok();

        if created {
            assert!(ensure_no_reparse_points(&link_dir).is_err());
            assert!(ensure_no_reparse_points(&link_dir.join("child.txt")).is_err());
        }
        assert!(ensure_no_reparse_points(&real_dir.join("child.txt")).is_ok());
    }

    #[test]
    fn compares_semver_versions_correctly() {
        assert_eq!(compare_versions(None, "0.8.4"), VersionRelation::Fresh);
        assert_eq!(
            compare_versions(Some("0.8.3"), "0.8.4"),
            VersionRelation::Upgrade
        );
        assert_eq!(
            compare_versions(Some("v0.8.4"), "0.8.4"),
            VersionRelation::Same
        );
        assert_eq!(
            compare_versions(Some("0.9.0"), "0.8.4"),
            VersionRelation::Downgrade
        );
        assert_eq!(
            compare_versions(Some("0.8.4-alpha.1"), "0.8.4"),
            VersionRelation::Upgrade
        );
    }
}
