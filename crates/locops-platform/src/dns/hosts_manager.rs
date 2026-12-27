//! Safe, atomic, ACL-preserving manager for LocOps-managed `hosts` entries.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use locops_core::domain::app_error::AppError;
use locops_core::domain::dns::{
    inspect_managed_hosts_content, plan_hosts_remove, plan_hosts_upsert,
    validate_managed_hosts_domain, HostsMutationOutcome, HostsMutationStatus, ManagedHostsSnapshot,
};
#[cfg(windows)]
use locops_core::domain::helper::{HelperError, HelperErrorCode, PrivilegedOperation};

use super::hosts_reader::default_hosts_path;

/// Manages LocOps-scoped entries inside an isolated marker block of the system `hosts` file.
#[derive(Debug, Clone)]
pub struct ManagedHostsManager {
    path: PathBuf,
    is_custom_path: bool,
}

impl Default for ManagedHostsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ManagedHostsManager {
    /// Creates a manager targeting the OS system `hosts` file (`drivers\etc\hosts` or `/etc/hosts`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            path: default_hosts_path(),
            is_custom_path: false,
        }
    }

    /// Creates a manager targeting a custom file path (used for unit/integration testing).
    #[must_use]
    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path,
            is_custom_path: true,
        }
    }

    /// Returns the `hosts` file path managed by this instance.
    #[must_use]
    pub fn hosts_path(&self) -> &Path {
        &self.path
    }

    /// Inspects all hostnames currently inside the LocOps-managed block.
    pub fn inspect_managed(&self) -> Result<ManagedHostsSnapshot, AppError> {
        let hosts_path = self.path.to_string_lossy().to_string();
        let (exists, content) = self.read_existing_text()?;
        let entries = if exists {
            inspect_managed_hosts_content(&content)?
        } else {
            Vec::new()
        };

        Ok(ManagedHostsSnapshot {
            hosts_path,
            exists,
            entries,
        })
    }

    /// Inserts `127.0.0.1 <domain>` into the LocOps-managed block, elevating if required.
    pub fn upsert_entry(&self, domain: &str) -> Result<HostsMutationOutcome, AppError> {
        let normalized = validate_managed_hosts_domain(domain)?;
        let (_, current) = self.read_existing_text()?;
        let (planned, status, managed_count) = plan_hosts_upsert(&current, &normalized)?;
        if planned.is_none() {
            return Ok(HostsMutationOutcome {
                domain: normalized,
                status,
                hosts_path: self.path.to_string_lossy().to_string(),
                managed_count,
            });
        }

        if self.is_custom_path || is_current_process_elevated() {
            return self.upsert_entry_direct(&normalized);
        }

        self.dispatch_elevated(true, &normalized)
    }

    /// Removes `<domain>` strictly from the LocOps-managed block, elevating if required.
    pub fn remove_entry(&self, domain: &str) -> Result<HostsMutationOutcome, AppError> {
        let normalized = validate_managed_hosts_domain(domain)?;
        let (exists, current) = self.read_existing_text()?;
        if !exists {
            return Ok(HostsMutationOutcome {
                domain: normalized,
                status: HostsMutationStatus::NotFound,
                hosts_path: self.path.to_string_lossy().to_string(),
                managed_count: 0,
            });
        }

        let (planned, status, managed_count) = plan_hosts_remove(&current, &normalized)?;
        if planned.is_none() {
            return Ok(HostsMutationOutcome {
                domain: normalized,
                status,
                hosts_path: self.path.to_string_lossy().to_string(),
                managed_count,
            });
        }

        if self.is_custom_path || is_current_process_elevated() {
            return self.remove_entry_direct(&normalized);
        }

        self.dispatch_elevated(false, &normalized)
    }

    /// Executes an insert directly in the current process (used by the privileged helper and tests).
    pub fn upsert_entry_direct(&self, domain: &str) -> Result<HostsMutationOutcome, AppError> {
        let normalized = validate_managed_hosts_domain(domain)?;
        self.apply_direct(&normalized, true)
    }

    /// Executes a removal directly in the current process (used by the privileged helper and tests).
    pub fn remove_entry_direct(&self, domain: &str) -> Result<HostsMutationOutcome, AppError> {
        let normalized = validate_managed_hosts_domain(domain)?;
        self.apply_direct(&normalized, false)
    }

    fn apply_direct(
        &self,
        normalized_domain: &str,
        is_upsert: bool,
    ) -> Result<HostsMutationOutcome, AppError> {
        validate_no_symlink_or_reparse(&self.path)?;
        let (existed_before, original) = self.read_existing_text()?;

        let (planned, status, managed_count) = if is_upsert {
            plan_hosts_upsert(&original, normalized_domain)?
        } else if !existed_before {
            (None, HostsMutationStatus::NotFound, 0)
        } else {
            plan_hosts_remove(&original, normalized_domain)?
        };

        let hosts_path = self.path.to_string_lossy().to_string();
        let Some(next_content) = planned else {
            return Ok(HostsMutationOutcome {
                domain: normalized_domain.to_string(),
                status,
                hosts_path,
                managed_count,
            });
        };

        write_hosts_preserving_acls(&self.path, existed_before, next_content.as_bytes())?;

        // Post-write verification against live file, rolling back cleanly if verification fails.
        let verify_result = self.read_existing_text().and_then(|(_, after_text)| {
            let entries = inspect_managed_hosts_content(&after_text)?;
            let expected_present = is_upsert;
            let actual_present = entries.iter().any(|e| e == normalized_domain);
            if actual_present != expected_present {
                return Err(AppError::platform(format!(
                    "Post-write verification failed for hosts entry '{normalized_domain}'"
                )));
            }
            Ok(())
        });

        if let Err(err) = verify_result {
            let rollback_ok = if existed_before {
                write_hosts_preserving_acls(&self.path, true, original.as_bytes()).is_ok()
            } else {
                fs::remove_file(&self.path).is_ok()
            };
            return Err(AppError::platform(format!(
                "{} (rollback attempted: succeeded={rollback_ok})",
                err.message
            )));
        }

        Ok(HostsMutationOutcome {
            domain: normalized_domain.to_string(),
            status,
            hosts_path,
            managed_count,
        })
    }

    fn read_existing_text(&self) -> Result<(bool, String), AppError> {
        validate_no_symlink_or_reparse(&self.path)?;

        let meta = match fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((false, String::new()));
            }
            Err(e) => {
                return Err(AppError::io(format!(
                    "Failed inspecting hosts file metadata '{}': {e}",
                    self.path.display()
                )));
            }
        };

        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(AppError::validation(format!(
                "Refusing to read non-regular or symlinked hosts path '{}'",
                self.path.display()
            )));
        }

        let bytes = read_file_nofollow(&self.path)?;
        let content = String::from_utf8(bytes).map_err(|e| {
            AppError::validation(format!(
                "System hosts file at '{}' contains non-UTF-8 content: {e}",
                self.path.display()
            ))
        })?;
        Ok((true, content))
    }

    fn dispatch_elevated(
        &self,
        is_upsert: bool,
        normalized_domain: &str,
    ) -> Result<HostsMutationOutcome, AppError> {
        #[cfg(windows)]
        {
            let op = if is_upsert {
                PrivilegedOperation::HostsEntryUpsert {
                    domain: normalized_domain.to_string(),
                }
            } else {
                PrivilegedOperation::HostsEntryRemove {
                    domain: normalized_domain.to_string(),
                }
            };

            let resp = crate::windows::ElevatedSessionBroker::global()
                .execute_elevated(op)
                .map_err(map_helper_error)?;

            if !resp.success {
                let err = resp.error.unwrap_or_else(|| {
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        "Elevated hosts mutation failed without details",
                    )
                });
                return Err(map_helper_error(err));
            }

            let state = resp.after_state.ok_or_else(|| {
                AppError::platform("Elevated helper returned no hosts mutation outcome")
            })?;
            serde_json::from_value(state).map_err(|e| {
                AppError::platform(format!(
                    "Failed decoding hosts mutation outcome from helper: {e}"
                ))
            })
        }

        #[cfg(target_os = "linux")]
        {
            let _ = (is_upsert, normalized_domain);
            Err(AppError::permission_denied(
                "Root privileges are required to modify /etc/hosts",
            ))
        }

        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = (is_upsert, normalized_domain);
            Err(AppError::platform(
                "Managed hosts mutation is not supported on this platform",
            ))
        }
    }
}

fn is_current_process_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        crate::windows::is_current_process_elevated()
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::is_current_process_elevated()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

#[cfg(windows)]
fn map_helper_error(err: HelperError) -> AppError {
    match err.code {
        HelperErrorCode::UnauthorizedCaller => AppError::permission_denied(err.message),
        HelperErrorCode::InvalidArguments | HelperErrorCode::DisallowedOperation => {
            AppError::validation(err.message)
        }
        _ => AppError::platform(err.message),
    }
}

fn validate_no_symlink_or_reparse(path: &Path) -> Result<(), AppError> {
    #[cfg(not(windows))]
    {
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(ancestor) {
                if meta.file_type().is_symlink() {
                    return Err(AppError::validation(format!(
                        "Refusing to access symlinked hosts path '{}'",
                        ancestor.display()
                    )));
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(AppError::validation(format!(
                    "Refusing to access symlinked hosts file '{}'",
                    path.display()
                )));
            }
        }
        crate::windows::security::ensure_no_reparse_points(path).map_err(AppError::validation)?;
    }
    Ok(())
}

fn read_file_nofollow(path: &Path) -> Result<Vec<u8>, AppError> {
    use std::io::Read;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).map_err(|e| {
        AppError::io(format!(
            "Failed opening hosts file '{}': {e}",
            path.display()
        ))
    })?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| {
        AppError::io(format!(
            "Failed reading hosts file '{}': {e}",
            path.display()
        ))
    })?;
    Ok(buf)
}

fn write_hosts_preserving_acls(
    target: &Path,
    target_exists: bool,
    bytes: &[u8],
) -> Result<(), AppError> {
    validate_no_symlink_or_reparse(target)?;

    let parent = target
        .parent()
        .ok_or_else(|| AppError::io("Hosts file path is missing parent directory"))?;
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|e| {
            AppError::io(format!(
                "Failed creating hosts parent directory '{}': {e}",
                parent.display()
            ))
        })?;
    }
    validate_no_symlink_or_reparse(parent)?;

    let unique = uuid::Uuid::new_v4();
    let tmp_path = parent.join(format!(
        ".locops-hosts-{}.{}.tmp",
        std::process::id(),
        unique
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }

    let mut file = opts.open(&tmp_path).map_err(|e| {
        AppError::io(format!(
            "Failed creating temporary hosts file '{}': {e}",
            tmp_path.display()
        ))
    })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::io(format!(
            "Failed writing temporary hosts file '{}': {e}",
            tmp_path.display()
        )));
    }
    drop(file);

    #[cfg(windows)]
    {
        if target_exists {
            let backup_path = parent.join(format!(
                ".locops-hosts-bak-{}.{}.tmp",
                std::process::id(),
                unique
            ));
            let res = replace_file_preserving_acls(target, &tmp_path, &backup_path);
            let _ = fs::remove_file(&backup_path);
            if let Err(e) = res {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
            return Ok(());
        }
    }

    #[cfg(not(windows))]
    let _ = target_exists;

    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        AppError::io(format!(
            "Failed committing hosts file '{}': {e}",
            target.display()
        ))
    })
}

#[cfg(windows)]
fn replace_file_preserving_acls(
    target: &Path,
    replacement: &Path,
    backup: &Path,
) -> Result<(), AppError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{ReplaceFileW, REPLACEFILE_WRITE_THROUGH};

    let target_w: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    let repl_w: Vec<u16> = replacement
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let backup_w: Vec<u16> = backup.as_os_str().encode_wide().chain(Some(0)).collect();

    // SAFETY: `target_w`, `repl_w`, and `backup_w` are valid NUL-terminated UTF-16 paths pointing to
    // regular files verified free of symlinks/reparse points; `lpExclude` and `lpReserved` are null.
    let ok = unsafe {
        ReplaceFileW(
            target_w.as_ptr(),
            repl_w.as_ptr(),
            backup_w.as_ptr(),
            REPLACEFILE_WRITE_THROUGH,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        let os_err = std::io::Error::last_os_error();
        return Err(AppError::io(format!(
            "ReplaceFileW failed while updating '{}': {os_err}",
            target.display()
        )));
    }
    Ok(())
}
