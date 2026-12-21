//! Linux privileged service secret delivery manager executing atomic delivery and permission enforcement.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use locops_core::domain::helper::{DeliveredSecretSnapshot, HelperError, HelperErrorCode};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Native Linux manager delivering credentials to isolated service directories with strict 0700/0600 permissions.
#[derive(Debug, Clone)]
pub struct LinuxServiceSecretManager {
    base_dir: PathBuf,
}

impl Default for LinuxServiceSecretManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxServiceSecretManager {
    /// Creates a manager configured for standard Linux `/etc/locops/service-secrets` storage.
    #[must_use]
    pub fn new() -> Self {
        let base_dir = PathBuf::from("/etc/locops/service-secrets");
        Self { base_dir }
    }

    /// Creates a manager bound to a custom base directory (useful for hermetic tests).
    #[must_use]
    pub fn with_base_dir(base_dir: PathBuf) -> Self {
        Self { base_dir }
    }

    /// Computes the hex-encoded SHA-256 digest of bytes.
    #[must_use]
    pub fn hash_payload(payload: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(payload);
        format!("{:x}", hasher.finalize())
    }

    /// Sets strict POSIX permissions on directory (0700) or file (0600), failing closed.
    fn set_posix_permissions(&self, path: &Path, is_directory: bool) -> Result<(), HelperError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if is_directory { 0o700 } else { 0o600 };
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed enforcing {:o} permissions on '{}': {e}",
                        mode,
                        path.display()
                    ),
                )
            })?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (path, is_directory);
        }
        Ok(())
    }

    fn scrub_and_remove_temp(path: &Path) {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_file() {
                if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
                    let mut zeros = vec![0u8; (meta.len() as usize).min(65536)];
                    let _ = f.write_all(&zeros);
                    let _ = f.sync_all();
                    zeros.zeroize();
                }
            }
            let _ = fs::remove_file(path);
        }
    }

    fn create_restricted_temp_file(path: &Path) -> Result<File, HelperError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        opts.open(path).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed creating restricted temporary file '{}': {e}",
                    path.display()
                ),
            )
        })
    }

    /// Securely delivers an isolated secret file to the service credential store.
    pub fn deliver_secret(
        &self,
        service_name: &str,
        secret_id: &str,
        env_var_name: Option<&str>,
        payload: &[u8],
    ) -> Result<DeliveredSecretSnapshot, HelperError> {
        let service_dir = self.base_dir.join(service_name);
        if !service_dir.exists() {
            fs::create_dir_all(&service_dir).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to create service directory '{}': {e}",
                        service_dir.display()
                    ),
                )
            })?;
            self.set_posix_permissions(&service_dir, true)?;
        }

        let target_path = service_dir.join(secret_id);
        let temp_path = service_dir.join(format!(".{}.{}.tmp", secret_id, uuid::Uuid::new_v4()));

        // Write to restricted temp file atomically
        let mut file = Self::create_restricted_temp_file(&temp_path)?;
        if let Err(e) = file.write_all(payload).and_then(|()| file.sync_all()) {
            drop(file);
            Self::scrub_and_remove_temp(&temp_path);
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to write temporary secret file '{}': {e}",
                    temp_path.display()
                ),
            ));
        }
        drop(file);

        // Enforce strict 0o600 permissions before rename (fails closed)
        if let Err(err) = self.set_posix_permissions(&temp_path, false) {
            Self::scrub_and_remove_temp(&temp_path);
            return Err(err);
        }

        fs::rename(&temp_path, &target_path).map_err(|e| {
            Self::scrub_and_remove_temp(&temp_path);
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to atomically commit secret file '{}': {e}",
                    target_path.display()
                ),
            )
        })?;

        self.set_posix_permissions(&target_path, false)?;

        // Update environment file if env_var_name specified
        if let Some(var_name) = env_var_name {
            self.update_env_file(&service_dir, var_name, payload)?;
        }

        let sha256 = Self::hash_payload(payload);

        Ok(DeliveredSecretSnapshot {
            service_name: service_name.to_string(),
            secret_id: secret_id.to_string(),
            target_path: target_path.to_string_lossy().to_string(),
            exists: true,
            payload_sha256: Some(sha256),
            env_var_name: env_var_name.map(|s| s.to_string()),
        })
    }

    /// Updates the service.env file with restricted 0600 permissions.
    fn update_env_file(
        &self,
        service_dir: &Path,
        var_name: &str,
        payload: &[u8],
    ) -> Result<(), HelperError> {
        let secret_raw = std::str::from_utf8(payload).map_err(|_| {
            HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Environment variable secret payload must be valid UTF-8",
            )
        })?;
        if secret_raw.contains('\n') || secret_raw.contains('\r') || secret_raw.contains('\0') {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Environment variable secret payload cannot contain newlines or NUL bytes",
            ));
        }

        let env_path = service_dir.join("service.env");
        let temp_path = service_dir.join(format!(".service.env.{}.tmp", uuid::Uuid::new_v4()));

        let mut lines = Vec::new();
        if env_path.exists() {
            if let Ok(content) = fs::read_to_string(&env_path) {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if !trimmed.starts_with(&format!("{var_name}=")) && !trimmed.is_empty() {
                        lines.push(line.to_string());
                    }
                }
            }
        }

        let secret_str = secret_raw.trim().to_string();
        lines.push(format!("{var_name}={secret_str}"));

        let mut file = Self::create_restricted_temp_file(&temp_path)?;

        for line in lines {
            if let Err(e) = writeln!(file, "{line}") {
                drop(file);
                Self::scrub_and_remove_temp(&temp_path);
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed to write environment line: {e}"),
                ));
            }
        }

        if let Err(e) = file.sync_all() {
            drop(file);
            Self::scrub_and_remove_temp(&temp_path);
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to sync environment file: {e}"),
            ));
        }
        drop(file);

        if let Err(err) = self.set_posix_permissions(&temp_path, false) {
            Self::scrub_and_remove_temp(&temp_path);
            return Err(err);
        }

        fs::rename(&temp_path, &env_path).map_err(|e| {
            Self::scrub_and_remove_temp(&temp_path);
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to atomically commit environment file '{}': {e}",
                    env_path.display()
                ),
            )
        })?;

        self.set_posix_permissions(&env_path, false)?;

        Ok(())
    }

    /// Securely overwrites (zeroizes) on disk and removes a delivered secret.
    pub fn revoke_secret(&self, service_name: &str, secret_id: &str) -> Result<bool, HelperError> {
        let target_path = self.base_dir.join(service_name).join(secret_id);
        if !target_path.exists() {
            return Ok(false);
        }

        // Overwrite file content with zeros before deletion
        if let Ok(metadata) = fs::metadata(&target_path) {
            let len = metadata.len() as usize;
            if let Ok(mut file) = OpenOptions::new().write(true).open(&target_path) {
                let mut zeros = vec![0u8; len];
                let _ = file.write_all(&zeros);
                let _ = file.sync_all();
                zeros.zeroize();
            }
        }

        fs::remove_file(&target_path).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to delete secret file '{}': {e}",
                    target_path.display()
                ),
            )
        })?;

        Ok(true)
    }

    /// Inspects whether a delivered secret currently exists and returns its SHA-256 hash.
    pub fn query_secret(
        &self,
        service_name: &str,
        secret_id: &str,
    ) -> Result<DeliveredSecretSnapshot, HelperError> {
        let target_path = self.base_dir.join(service_name).join(secret_id);
        let exists = target_path.exists();

        let payload_sha256 = if exists {
            fs::read(&target_path)
                .ok()
                .map(|bytes| Self::hash_payload(&bytes))
        } else {
            None
        };

        Ok(DeliveredSecretSnapshot {
            service_name: service_name.to_string(),
            secret_id: secret_id.to_string(),
            target_path: target_path.to_string_lossy().to_string(),
            exists,
            payload_sha256,
            env_var_name: None,
        })
    }
}
