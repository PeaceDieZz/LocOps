//! Windows privileged service secret delivery manager executing atomic delivery and DACL enforcement.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn create_icacls_command() -> Command {
    let mut cmd = Command::new("icacls.exe");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

use locops_core::domain::helper::{DeliveredSecretSnapshot, HelperError, HelperErrorCode};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Native Windows manager delivering credentials to isolated service directories with strict DACLs.
#[derive(Debug, Clone)]
pub struct WindowsServiceSecretManager {
    base_dir: PathBuf,
}

impl Default for WindowsServiceSecretManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsServiceSecretManager {
    /// Creates a manager configured for standard Windows ProgramData storage.
    #[must_use]
    pub fn new() -> Self {
        let program_data =
            std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
        let base_dir = PathBuf::from(program_data)
            .join("LocOps")
            .join("service-secrets");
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

    /// Sets strict restricted Windows DACLs on the specified target file or directory via `icacls`.
    fn apply_dacl(&self, path: &Path, service_name: &str) -> Result<(), HelperError> {
        let path_str = path.to_string_lossy().to_string();

        let username = std::env::var("USERNAME").unwrap_or_default();
        let user_grant = if !username.is_empty() {
            format!("{username}:(F)")
        } else {
            String::new()
        };

        // Step 1: Remove inheritance and grant SYSTEM, Administrators, and current user
        let mut args = vec![
            path_str.as_str(),
            "/inheritance:r",
            "/grant:r",
            "SYSTEM:(F)",
            "/grant",
            "Administrators:(F)",
        ];

        if !user_grant.is_empty() {
            args.push("/grant");
            args.push(user_grant.as_str());
        }

        let output = create_icacls_command().args(&args).output().map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to invoke icacls.exe on '{path_str}': {e}"),
            )
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("icacls.exe failed on '{path_str}': {stderr}"),
            ));
        }

        // Step 2: Attempt to grant Read access to the specific NT SERVICE identity if applicable
        if service_name == "caddy" || service_name == "locops-caddy" {
            let svc_principal = format!("NT SERVICE\\{service_name}:(R)");
            let _ = create_icacls_command()
                .args([path_str.as_str(), "/grant", svc_principal.as_str()])
                .output();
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
            self.apply_dacl(&service_dir, service_name)?;
        }

        let target_path = service_dir.join(secret_id);
        let temp_path = service_dir.join(format!(".{}.{}.tmp", secret_id, uuid::Uuid::new_v4()));

        // Write to temp file atomically
        fs::write(&temp_path, payload).map_err(|e| {
            Self::scrub_and_remove_temp(&temp_path);
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to write temporary secret file '{}': {e}",
                    temp_path.display()
                ),
            )
        })?;

        // Restrict permissions on temp file before moving (fail closed)
        if let Err(err) = self.apply_dacl(&temp_path, service_name) {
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

        // Re-apply DACL on committed file (fail closed)
        self.apply_dacl(&target_path, service_name)?;

        // Update environment file if env_var_name specified
        if let Some(var_name) = env_var_name {
            self.update_env_file(&service_dir, service_name, var_name, payload)?;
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

    /// Updates the service.env file with restricted permissions.
    fn update_env_file(
        &self,
        service_dir: &Path,
        service_name: &str,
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

        let mut file = File::create(&temp_path).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to create temporary environment file '{}': {e}",
                    temp_path.display()
                ),
            )
        })?;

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

        if let Err(err) = self.apply_dacl(&temp_path, service_name) {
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

        self.apply_dacl(&env_path, service_name)?;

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
