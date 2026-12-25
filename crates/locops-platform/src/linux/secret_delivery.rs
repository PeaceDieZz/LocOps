//! Linux privileged service secret delivery manager executing atomic delivery and permission enforcement.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use locops_core::domain::helper::{DeliveredSecretSnapshot, HelperError, HelperErrorCode};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::helper::validator::ALLOWED_SERVICES;

const ENV_MAP_FILENAME: &str = ".env-map.json";
const MAX_SCRUB_CHUNK_BYTES: usize = 65_536;
const MAX_SECRET_READ_BYTES: u64 = 128 * 1024;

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

    fn validate_service_and_secret_id(
        &self,
        service_name: &str,
        secret_id: &str,
    ) -> Result<(), HelperError> {
        if service_name != service_name.trim()
            || !ALLOWED_SERVICES
                .iter()
                .any(|s| s.eq_ignore_ascii_case(service_name))
        {
            return Err(HelperError::new(
                HelperErrorCode::DisallowedOperation,
                format!("Service '{service_name}' is not allowlisted for secret delivery"),
            ));
        }

        if secret_id.is_empty()
            || secret_id.len() > 64
            || !secret_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("Invalid secret_id '{secret_id}'"),
            ));
        }

        Ok(())
    }

    fn reject_symlinks_in_path(path: &Path) -> Result<(), HelperError> {
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(ancestor) {
                if meta.file_type().is_symlink() {
                    return Err(HelperError::new(
                        HelperErrorCode::InvalidArguments,
                        format!("Refusing symlink path component '{}'", ancestor.display()),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Sets strict POSIX permissions on directory (0700) or file (0600), failing closed.
    fn set_posix_permissions(&self, path: &Path, is_directory: bool) -> Result<(), HelperError> {
        Self::reject_symlinks_in_path(path)?;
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
            if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                let mut opts = OpenOptions::new();
                opts.write(true);
                #[cfg(target_os = "linux")]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_NOFOLLOW);
                }
                if let Ok(mut f) = opts.open(path) {
                    let mut zeros = vec![0u8; MAX_SCRUB_CHUNK_BYTES];
                    let mut remaining = meta.len();
                    while remaining > 0 {
                        let chunk = remaining.min(MAX_SCRUB_CHUNK_BYTES as u64) as usize;
                        if f.write_all(&zeros[..chunk]).is_err() {
                            break;
                        }
                        remaining -= chunk as u64;
                    }
                    let _ = f.sync_all();
                    zeros.zeroize();
                }
                let _ = fs::remove_file(path);
            }
        }
    }

    fn create_restricted_temp_file(path: &Path) -> Result<File, HelperError> {
        Self::reject_symlinks_in_path(path)?;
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

    fn read_regular_nofollow(path: &Path) -> Result<Zeroizing<Vec<u8>>, HelperError> {
        Self::reject_symlinks_in_path(path)?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(path).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed opening secret file '{}': {e}", path.display()),
            )
        })?;
        let meta = file.metadata().map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed inspecting secret file '{}': {e}", path.display()),
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("Secret path '{}' is not a regular file", path.display()),
            ));
        }
        let mut buf = Zeroizing::new(Vec::new());
        file.take(MAX_SECRET_READ_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed reading secret file '{}': {e}", path.display()),
                )
            })?;
        if buf.len() as u64 > MAX_SECRET_READ_BYTES {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("Secret file '{}' exceeds maximum size", path.display()),
            ));
        }
        Ok(buf)
    }

    fn write_restricted_atomic(
        &self,
        target_path: &Path,
        payload: &[u8],
    ) -> Result<(), HelperError> {
        Self::reject_symlinks_in_path(target_path)?;
        let parent = target_path.parent().ok_or_else(|| {
            HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Target secret path has no parent directory",
            )
        })?;
        let stem = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret");
        let temp_path = parent.join(format!(".{stem}.{}.tmp", uuid::Uuid::new_v4()));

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

        if let Err(err) = self.set_posix_permissions(&temp_path, false) {
            Self::scrub_and_remove_temp(&temp_path);
            return Err(err);
        }

        fs::rename(&temp_path, target_path).map_err(|e| {
            Self::scrub_and_remove_temp(&temp_path);
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to atomically commit secret file '{}': {e}",
                    target_path.display()
                ),
            )
        })?;

        self.set_posix_permissions(target_path, false)
    }

    fn ensure_service_dir_secured(
        &self,
        service_name: &str,
        create_if_missing: bool,
    ) -> Result<PathBuf, HelperError> {
        let service_dir = self.base_dir.join(service_name);
        Self::reject_symlinks_in_path(&service_dir)?;

        if !service_dir.exists() {
            if !create_if_missing {
                return Ok(service_dir);
            }
            fs::create_dir_all(&service_dir).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to create service directory '{}': {e}",
                        service_dir.display()
                    ),
                )
            })?;
        }

        self.set_posix_permissions(&service_dir, true)?;
        Ok(service_dir)
    }

    fn load_env_map(service_dir: &Path) -> BTreeMap<String, String> {
        let map_path = service_dir.join(ENV_MAP_FILENAME);
        Self::read_regular_nofollow(&map_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BTreeMap<String, String>>(&bytes).ok())
            .unwrap_or_default()
    }

    fn save_env_map(
        &self,
        service_dir: &Path,
        map: &BTreeMap<String, String>,
    ) -> Result<(), HelperError> {
        let map_path = service_dir.join(ENV_MAP_FILENAME);
        let json = serde_json::to_vec_pretty(map).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed serializing secret env map: {e}"),
            )
        })?;
        self.write_restricted_atomic(&map_path, &json)
    }

    /// Securely delivers an isolated secret file to the service credential store.
    pub fn deliver_secret(
        &self,
        service_name: &str,
        secret_id: &str,
        env_var_name: Option<&str>,
        payload: &[u8],
    ) -> Result<DeliveredSecretSnapshot, HelperError> {
        self.validate_service_and_secret_id(service_name, secret_id)?;
        let service_dir = self.ensure_service_dir_secured(service_name, true)?;

        let target_path = service_dir.join(secret_id);
        self.write_restricted_atomic(&target_path, payload)?;

        let mut env_map = Self::load_env_map(&service_dir);
        if let Some(var_name) = env_var_name {
            self.update_env_file_entry(&service_dir, var_name, Some(payload))?;
            env_map.insert(secret_id.to_string(), var_name.to_string());
            self.save_env_map(&service_dir, &env_map)?;
        } else if let Some(prev_var) = env_map.remove(secret_id) {
            let _ = self.update_env_file_entry(&service_dir, &prev_var, None);
            self.save_env_map(&service_dir, &env_map)?;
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
    fn update_env_file_entry(
        &self,
        service_dir: &Path,
        var_name: &str,
        payload: Option<&[u8]>,
    ) -> Result<(), HelperError> {
        let env_path = service_dir.join("service.env");
        Self::reject_symlinks_in_path(&env_path)?;

        let mut lines: Zeroizing<Vec<String>> = Zeroizing::new(Vec::new());
        if env_path.exists() {
            if let Ok(raw_bytes) = Self::read_regular_nofollow(&env_path) {
                if let Ok(raw_str) = std::str::from_utf8(&raw_bytes) {
                    for line in raw_str.lines() {
                        let trimmed = line.trim();
                        if !trimmed.starts_with(&format!("{var_name}=")) && !trimmed.is_empty() {
                            lines.push(line.to_string());
                        }
                    }
                }
            }
        }

        if let Some(bytes) = payload {
            let secret_raw = std::str::from_utf8(bytes).map_err(|_| {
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
            lines.push(format!("{var_name}={}", secret_raw.trim()));
        }

        let mut rendered = Zeroizing::new(String::new());
        for line in lines.iter() {
            rendered.push_str(line);
            rendered.push('\n');
        }

        self.write_restricted_atomic(&env_path, rendered.as_bytes())
    }

    /// Securely overwrites (zeroizes) on disk, removes a delivered secret, and cleans up `service.env`.
    pub fn revoke_secret(&self, service_name: &str, secret_id: &str) -> Result<bool, HelperError> {
        self.validate_service_and_secret_id(service_name, secret_id)?;
        let service_dir = self.ensure_service_dir_secured(service_name, false)?;

        let target_path = service_dir.join(secret_id);
        Self::reject_symlinks_in_path(&target_path)?;

        let existed = if let Ok(meta) = fs::symlink_metadata(&target_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!(
                        "Refusing symlink or non-regular secret path '{}'",
                        target_path.display()
                    ),
                ));
            }
            Self::scrub_and_remove_temp(&target_path);
            true
        } else {
            false
        };

        let mut env_map = Self::load_env_map(&service_dir);
        if let Some(var_name) = env_map.remove(secret_id) {
            self.update_env_file_entry(&service_dir, &var_name, None)?;
            self.save_env_map(&service_dir, &env_map)?;
        }

        Ok(existed)
    }

    /// Inspects whether a delivered secret currently exists and returns its SHA-256 hash.
    pub fn query_secret(
        &self,
        service_name: &str,
        secret_id: &str,
    ) -> Result<DeliveredSecretSnapshot, HelperError> {
        self.validate_service_and_secret_id(service_name, secret_id)?;
        let target_path = self.base_dir.join(service_name).join(secret_id);
        Self::reject_symlinks_in_path(&target_path)?;

        let exists = fs::symlink_metadata(&target_path)
            .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .unwrap_or(false);

        let payload_sha256 = if exists {
            Self::read_regular_nofollow(&target_path)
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
