//! Windows privileged service secret delivery manager executing atomic delivery and Win32 SDDL ACL enforcement.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use locops_core::domain::helper::{DeliveredSecretSnapshot, HelperError, HelperErrorCode};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::helper_adapter::is_current_process_elevated;
use super::security::{
    apply_protected_sddl, current_process_user_sid, ensure_no_reparse_points,
    known_program_data_dir, lookup_account_sid_string, write_restricted_file_atomic,
};
use crate::helper::validator::ALLOWED_SERVICES;

const ENV_MAP_FILENAME: &str = ".env-map.json";
const MAX_SCRUB_CHUNK_BYTES: usize = 65_536;

/// Native Windows manager delivering credentials to isolated service directories with strict Win32 DACLs.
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
    /// Creates a manager configured for standard Windows ProgramData storage via `SHGetKnownFolderPath`.
    #[must_use]
    pub fn new() -> Self {
        let base_dir = known_program_data_dir()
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

    /// Builds locale-independent protected SDDL (`SYSTEM` + `Administrators`, optional virtual
    /// `NT SERVICE\<svc>` Read-Only, and current user Full Control only during unprivileged tests).
    fn build_service_sddl(
        service_name: &str,
        is_elevated: bool,
    ) -> Result<(String, bool), HelperError> {
        let mut sddl = String::from("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        if !is_elevated {
            let user_sid = current_process_user_sid().map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed querying current user SID: {e}"),
                )
            })?;
            sddl.push_str(&format!("(A;OICI;FA;;;{user_sid})"));
        }

        if service_name.eq_ignore_ascii_case("caddy")
            || service_name.eq_ignore_ascii_case("locops-caddy")
        {
            let account = format!("NT SERVICE\\{service_name}");
            if let Some(svc_sid) = lookup_account_sid_string(&account) {
                sddl.push_str(&format!("(A;OICI;FR;;;{svc_sid})"));
            }
        }

        Ok((sddl, is_elevated))
    }

    fn ensure_service_dir_secured(
        &self,
        service_name: &str,
        create_if_missing: bool,
    ) -> Result<(PathBuf, String, bool), HelperError> {
        let service_dir = self.base_dir.join(service_name);
        let (sddl, set_owner_admins) =
            Self::build_service_sddl(service_name, is_current_process_elevated())?;

        if service_dir.exists() {
            ensure_no_reparse_points(&service_dir).map_err(|msg| {
                HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!(
                        "Refusing reparse point/symlink in service secret directory '{}': {msg}",
                        service_dir.display()
                    ),
                )
            })?;
        } else if create_if_missing {
            ensure_no_reparse_points(&self.base_dir).map_err(|msg| {
                HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!(
                        "Refusing reparse point/symlink in secret base directory '{}': {msg}",
                        self.base_dir.display()
                    ),
                )
            })?;
            fs::create_dir_all(&service_dir).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to create service directory '{}': {e}",
                        service_dir.display()
                    ),
                )
            })?;
        } else {
            return Ok((service_dir, sddl, set_owner_admins));
        }

        apply_protected_sddl(&service_dir, &sddl, set_owner_admins).map_err(|msg| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed enforcing protected DACL on '{}': {msg}",
                    service_dir.display()
                ),
            )
        })?;

        Ok((service_dir, sddl, set_owner_admins))
    }

    fn load_env_map(service_dir: &Path) -> BTreeMap<String, String> {
        let map_path = service_dir.join(ENV_MAP_FILENAME);
        if ensure_no_reparse_points(&map_path).is_err() {
            return BTreeMap::new();
        }
        fs::read_to_string(&map_path)
            .ok()
            .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
            .unwrap_or_default()
    }

    fn save_env_map(
        service_dir: &Path,
        map: &BTreeMap<String, String>,
        sddl: &str,
        set_owner_admins: bool,
    ) -> Result<(), HelperError> {
        let map_path = service_dir.join(ENV_MAP_FILENAME);
        let json = serde_json::to_vec_pretty(map).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed serializing secret env map: {e}"),
            )
        })?;
        write_restricted_file_atomic(&map_path, &json, sddl, set_owner_admins)
            .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))
    }

    fn update_env_file_entry(
        &self,
        service_dir: &Path,
        sddl: &str,
        set_owner_admins: bool,
        var_name: &str,
        payload: Option<&[u8]>,
    ) -> Result<(), HelperError> {
        let env_path = service_dir.join("service.env");
        ensure_no_reparse_points(&env_path)
            .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;

        let mut lines: Zeroizing<Vec<String>> = Zeroizing::new(Vec::new());
        if env_path.exists() {
            let meta = fs::symlink_metadata(&env_path).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed inspecting service.env: {e}"),
                )
            })?;
            if meta.file_type().is_file() {
                if let Ok(raw) = fs::read_to_string(&env_path) {
                    let existing = Zeroizing::new(raw);
                    for line in existing.lines() {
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

        write_restricted_file_atomic(&env_path, rendered.as_bytes(), sddl, set_owner_admins)
            .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))
    }

    fn scrub_and_remove_file(path: &Path) -> Result<(), HelperError> {
        ensure_no_reparse_points(path)
            .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;

        let meta = fs::symlink_metadata(path).map_err(|e| {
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

        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            let mut zeros = vec![0u8; MAX_SCRUB_CHUNK_BYTES];
            let mut remaining = meta.len();
            while remaining > 0 {
                let chunk = remaining.min(MAX_SCRUB_CHUNK_BYTES as u64) as usize;
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                remaining -= chunk as u64;
            }
            let _ = file.sync_all();
            zeros.zeroize();
        }

        fs::remove_file(path).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed to delete secret file '{}': {e}", path.display()),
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
        self.validate_service_and_secret_id(service_name, secret_id)?;
        let (service_dir, sddl, set_owner_admins) =
            self.ensure_service_dir_secured(service_name, true)?;

        let target_path = service_dir.join(secret_id);
        write_restricted_file_atomic(&target_path, payload, &sddl, set_owner_admins)
            .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))?;

        let mut env_map = Self::load_env_map(&service_dir);
        if let Some(var_name) = env_var_name {
            self.update_env_file_entry(
                &service_dir,
                &sddl,
                set_owner_admins,
                var_name,
                Some(payload),
            )?;
            env_map.insert(secret_id.to_string(), var_name.to_string());
            Self::save_env_map(&service_dir, &env_map, &sddl, set_owner_admins)?;
        } else if let Some(prev_var) = env_map.remove(secret_id) {
            let _ =
                self.update_env_file_entry(&service_dir, &sddl, set_owner_admins, &prev_var, None);
            Self::save_env_map(&service_dir, &env_map, &sddl, set_owner_admins)?;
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

    /// Securely overwrites (zeroizes) on disk, removes a delivered secret, and cleans up
    /// any associated environment variable entry from `service.env`.
    pub fn revoke_secret(&self, service_name: &str, secret_id: &str) -> Result<bool, HelperError> {
        self.validate_service_and_secret_id(service_name, secret_id)?;
        let (service_dir, sddl, set_owner_admins) =
            self.ensure_service_dir_secured(service_name, false)?;

        let target_path = service_dir.join(secret_id);
        let existed = if target_path.exists() {
            Self::scrub_and_remove_file(&target_path)?;
            true
        } else {
            false
        };

        let mut env_map = Self::load_env_map(&service_dir);
        if let Some(var_name) = env_map.remove(secret_id) {
            self.update_env_file_entry(&service_dir, &sddl, set_owner_admins, &var_name, None)?;
            Self::save_env_map(&service_dir, &env_map, &sddl, set_owner_admins)?;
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
        let service_dir = self.base_dir.join(service_name);
        let target_path = service_dir.join(secret_id);

        if ensure_no_reparse_points(&target_path).is_err() {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!(
                    "Refusing reparse point/symlink secret path '{}'",
                    target_path.display()
                ),
            ));
        }

        let exists = fs::symlink_metadata(&target_path)
            .map(|m| m.file_type().is_file() && !m.file_type().is_symlink())
            .unwrap_or(false);

        let payload_sha256 = if exists {
            fs::read(&target_path).ok().map(|bytes| {
                let z = Zeroizing::new(bytes);
                Self::hash_payload(&z)
            })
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
