//! Standard directory paths for LocOps application lifecycle and data preservation.

use serde::Serialize;
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

/// LocOps standard application path layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    /// Directory for mutable application data (e.g., SQLite database).
    pub data_dir: PathBuf,
    /// Directory for user configuration files (settings, user themes, user locales).
    pub config_dir: PathBuf,
    /// Directory for persistent application logs.
    pub log_dir: PathBuf,
    /// Directory for ephemeral caches.
    pub cache_dir: PathBuf,
    /// Read-only bundle/resource directory.
    pub resource_dir: PathBuf,
}

/// Serializable resolved OS paths exposed cleanly to Settings views via `app_get_paths`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppPathsInfo {
    pub data_dir: String,
    pub config_dir: String,
    pub log_dir: String,
    pub cache_dir: String,
    pub database_path: String,
    pub settings_path: String,
    pub bundled_caddy_dir: Option<String>,
}

impl AppPathsInfo {
    /// Builds an [`AppPathsInfo`] snapshot from resolved [`AppPaths`].
    #[must_use]
    pub fn from_paths(paths: &AppPaths) -> Self {
        let bundled_caddy_dir = locops_gateway::caddy::discovery::bundled_caddy_candidates()
            .into_iter()
            .find(|p| p.exists())
            .and_then(|p| p.parent().map(|d| d.display().to_string()));

        Self {
            data_dir: paths.data_dir.display().to_string(),
            config_dir: paths.config_dir.display().to_string(),
            log_dir: paths.log_dir.display().to_string(),
            cache_dir: paths.cache_dir.display().to_string(),
            database_path: paths.database_path().display().to_string(),
            settings_path: paths.settings_path().display().to_string(),
            bundled_caddy_dir,
        }
    }
}

impl AppPaths {
    /// Resolves canonical application paths from a Tauri AppHandle.
    ///
    /// # Errors
    /// Returns an error message if any standard OS directory cannot be resolved.
    pub fn from_app(app: &AppHandle) -> Result<Self, String> {
        let resolver = app.path();

        let data_dir = resolver
            .app_data_dir()
            .map_err(|e| format!("Failed to resolve app_data_dir: {e}"))?;
        let config_dir = resolver
            .app_config_dir()
            .map_err(|e| format!("Failed to resolve app_config_dir: {e}"))?;
        let log_dir = resolver
            .app_log_dir()
            .map_err(|e| format!("Failed to resolve app_log_dir: {e}"))?;
        let cache_dir = resolver
            .app_cache_dir()
            .map_err(|e| format!("Failed to resolve app_cache_dir: {e}"))?;
        let resource_dir = resolver
            .resource_dir()
            .map_err(|e| format!("Failed to resolve resource_dir: {e}"))?;

        Ok(Self {
            data_dir,
            config_dir,
            log_dir,
            cache_dir,
            resource_dir,
        })
    }

    /// Path to the primary SQLite database file.
    #[must_use]
    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join("locops.db")
    }

    /// Path to user-installed themes directory.
    #[must_use]
    pub fn user_themes_dir(&self) -> PathBuf {
        self.config_dir.join("themes")
    }

    /// Path to user-installed external locale packs directory.
    #[must_use]
    pub fn user_locales_dir(&self) -> PathBuf {
        self.config_dir.join("locales")
    }

    /// Path to pre-migration backups directory.
    #[must_use]
    pub fn backups_dir(&self) -> PathBuf {
        self.data_dir.join("backups")
    }

    /// Path to user-imported TLS certificates and private keys directory.
    #[must_use]
    pub fn certificates_dir(&self) -> PathBuf {
        self.data_dir.join("certificates")
    }

    /// Path to private keys directory (with restricted permissions).
    #[must_use]
    pub fn private_keys_dir(&self) -> PathBuf {
        self.certificates_dir().join("keys")
    }

    /// Path to application settings JSON file.
    #[must_use]
    pub fn settings_path(&self) -> PathBuf {
        self.config_dir.join("settings.json")
    }

    /// Path to encrypted SecretStore vault directory.
    #[must_use]
    pub fn secrets_dir(&self) -> PathBuf {
        self.data_dir.join("secrets")
    }

    /// Path to ephemeral runtime materialized TLS keys consumed by Caddy.
    #[must_use]
    pub fn runtime_tls_dir(&self) -> PathBuf {
        self.cache_dir.join("runtime-tls")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_paths_derivation() {
        let paths = AppPaths {
            data_dir: PathBuf::from("/test/data"),
            config_dir: PathBuf::from("/test/config"),
            log_dir: PathBuf::from("/test/logs"),
            cache_dir: PathBuf::from("/test/cache"),
            resource_dir: PathBuf::from("/test/bundle"),
        };

        assert_eq!(paths.database_path(), PathBuf::from("/test/data/locops.db"));
        assert_eq!(paths.backups_dir(), PathBuf::from("/test/data/backups"));
        assert_eq!(
            paths.settings_path(),
            PathBuf::from("/test/config/settings.json")
        );
        assert_eq!(
            paths.user_themes_dir(),
            PathBuf::from("/test/config/themes")
        );
        assert_eq!(
            paths.user_locales_dir(),
            PathBuf::from("/test/config/locales")
        );
        assert_eq!(
            paths.certificates_dir(),
            PathBuf::from("/test/data/certificates")
        );
        assert_eq!(
            paths.private_keys_dir(),
            PathBuf::from("/test/data/certificates/keys")
        );
        assert_ne!(paths.database_path(), paths.resource_dir.join("locops.db"));

        let info = AppPathsInfo::from_paths(&paths);
        assert_eq!(info.data_dir, paths.data_dir.display().to_string());
        assert_eq!(info.config_dir, paths.config_dir.display().to_string());
        assert_eq!(info.log_dir, paths.log_dir.display().to_string());
        assert_eq!(info.cache_dir, paths.cache_dir.display().to_string());
        assert_eq!(
            info.database_path,
            paths.database_path().display().to_string()
        );
        assert_eq!(
            info.settings_path,
            paths.settings_path().display().to_string()
        );
    }
}
