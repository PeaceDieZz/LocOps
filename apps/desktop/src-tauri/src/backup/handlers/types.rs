use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use locops_core::domain::backup::{
    BackupExportSections, BackupImportPreview, BackupRestoreMode, BackupRestoreSections,
};
use locops_core::domain::{AppError, Route};
use locops_core::ports::{ApplyOutcome, GatewayProviderPort, ValidationOutcome};
use locops_gateway::CaddyGatewayProvider;
use locops_secrets::generate_backup_session_id;

pub(super) const MAX_ACTIVE_IMPORT_SESSIONS: usize = 5;

/// In-memory session registry mapping opaque `session_id` tokens to user-picked `.locops-backup.json` paths.
///
/// The frontend never supplies arbitrary filesystem paths to repreview or apply IPC commands.
#[derive(Debug, Default)]
pub struct ManagedBackupSessions {
    sessions: Mutex<VecDeque<(String, PathBuf)>>,
}

impl ManagedBackupSessions {
    /// Creates an empty session registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a validated file path under a newly generated random session ID.
    pub fn register_path(&self, path: PathBuf) -> Result<String, AppError> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|e| AppError::internal(format!("Backup session lock poisoned: {e}")))?;

        let id = generate_backup_session_id();
        while guard.len() >= MAX_ACTIVE_IMPORT_SESSIONS {
            guard.pop_front();
        }
        guard.push_back((id.clone(), path));
        Ok(id)
    }

    /// Looks up the server-owned `PathBuf` associated with `session_id`.
    pub fn resolve_path(&self, session_id: &str) -> Result<PathBuf, AppError> {
        let clean = session_id.trim();
        if clean.is_empty() {
            return Err(AppError::validation(
                "Backup import session ID cannot be empty",
            ));
        }
        let guard = self
            .sessions
            .lock()
            .map_err(|e| AppError::internal(format!("Backup session lock poisoned: {e}")))?;
        guard
            .iter()
            .rev()
            .find(|(id, _)| id == clean)
            .map(|(_, path)| path.clone())
            .ok_or_else(|| {
                AppError::not_found(
                    "Backup import session expired or unknown; please select the backup file again",
                )
            })
    }

    /// Removes `session_id` after restore completion.
    pub fn remove(&self, session_id: &str) {
        if let Ok(mut guard) = self.sessions.lock() {
            guard.retain(|(id, _)| id != session_id.trim());
        }
    }
}

/// Request payload for `backup_export_bundle_file`.
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupExportRequest {
    pub sections: BackupExportSections,
    pub include_encrypted_secrets: bool,
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for BackupExportRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupExportRequest")
            .field("sections", &self.sections)
            .field("include_encrypted_secrets", &self.include_encrypted_secrets)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for BackupExportRequest {
    fn drop(&mut self) {
        if let Some(ref mut pass) = self.passphrase {
            pass.zeroize();
        }
    }
}

/// Summary returned to UI after exporting a backup bundle file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupExportOutcome {
    pub saved_path: String,
    pub byte_size: usize,
    pub includes_encrypted_secrets: bool,
    pub projects_count: usize,
    pub routes_count: usize,
    pub domains_count: usize,
    pub saved_configs_count: usize,
    pub certificates_count: usize,
    pub encrypted_tls_keys_count: usize,
    pub encrypted_headers_count: usize,
}

/// Result returned when the user selects a backup file for import preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupImportSessionStart {
    pub session_id: String,
    pub file_name: String,
    pub byte_size: usize,
    pub preview: BackupImportPreview,
}

/// Request payload for `backup_repreview_import` and `backup_apply_import`.
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupImportActionRequest {
    pub session_id: String,
    pub restore_mode: BackupRestoreMode,
    pub sections: BackupRestoreSections,
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for BackupImportActionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupImportActionRequest")
            .field("session_id", &self.session_id)
            .field("restore_mode", &self.restore_mode)
            .field("sections", &self.sections)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for BackupImportActionRequest {
    fn drop(&mut self) {
        if let Some(ref mut pass) = self.passphrase {
            pass.zeroize();
        }
    }
}

/// Gateway abstraction so production applies via `CaddyGatewayProvider` and unit tests can simulate
/// validation/apply failures to verify full multi-layer rollback deterministically.
pub trait BackupGatewayApplier {
    fn is_gateway_reachable(&self) -> bool;
    fn render_caddyfile(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> String;
    fn validate_candidate_routes(
        &self,
        active_routes: &[Route],
    ) -> Result<ValidationOutcome, AppError>;
    fn apply_candidate_routes(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> Result<ApplyOutcome, AppError>;
    fn apply_candidate_routes_with_pems(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
        _custom_cert_pems: &HashMap<String, locops_gateway::CustomTlsPemPair>,
    ) -> Result<ApplyOutcome, AppError> {
        self.apply_candidate_routes(active_routes, custom_certs)
    }
    fn rollback_gateway(&self) -> Result<(), AppError>;
}

impl BackupGatewayApplier for CaddyGatewayProvider {
    fn is_gateway_reachable(&self) -> bool {
        self.inspect_status()
            .map(|st| {
                matches!(
                    st.admin_api_status,
                    locops_core::domain::AdminApiStatus::Reachable { .. }
                ) || st.service_status == locops_core::domain::ServiceStatus::Running
            })
            .unwrap_or(false)
    }

    fn render_caddyfile(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> String {
        self.render_caddyfile_preview(active_routes, custom_certs)
    }

    fn validate_candidate_routes(
        &self,
        active_routes: &[Route],
    ) -> Result<ValidationOutcome, AppError> {
        self.validate_candidate(active_routes)
    }

    fn apply_candidate_routes(
        &self,
        active_routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> Result<ApplyOutcome, AppError> {
        self.apply_candidate_with_custom_certs(active_routes, custom_certs)
    }

    fn apply_candidate_routes_with_pems(
        &self,
        active_routes: &[Route],
        _custom_certs: &HashMap<String, (String, String)>,
        custom_cert_pems: &HashMap<String, locops_gateway::CustomTlsPemPair>,
    ) -> Result<ApplyOutcome, AppError> {
        self.apply_candidate_with_custom_cert_pems(active_routes, custom_cert_pems)
    }

    fn rollback_gateway(&self) -> Result<(), AppError> {
        self.rollback(None).map(|_| ())
    }
}
