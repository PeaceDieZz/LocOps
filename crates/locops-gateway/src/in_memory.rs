//! Thread-safe in-memory test double for GatewayProviderPort with snapshot history and simulated error injection.

use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use locops_core::domain::{
    AdminApiStatus, AppError, ConfigDiagnostic, DiagnosticSeverity, GatewayCapabilities,
    GatewayConfigSnapshot, GatewayDiagnostics, GatewayKind, GatewayManagementMode,
    GatewayProviderInfo, GatewayStatus, RollbackOutcome, Route, ServiceStatus,
};
use locops_core::ports::{ApplyOutcome, GatewayProviderPort, ValidationOutcome};

/// Deterministic, thread-safe in-memory double implementing `GatewayProviderPort`.
#[derive(Debug)]
pub struct InMemoryGatewayProvider {
    info: GatewayProviderInfo,
    capabilities: GatewayCapabilities,
    status: RwLock<GatewayStatus>,
    active_config: RwLock<GatewayConfigSnapshot>,
    snapshot_history: RwLock<Vec<GatewayConfigSnapshot>>,
    injected_validation_error: RwLock<Option<String>>,
    injected_apply_error: RwLock<Option<String>>,
}

impl Default for InMemoryGatewayProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryGatewayProvider {
    /// Creates a new `InMemoryGatewayProvider` initialized with standard capabilities and clean initial state.
    #[must_use]
    pub fn new() -> Self {
        let initial_snapshot = GatewayConfigSnapshot {
            id: "snap-genesis-0000".to_string(),
            timestamp_epoch_s: current_timestamp(),
            routes: Vec::new(),
            config_hash: compute_routes_hash(&[]),
            mode: GatewayManagementMode::LocOpsManaged,
        };

        let initial_status = GatewayStatus {
            is_installed: true,
            service_status: ServiceStatus::Running,
            admin_api_status: AdminApiStatus::Reachable {
                endpoint: "http://127.0.0.1:2019".to_string(),
            },
            listening_ports: vec![80, 443, 2019],
            active_routes_count: 0,
            active_snapshot_id: Some(initial_snapshot.id.clone()),
            mode: GatewayManagementMode::LocOpsManaged,
            last_reload_epoch_s: Some(initial_snapshot.timestamp_epoch_s),
        };

        let capabilities = GatewayCapabilities {
            zero_downtime_reload: true,
            dry_run_validation: true,
            dynamic_api: true,
            tls_automatic: true,
            tls_custom_cert: true,
            tls_internal_ca: true,
            websocket: true,
            http3: true,
            active_config_inspection: true,
            native_config_export: true,
            metrics: true,
            supported_management_modes: vec![
                GatewayManagementMode::LocOpsManaged,
                GatewayManagementMode::ExternallyManaged,
                GatewayManagementMode::Hybrid,
            ],
        };

        Self {
            info: GatewayProviderInfo {
                name: "In-Memory Test Gateway".to_string(),
                kind: GatewayKind::Custom("in-memory".to_string()),
                version: Some("v2.8.4-mock".to_string()),
                binary_path: None,
            },
            capabilities,
            status: RwLock::new(initial_status),
            active_config: RwLock::new(initial_snapshot),
            snapshot_history: RwLock::new(Vec::new()),
            injected_validation_error: RwLock::new(None),
            injected_apply_error: RwLock::new(None),
        }
    }

    /// Builder override for testing capability subsets (e.g. providers lacking dynamic API or zero-downtime).
    #[must_use]
    pub fn with_capabilities(mut self, caps: GatewayCapabilities) -> Self {
        self.capabilities = caps;
        self
    }

    /// Injects an artificial validation error for testing error-handling and UI rejection flows.
    pub fn set_injected_validation_error(&self, error: Option<String>) {
        *self.injected_validation_error.write() = error;
    }

    /// Injects an artificial apply failure for testing rollback and recovery flows.
    pub fn set_injected_apply_error(&self, error: Option<String>) {
        *self.injected_apply_error.write() = error;
    }

    /// Sets the simulated installation status.
    pub fn set_installed(&self, installed: bool) {
        self.status.write().is_installed = installed;
    }

    /// Sets the simulated background service status.
    pub fn set_service_status(&self, service_status: ServiceStatus) {
        self.status.write().service_status = service_status;
    }

    /// Returns the number of snapshots preserved in history.
    #[must_use]
    pub fn history_count(&self) -> usize {
        self.snapshot_history.read().len()
    }
}

impl GatewayProviderPort for InMemoryGatewayProvider {
    fn provider_name(&self) -> &str {
        &self.info.name
    }

    fn info(&self) -> GatewayProviderInfo {
        self.info.clone()
    }

    fn capabilities(&self) -> GatewayCapabilities {
        self.capabilities.clone()
    }

    fn inspect_status(&self) -> Result<GatewayStatus, AppError> {
        Ok(self.status.read().clone())
    }

    fn inspect_active_config(&self) -> Result<GatewayConfigSnapshot, AppError> {
        Ok(self.active_config.read().clone())
    }

    fn validate_candidate(&self, routes: &[Route]) -> Result<ValidationOutcome, AppError> {
        // Check for injected simulated error
        if let Some(err) = self.injected_validation_error.read().as_ref() {
            return Ok(ValidationOutcome {
                is_valid: false,
                diagnostics: vec![err.clone()],
                structured_diagnostics: vec![ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: err.clone(),
                    line: None,
                    directive: None,
                }],
            });
        }

        // Domain collision check within candidate set
        let mut seen_domains = HashSet::new();
        let mut diagnostics = Vec::new();
        let mut structured = Vec::new();

        for route in routes {
            let domain_str = route.domain.to_string();
            if !seen_domains.insert(domain_str.clone()) {
                let msg = format!("duplicate domain collision in candidate set: '{domain_str}'");
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: Some(domain_str.clone()),
                });
            }

            if route.target.port() == 0 {
                let msg = format!("invalid upstream port 0 for route '{domain_str}'");
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: Some(route.target.address()),
                });
            }
        }

        if diagnostics.is_empty() {
            Ok(ValidationOutcome::success())
        } else {
            Ok(ValidationOutcome {
                is_valid: false,
                diagnostics,
                structured_diagnostics: structured,
            })
        }
    }

    fn apply_candidate(&self, routes: &[Route]) -> Result<ApplyOutcome, AppError> {
        let start_time = SystemTime::now();

        // 1. Dry-run validation check
        let validation = self.validate_candidate(routes)?;
        if !validation.is_valid {
            return Ok(ApplyOutcome::failure(format!(
                "candidate validation failed: {}",
                validation.diagnostics.join("; ")
            )));
        }

        // 2. Injected apply error check
        if let Some(err) = self.injected_apply_error.read().as_ref() {
            return Ok(ApplyOutcome::failure(err.clone()));
        }

        // 3. Pre-snapshot preservation: push current active config onto history stack
        let pre_snapshot = self.active_config.read().clone();
        self.snapshot_history.write().push(pre_snapshot);

        // 4. Formulate new snapshot
        let new_snapshot_id = format!("snap-{}", Uuid::new_v4());
        let now = current_timestamp();
        let hash = compute_routes_hash(routes);

        let new_snapshot = GatewayConfigSnapshot {
            id: new_snapshot_id.clone(),
            timestamp_epoch_s: now,
            routes: routes.to_vec(),
            config_hash: hash,
            mode: GatewayManagementMode::LocOpsManaged,
        };

        // 5. Commit state atomically
        *self.active_config.write() = new_snapshot;

        let mut status_guard = self.status.write();
        status_guard.active_routes_count = routes.len();
        status_guard.active_snapshot_id = Some(new_snapshot_id.clone());
        status_guard.last_reload_epoch_s = Some(now);

        let elapsed = SystemTime::now()
            .duration_since(start_time)
            .unwrap_or_default()
            .as_millis() as u64;

        Ok(ApplyOutcome::success_with_snapshot(
            routes.len(),
            new_snapshot_id,
            elapsed,
        ))
    }

    fn rollback(&self, snapshot_id: Option<&str>) -> Result<RollbackOutcome, AppError> {
        let mut history = self.snapshot_history.write();
        if history.is_empty() {
            return Ok(RollbackOutcome::failure(
                snapshot_id.unwrap_or("none").to_string(),
                "cannot rollback: snapshot history is empty".to_string(),
            ));
        }

        let target_snapshot = if let Some(id) = snapshot_id {
            // Find specific snapshot by ID
            let pos = history.iter().position(|s| s.id == id);
            match pos {
                Some(index) => history.remove(index),
                None => {
                    return Ok(RollbackOutcome::failure(
                        id.to_string(),
                        format!("snapshot '{id}' not found in history"),
                    ));
                }
            }
        } else {
            // Pop the most recent preceding snapshot
            history.pop().expect("history not empty")
        };

        let restored_id = target_snapshot.id.clone();
        let routes_count = target_snapshot.routes.len();

        // Restore active config
        *self.active_config.write() = target_snapshot;

        // Restore status
        let mut status = self.status.write();
        status.active_routes_count = routes_count;
        status.active_snapshot_id = Some(restored_id.clone());
        status.last_reload_epoch_s = Some(current_timestamp());

        Ok(RollbackOutcome::success(restored_id, routes_count))
    }

    fn collect_diagnostics(&self) -> Result<GatewayDiagnostics, AppError> {
        let status = self.inspect_status()?;
        let caps = self.capabilities();
        let active = self.inspect_active_config()?;

        let summary = format!(
            "Provider: {}\nStatus: {:?}\nActive Snapshot: {}\nRoutes Count: {}\nListening Ports: {:?}",
            self.info.name, status.service_status, active.id, active.routes.len(), status.listening_ports
        );

        Ok(GatewayDiagnostics {
            provider_info: self.info.clone(),
            status,
            capabilities: caps,
            diagnostics_summary: summary,
            collected_at_epoch_s: current_timestamp(),
        })
    }
}

fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn compute_routes_hash(routes: &[Route]) -> String {
    let mut hasher = Sha256::new();
    for route in routes {
        hasher.update(route.id.0.as_bytes());
        hasher.update(route.domain.to_string().as_bytes());
        hasher.update(route.target.address().as_bytes());
    }
    format!("{:x}", hasher.finalize())
}
