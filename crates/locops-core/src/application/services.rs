//! Application services orchestrating use cases, business validation, and operational change protocols.

use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::domain::app_error::AppError;
use crate::domain::certificates::{CaTrustStatus, CertificateMetadata};
use crate::domain::errors::DomainError;
use crate::domain::models::{
    ChangeOperation, ChangeRecord, DomainName, HeaderRule, Project, ProjectId, Route, RouteId,
    RouteStatus, TlsMode, UpstreamTarget,
};
use crate::ports::{
    ApplyOutcome, CaTrustPort, CertificateRepositoryPort, GatewayProviderPort,
    ProjectRepositoryPort, RouteRepositoryPort,
};

fn default_true() -> bool {
    true
}

/// Command DTO for registering a new Route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRouteCommand {
    pub project_id: ProjectId,
    pub domain: String,
    pub target_host: String,
    pub target_port: u16,
    pub tls_mode: TlsMode,
    #[serde(default = "default_true")]
    pub websocket_support: bool,
    #[serde(default)]
    pub custom_headers: Vec<HeaderRule>,
    #[serde(default = "default_true")]
    pub auto_apply: bool,
}

impl RegisterRouteCommand {
    /// Creates a basic register command with default WebSocket support and no custom headers.
    #[must_use]
    pub fn new(
        project_id: ProjectId,
        domain: impl Into<String>,
        target_host: impl Into<String>,
        target_port: u16,
        tls_mode: TlsMode,
    ) -> Self {
        Self {
            project_id,
            domain: domain.into(),
            target_host: target_host.into(),
            target_port,
            tls_mode,
            websocket_support: true,
            custom_headers: Vec::new(),
            auto_apply: true,
        }
    }
}

/// Command DTO for updating an existing Route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRouteCommand {
    pub id: RouteId,
    pub project_id: Option<ProjectId>,
    pub domain: String,
    pub target_host: String,
    pub target_port: u16,
    pub tls_mode: TlsMode,
    #[serde(default = "default_true")]
    pub websocket_support: bool,
    #[serde(default)]
    pub custom_headers: Vec<HeaderRule>,
    #[serde(default = "default_true")]
    pub auto_apply: bool,
}

/// Use-case service managing Projects.
#[derive(Debug, Clone)]
pub struct ProjectService<P: ProjectRepositoryPort> {
    project_repo: Arc<P>,
}

impl<P: ProjectRepositoryPort> ProjectService<P> {
    /// Creates a new ProjectService instance.
    #[must_use]
    pub fn new(project_repo: Arc<P>) -> Self {
        Self { project_repo }
    }

    /// Creates and persists a new Project entity.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if the project name is invalid, or `DomainError::Repository` on persistence error.
    pub fn create_project(
        &self,
        name: &str,
        root_path: Option<String>,
        now_epoch_s: u64,
    ) -> Result<Project, DomainError> {
        self.create_project_with_icon(name, root_path, None, now_epoch_s)
    }

    /// Creates and persists a new Project entity with a custom icon and color.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if the project name, icon, or color is invalid, or `DomainError::Repository` on persistence error.
    pub fn create_project_with_appearance(
        &self,
        name: &str,
        root_path: Option<String>,
        icon: Option<&str>,
        icon_color: Option<&str>,
        now_epoch_s: u64,
    ) -> Result<Project, DomainError> {
        let project = Project::new_with_appearance(name, root_path, icon, icon_color, now_epoch_s)?;
        self.project_repo.save_project(&project)?;
        Ok(project)
    }

    /// Creates and persists a new Project entity with a custom icon.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if the project name or icon is invalid, or `DomainError::Repository` on persistence error.
    pub fn create_project_with_icon(
        &self,
        name: &str,
        root_path: Option<String>,
        icon: Option<&str>,
        now_epoch_s: u64,
    ) -> Result<Project, DomainError> {
        self.create_project_with_appearance(name, root_path, icon, None, now_epoch_s)
    }

    /// Updates an existing Project's name, root path, icon, and icon color.
    ///
    /// # Errors
    /// Returns `DomainError::NotFound` if the project does not exist, `DomainError::Validation` on invalid input, or `DomainError::Repository` on persistence error.
    pub fn update_project(
        &self,
        id: &ProjectId,
        name: &str,
        root_path: Option<String>,
        icon: Option<&str>,
        icon_color: Option<&str>,
    ) -> Result<Project, DomainError> {
        let mut existing = self
            .project_repo
            .get_project(id)?
            .ok_or_else(|| DomainError::ProjectNotFound(id.to_string()))?;
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(DomainError::Validation(
                "project name cannot be empty".to_string(),
            ));
        }
        let normalized_icon = crate::domain::models::normalize_project_icon(icon)?;
        let normalized_color = crate::domain::models::normalize_project_icon_color(icon_color)?;
        existing.name = trimmed_name.to_string();
        existing.root_path = root_path;
        existing.icon = normalized_icon;
        existing.icon_color = normalized_color;
        self.project_repo.save_project(&existing)?;
        Ok(existing)
    }

    /// Retrieves a Project by its identifier.
    ///
    /// # Errors
    /// Returns `DomainError::Repository` on persistence read error.
    pub fn get_project(&self, id: &ProjectId) -> Result<Option<Project>, DomainError> {
        self.project_repo.get_project(id)
    }

    /// Lists all registered Projects.
    ///
    /// # Errors
    /// Returns `DomainError::Repository` on persistence read error.
    pub fn list_projects(&self) -> Result<Vec<Project>, DomainError> {
        self.project_repo.list_projects()
    }

    /// Reorders Projects according to `ordered_ids` and returns the updated list.
    ///
    /// # Errors
    /// Returns `DomainError::Repository` on persistence write/read error.
    pub fn reorder_projects(&self, ordered_ids: &[ProjectId]) -> Result<Vec<Project>, DomainError> {
        self.project_repo.reorder_projects(ordered_ids)?;
        self.project_repo.list_projects()
    }

    /// Deletes a Project by its identifier.
    ///
    /// # Errors
    /// Returns `DomainError::Repository` on persistence delete error.
    pub fn delete_project(&self, id: &ProjectId) -> Result<bool, DomainError> {
        self.project_repo.delete_project(id)
    }
}

/// Use-case service orchestrating Route registration, validation, and Gateway synchronization.
#[derive(Debug, Clone)]
pub struct RouteService<R: RouteRepositoryPort, P: ProjectRepositoryPort, G: GatewayProviderPort> {
    route_repo: Arc<R>,
    project_repo: Arc<P>,
    gateway: Arc<G>,
}

impl<R: RouteRepositoryPort, P: ProjectRepositoryPort, G: GatewayProviderPort>
    RouteService<R, P, G>
{
    /// Creates a new RouteService instance.
    #[must_use]
    pub fn new(route_repo: Arc<R>, project_repo: Arc<P>, gateway: Arc<G>) -> Self {
        Self {
            route_repo,
            project_repo,
            gateway,
        }
    }

    /// Registers a new Route following the operational change protocol:
    /// 1. Verify parent Project exists.
    /// 2. Parse and validate DomainName and UpstreamTarget.
    /// 3. Verify domain name uniqueness (no collisions).
    /// 4. Construct candidate configuration.
    /// 5. Validate candidate through GatewayProviderPort.
    /// 6. Apply candidate through GatewayProviderPort.
    /// 7. Commit Route to RouteRepositoryPort on verified success.
    ///
    /// # Errors
    /// Returns appropriate `DomainError` if validation, conflict, gateway apply, or persistence fails.
    pub fn register_route(
        &self,
        command: RegisterRouteCommand,
        now_epoch_s: u64,
    ) -> Result<Route, DomainError> {
        // Step 1: Verify parent Project exists
        let project = self.project_repo.get_project(&command.project_id)?;
        if project.is_none() {
            return Err(DomainError::ProjectNotFound(command.project_id.to_string()));
        }

        // Step 2: Validate DomainName and UpstreamTarget
        let domain = DomainName::parse(&command.domain)?;
        let target = UpstreamTarget::new(&command.target_host, command.target_port)?;

        // Step 3: Check for domain collision
        if let Some(existing) = self.route_repo.find_by_domain(&domain)? {
            return Err(DomainError::RouteConflict(existing.domain.to_string()));
        }

        // Step 4: Construct candidate Route
        let mut candidate = Route::new(
            command.project_id,
            domain,
            target,
            command.tls_mode,
            now_epoch_s,
        )
        .with_options(command.websocket_support, command.custom_headers);

        if command.auto_apply {
            // Step 5: Gather candidate routes set
            let mut candidate_set: Vec<Route> = self
                .route_repo
                .list_all_routes()?
                .into_iter()
                .filter(|r| r.status == RouteStatus::Active)
                .collect();
            candidate_set.push(candidate.clone());

            // Step 6: Validate candidate configuration with Gateway Provider
            let validation = self.gateway.validate_candidate(&candidate_set)?;
            if !validation.is_valid {
                let error_msg = if validation.diagnostics.is_empty() {
                    "gateway candidate validation rejected without message".to_string()
                } else {
                    validation.diagnostics.join("; ")
                };
                return Err(DomainError::Validation(format!(
                    "gateway candidate invalid: {error_msg}"
                )));
            }

            // Step 7: Apply candidate configuration to Gateway Provider
            let apply = self.gateway.apply_candidate(&candidate_set)?;
            if !apply.applied {
                return Err(DomainError::Gateway(format!(
                    "failed to apply candidate to {}: {}",
                    self.gateway.provider_name(),
                    apply.message
                )));
            }

            candidate.status = RouteStatus::Active;
        } else {
            candidate.status = RouteStatus::Inactive;
        }

        // Step 8: Commit Route to storage; rollback gateway if persistence fails
        if let Err(save_err) = self.route_repo.save_route(&candidate) {
            if command.auto_apply {
                match self.gateway.rollback(None) {
                    Ok(rb) if rb.restored => {
                        return Err(DomainError::Repository(format!(
                            "failed to persist route ({save_err}); gateway configuration rolled back"
                        )));
                    }
                    Ok(rb) => {
                        return Err(DomainError::Repository(format!(
                            "failed to persist route ({save_err}); gateway rollback did not restore ({})",
                            rb.message
                        )));
                    }
                    Err(rb_err) => {
                        return Err(DomainError::Repository(format!(
                            "failed to persist route ({save_err}); gateway rollback also failed ({rb_err})"
                        )));
                    }
                }
            }
            return Err(save_err);
        }

        Ok(candidate)
    }

    /// Updates an existing Route and optionally synchronizes with the Gateway Provider.
    ///
    /// # Errors
    /// Returns `DomainError` if the route is not found, domain conflicts, validation fails, or persistence fails.
    pub fn update_route(
        &self,
        command: UpdateRouteCommand,
        _now_epoch_s: u64,
    ) -> Result<Route, DomainError> {
        let existing = self
            .route_repo
            .get_route(&command.id)?
            .ok_or_else(|| DomainError::RouteNotFound(command.id.to_string()))?;

        let project_id = match command.project_id {
            Some(pid) => {
                if pid != existing.project_id && self.project_repo.get_project(&pid)?.is_none() {
                    return Err(DomainError::ProjectNotFound(pid.to_string()));
                }
                pid
            }
            None => existing.project_id,
        };

        let domain = DomainName::parse(&command.domain)?;
        let target = UpstreamTarget::new(&command.target_host, command.target_port)?;

        // If domain changed, check for conflict
        if domain != existing.domain {
            if let Some(conflict) = self.route_repo.find_by_domain(&domain)? {
                if conflict.id != existing.id {
                    return Err(DomainError::RouteConflict(conflict.domain.to_string()));
                }
            }
        }

        let updated = Route {
            id: existing.id,
            project_id,
            domain,
            target,
            tls_mode: command.tls_mode,
            status: existing.status,
            created_at_epoch_s: existing.created_at_epoch_s,
            websocket_support: command.websocket_support,
            custom_headers: command.custom_headers,
        };

        if command.auto_apply && updated.status == RouteStatus::Active {
            let candidate_set: Vec<Route> = self
                .route_repo
                .list_all_routes()?
                .into_iter()
                .map(|r| {
                    if r.id == updated.id {
                        updated.clone()
                    } else {
                        r
                    }
                })
                .filter(|r| r.status == RouteStatus::Active)
                .collect();

            let validation = self.gateway.validate_candidate(&candidate_set)?;
            if !validation.is_valid {
                let error_msg = validation.diagnostics.join("; ");
                return Err(DomainError::Validation(format!(
                    "gateway candidate invalid: {error_msg}"
                )));
            }

            let apply = self.gateway.apply_candidate(&candidate_set)?;
            if !apply.applied {
                return Err(DomainError::Gateway(format!(
                    "failed to apply candidate to {}: {}",
                    self.gateway.provider_name(),
                    apply.message
                )));
            }
        }

        self.route_repo.save_route(&updated)?;
        Ok(updated)
    }

    /// Toggles the operational status of a Route (Active <-> Inactive).
    ///
    /// # Errors
    /// Returns `DomainError` if route is missing or gateway synchronization fails.
    pub fn toggle_route_status(
        &self,
        id: &RouteId,
        enabled: bool,
        auto_apply: bool,
    ) -> Result<Route, DomainError> {
        let mut route = self
            .route_repo
            .get_route(id)?
            .ok_or_else(|| DomainError::RouteNotFound(id.to_string()))?;

        route.status = if enabled {
            RouteStatus::Active
        } else {
            RouteStatus::Inactive
        };

        if auto_apply {
            let candidate_set: Vec<Route> = self
                .route_repo
                .list_all_routes()?
                .into_iter()
                .map(|r| if r.id == route.id { route.clone() } else { r })
                .filter(|r| r.status == RouteStatus::Active)
                .collect();

            let validation = self.gateway.validate_candidate(&candidate_set)?;
            if !validation.is_valid {
                let error_msg = validation.diagnostics.join("; ");
                return Err(DomainError::Validation(format!(
                    "gateway candidate invalid: {error_msg}"
                )));
            }

            let apply = self.gateway.apply_candidate(&candidate_set)?;
            if !apply.applied {
                return Err(DomainError::Gateway(format!(
                    "failed to sync gateway on status toggle: {}",
                    apply.message
                )));
            }
        }

        self.route_repo.save_route(&route)?;
        Ok(route)
    }

    /// Retrieves a route by its identifier.
    ///
    /// # Errors
    /// Returns `DomainError::Repository` on read error.
    pub fn get_route(&self, id: &RouteId) -> Result<Option<Route>, DomainError> {
        self.route_repo.get_route(id)
    }

    /// Synchronizes all currently active routes with the Gateway Provider.
    ///
    /// # Errors
    /// Returns `DomainError` on validation or gateway sync failure.
    pub fn sync_gateway(&self) -> Result<ApplyOutcome, DomainError> {
        let active_routes: Vec<Route> = self
            .route_repo
            .list_all_routes()?
            .into_iter()
            .filter(|r| r.status == RouteStatus::Active)
            .collect();

        let validation = self.gateway.validate_candidate(&active_routes)?;
        if !validation.is_valid {
            let error_msg = validation.diagnostics.join("; ");
            return Err(DomainError::Validation(format!(
                "gateway candidate invalid: {error_msg}"
            )));
        }

        let apply = self.gateway.apply_candidate(&active_routes)?;
        if !apply.applied {
            return Err(DomainError::Gateway(format!(
                "failed to apply candidate to {}: {}",
                self.gateway.provider_name(),
                apply.message
            )));
        }

        Ok(apply)
    }

    /// Lists all routes associated with a project.
    ///
    /// # Errors
    /// Returns `DomainError::Repository` on read error.
    pub fn list_routes_for_project(
        &self,
        project_id: &ProjectId,
    ) -> Result<Vec<Route>, DomainError> {
        self.route_repo.list_routes_for_project(project_id)
    }

    /// Lists all routes in the system.
    ///
    /// # Errors
    /// Returns `DomainError::Repository` on read error.
    pub fn list_all_routes(&self) -> Result<Vec<Route>, DomainError> {
        self.route_repo.list_all_routes()
    }

    /// Deletes a route and updates the Gateway Provider.
    ///
    /// # Errors
    /// Returns `DomainError` on deletion or gateway sync failure.
    pub fn delete_route(&self, id: &RouteId) -> Result<bool, DomainError> {
        self.delete_route_with_options(id, true)
    }

    /// Deletes a route with optional Gateway synchronization.
    ///
    /// # Errors
    /// Returns `DomainError` on deletion or gateway sync failure.
    pub fn delete_route_with_options(
        &self,
        id: &RouteId,
        auto_apply: bool,
    ) -> Result<bool, DomainError> {
        let route = self.route_repo.get_route(id)?;
        let Some(existing) = route else {
            return Ok(false);
        };

        if auto_apply && existing.status == RouteStatus::Active {
            // Remove from candidate set and re-apply to gateway
            let candidate_set: Vec<Route> = self
                .route_repo
                .list_all_routes()?
                .into_iter()
                .filter(|r| r.id != existing.id && r.status == RouteStatus::Active)
                .collect();

            let apply = self.gateway.apply_candidate(&candidate_set)?;
            if !apply.applied {
                return Err(DomainError::Gateway(format!(
                    "failed to update gateway upon route deletion: {}",
                    apply.message
                )));
            }
        }

        self.route_repo.delete_route(id)
    }
}

/// Operational change protocol coordinator for safe state transitions.
#[derive(Debug, Default)]
pub struct OperationalChangeCoordinator;

impl OperationalChangeCoordinator {
    /// Creates a new ChangeRecord capturing before/after state for audit and rollback.
    #[must_use]
    pub fn create_record(
        operation: ChangeOperation,
        route_id: RouteId,
        baseline: Option<Route>,
        candidate: Option<Route>,
        timestamp_epoch_s: u64,
    ) -> ChangeRecord {
        ChangeRecord {
            operation,
            route_id,
            baseline_route: baseline,
            candidate_route: candidate,
            timestamp_epoch_s,
        }
    }
}

/// Service coordinating TLS certificate inventory, local CA trust assessment, and route associations.
pub struct CertificateService {
    repo: Arc<dyn CertificateRepositoryPort>,
    ca_trust: Arc<dyn CaTrustPort>,
    route_repo: Arc<dyn RouteRepositoryPort>,
}

impl CertificateService {
    /// Creates a new CertificateService instance.
    pub fn new(
        repo: Arc<dyn CertificateRepositoryPort>,
        ca_trust: Arc<dyn CaTrustPort>,
        route_repo: Arc<dyn RouteRepositoryPort>,
    ) -> Self {
        Self {
            repo,
            ca_trust,
            route_repo,
        }
    }

    /// Aggregates all certificates: persisted custom certificates and discovered Caddy certificates.
    /// Correlates with active routes to populate `in_use_by_routes`.
    pub fn list_certificates(
        &self,
        discovered_caddy_certs: Vec<CertificateMetadata>,
    ) -> Result<Vec<CertificateMetadata>, AppError> {
        let custom_certs = self.repo.list_all()?;
        let routes = self.route_repo.list_all_routes().map_err(AppError::from)?;

        let mut all_certs = Vec::new();
        let mut seen_fingerprints = std::collections::HashSet::new();

        // Add discovered Caddy certificates first
        for mut cert in discovered_caddy_certs {
            cert.in_use_by_routes = routes
                .iter()
                .filter(|r| cert.matches_domain(r.domain.as_str()))
                .map(|r| r.domain.as_str().to_string())
                .collect();
            seen_fingerprints.insert(cert.fingerprint_sha256.clone());
            all_certs.push(cert);
        }

        // Add custom imported certificates
        for mut cert in custom_certs {
            if !seen_fingerprints.contains(&cert.fingerprint_sha256) {
                cert.in_use_by_routes = routes
                    .iter()
                    .filter(|r| cert.matches_domain(r.domain.as_str()))
                    .map(|r| r.domain.as_str().to_string())
                    .collect();
                seen_fingerprints.insert(cert.fingerprint_sha256.clone());
                all_certs.push(cert);
            }
        }

        // Sort by expiration ascending
        all_certs.sort_by_key(|c| c.not_after_epoch_s);
        Ok(all_certs)
    }

    /// Retrieves a single certificate by ID.
    pub fn get_certificate(&self, id: &str) -> Result<Option<CertificateMetadata>, AppError> {
        self.repo.get_by_id(id)
    }

    /// Persists a custom certificate metadata record.
    pub fn save_certificate(&self, cert: &CertificateMetadata) -> Result<(), AppError> {
        self.repo.save(cert)
    }

    /// Deletes a custom certificate by ID.
    pub fn delete_certificate(&self, id: &str) -> Result<bool, AppError> {
        self.repo.delete(id)
    }

    /// Evaluates CA trust status using the platform CaTrustPort.
    pub fn assess_ca_trust(&self, mut status: CaTrustStatus) -> Result<CaTrustStatus, AppError> {
        if let Some(ref pem) = status.root_cert_pem {
            let is_trusted = self
                .ca_trust
                .check_ca_trust(pem, &status.thumbprint_sha256)?;
            status.is_system_trusted = is_trusted;
            if !is_trusted {
                status.remediation_hint = Some(
                    "Install Caddy's local root certificate into the OS trust store via 'caddy trust' or export root.crt manually."
                        .to_string(),
                );
            } else {
                status.remediation_hint = None;
            }
        }
        Ok(status)
    }
}
