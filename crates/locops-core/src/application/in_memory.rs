//! In-memory thread-safe repository and gateway doubles for unit and integration testing.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use crate::domain::app_error::AppError;
use crate::domain::certificates::CertificateMetadata;
use crate::domain::errors::DomainError;
use crate::domain::firewall::{
    FirewallOperationKind, FirewallRule, FirewallTransitionRecord, ScopedFirewallRule,
};
use crate::domain::gateway::{
    AdminApiStatus, GatewayCapabilities, GatewayConfigSnapshot, GatewayDiagnostics, GatewayKind,
    GatewayManagementMode, GatewayProviderInfo, GatewayStatus, RollbackOutcome,
};
use crate::domain::helper::{
    HelperError, HelperErrorCode, PrivilegedRequest, PrivilegedResponse, HELPER_PROTOCOL_VERSION,
};
use crate::domain::models::{DomainName, Project, ProjectId, Route, RouteId};
use crate::domain::platform::{
    DiscoveredSystemService, PlatformCapabilities, PlatformKind, PortStatus, ServiceStatus,
};
use crate::ports::certificates::{CaTrustPort, CertificateRepositoryPort};
use crate::ports::{
    ApplyOutcome, FirewallDiscoveryPort, FirewallManagerPort, GatewayProviderPort, HelperHealth,
    PlatformInfoPort, PortInspectorPort, PrivilegedHelperPort, ProcessInspectorPort,
    ProjectRepositoryPort, RouteRepositoryPort, ServiceManagerPort, SystemServiceDiscoveryPort,
    ValidationOutcome,
};

/// In-memory implementation of `ProjectRepositoryPort`.
#[derive(Debug, Clone, Default)]
pub struct InMemoryProjectRepository {
    projects: Arc<RwLock<HashMap<ProjectId, Project>>>,
}

impl InMemoryProjectRepository {
    /// Creates a new empty in-memory project repository.
    #[must_use]
    pub fn new() -> Self {
        Self {
            projects: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl ProjectRepositoryPort for InMemoryProjectRepository {
    fn save_project(&self, project: &Project) -> Result<(), DomainError> {
        let mut guard = self
            .projects
            .write()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        let mut stored = project.clone();
        if let Some(existing) = guard.get(&project.id) {
            if stored.sort_order == 0 {
                stored.sort_order = existing.sort_order;
            }
        } else if stored.sort_order <= 0 {
            stored.sort_order = guard
                .values()
                .map(|p| p.sort_order)
                .max()
                .map_or(0, |m| m + 1);
        }
        guard.insert(project.id, stored);
        Ok(())
    }

    fn get_project(&self, id: &ProjectId) -> Result<Option<Project>, DomainError> {
        let guard = self
            .projects
            .read()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        Ok(guard.get(id).cloned())
    }

    fn list_projects(&self) -> Result<Vec<Project>, DomainError> {
        let guard = self
            .projects
            .read()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        let mut list: Vec<Project> = guard.values().cloned().collect();
        list.sort_by_key(|p| (p.sort_order, p.created_at_epoch_s));
        Ok(list)
    }

    fn reorder_projects(&self, ordered_ids: &[ProjectId]) -> Result<(), DomainError> {
        let mut guard = self
            .projects
            .write()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        let mut seen = std::collections::HashSet::new();
        let mut next_order: i64 = 0;
        for id in ordered_ids {
            if seen.insert(*id) {
                if let Some(proj) = guard.get_mut(id) {
                    proj.sort_order = next_order;
                    next_order += 1;
                }
            }
        }
        let mut remaining: Vec<ProjectId> = guard
            .values()
            .filter(|p| !seen.contains(&p.id))
            .map(|p| p.id)
            .collect();
        remaining.sort_by_key(|id| {
            let p = &guard[id];
            (p.sort_order, p.created_at_epoch_s)
        });
        for id in remaining {
            if let Some(proj) = guard.get_mut(&id) {
                proj.sort_order = next_order;
                next_order += 1;
            }
        }
        Ok(())
    }

    fn delete_project(&self, id: &ProjectId) -> Result<bool, DomainError> {
        let mut guard = self
            .projects
            .write()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        Ok(guard.remove(id).is_some())
    }
}

/// In-memory implementation of `RouteRepositoryPort`.
#[derive(Debug, Clone, Default)]
pub struct InMemoryRouteRepository {
    routes: Arc<RwLock<HashMap<RouteId, Route>>>,
}

impl InMemoryRouteRepository {
    /// Creates a new empty in-memory route repository.
    #[must_use]
    pub fn new() -> Self {
        Self {
            routes: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl RouteRepositoryPort for InMemoryRouteRepository {
    fn save_route(&self, route: &Route) -> Result<(), DomainError> {
        let mut guard = self
            .routes
            .write()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        guard.insert(route.id, route.clone());
        Ok(())
    }

    fn get_route(&self, id: &RouteId) -> Result<Option<Route>, DomainError> {
        let guard = self
            .routes
            .read()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        Ok(guard.get(id).cloned())
    }

    fn find_by_domain(&self, domain: &DomainName) -> Result<Option<Route>, DomainError> {
        let guard = self
            .routes
            .read()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        Ok(guard
            .values()
            .find(|r| r.domain.as_str() == domain.as_str())
            .cloned())
    }

    fn list_routes_for_project(&self, project_id: &ProjectId) -> Result<Vec<Route>, DomainError> {
        let guard = self
            .routes
            .read()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        Ok(guard
            .values()
            .filter(|r| r.project_id == *project_id)
            .cloned()
            .collect())
    }

    fn list_all_routes(&self) -> Result<Vec<Route>, DomainError> {
        let guard = self
            .routes
            .read()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        Ok(guard.values().cloned().collect())
    }

    fn delete_route(&self, id: &RouteId) -> Result<bool, DomainError> {
        let mut guard = self
            .routes
            .write()
            .map_err(|e| DomainError::Repository(format!("lock error: {e}")))?;
        Ok(guard.remove(id).is_some())
    }
}

/// Mock implementation of `GatewayProviderPort` for test environments.
#[derive(Debug, Clone)]
pub struct MockGatewayProvider {
    pub name: &'static str,
    pub should_fail_validation: bool,
    pub should_fail_apply: bool,
    pub validation_diagnostics: Vec<String>,
}

impl Default for MockGatewayProvider {
    fn default() -> Self {
        Self {
            name: "MockGateway",
            should_fail_validation: false,
            should_fail_apply: false,
            validation_diagnostics: Vec::new(),
        }
    }
}

impl MockGatewayProvider {
    /// Creates a new MockGatewayProvider that succeeds all validations and applies.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl GatewayProviderPort for MockGatewayProvider {
    fn provider_name(&self) -> &str {
        self.name
    }

    fn info(&self) -> GatewayProviderInfo {
        GatewayProviderInfo {
            name: self.name.to_string(),
            kind: GatewayKind::Custom("mock".to_string()),
            version: Some("v1.0.0-mock".to_string()),
            binary_path: None,
        }
    }

    fn capabilities(&self) -> GatewayCapabilities {
        GatewayCapabilities {
            zero_downtime_reload: true,
            dry_run_validation: true,
            dynamic_api: true,
            tls_automatic: true,
            tls_custom_cert: true,
            tls_internal_ca: true,
            websocket: true,
            http3: false,
            active_config_inspection: true,
            native_config_export: true,
            metrics: false,
            supported_management_modes: vec![
                GatewayManagementMode::LocOpsManaged,
                GatewayManagementMode::ExternallyManaged,
            ],
        }
    }

    fn inspect_status(&self) -> Result<GatewayStatus, AppError> {
        Ok(GatewayStatus {
            is_installed: true,
            service_status: ServiceStatus::Running,
            admin_api_status: AdminApiStatus::Reachable {
                endpoint: "http://127.0.0.1:2019".to_string(),
            },
            listening_ports: vec![80, 443],
            active_routes_count: 0,
            active_snapshot_id: Some("mock-snap-init".to_string()),
            mode: GatewayManagementMode::LocOpsManaged,
            last_reload_epoch_s: Some(1700000000),
        })
    }

    fn inspect_active_config(&self) -> Result<GatewayConfigSnapshot, AppError> {
        Ok(GatewayConfigSnapshot {
            id: "mock-snap-init".to_string(),
            timestamp_epoch_s: 1700000000,
            routes: Vec::new(),
            config_hash: "mock-hash".to_string(),
            mode: GatewayManagementMode::LocOpsManaged,
        })
    }

    fn validate_candidate(&self, _routes: &[Route]) -> Result<ValidationOutcome, AppError> {
        if self.should_fail_validation {
            Ok(ValidationOutcome::failure(
                self.validation_diagnostics.clone(),
            ))
        } else {
            Ok(ValidationOutcome::success())
        }
    }

    fn apply_candidate(&self, routes: &[Route]) -> Result<ApplyOutcome, AppError> {
        if self.should_fail_apply {
            Ok(ApplyOutcome::failure("mock apply error".to_string()))
        } else {
            Ok(ApplyOutcome::success_with_snapshot(
                routes.len(),
                "mock-snap-applied".to_string(),
                5,
            ))
        }
    }

    fn rollback(&self, snapshot_id: Option<&str>) -> Result<RollbackOutcome, AppError> {
        Ok(RollbackOutcome::success(
            snapshot_id.unwrap_or("mock-snap-init").to_string(),
            0,
        ))
    }

    fn collect_diagnostics(&self) -> Result<GatewayDiagnostics, AppError> {
        Ok(GatewayDiagnostics {
            provider_info: self.info(),
            status: self.inspect_status()?,
            capabilities: self.capabilities(),
            diagnostics_summary: "Mock diagnostics clean".to_string(),
            collected_at_epoch_s: 1700000000,
        })
    }
}

/// Thread-safe in-memory double for all platform ports, allowing tests to simulate any OS state.
#[derive(Debug, Clone)]
pub struct InMemoryPlatformAdapter {
    capabilities: Arc<RwLock<PlatformCapabilities>>,
    port_statuses: Arc<RwLock<HashMap<u16, PortStatus>>>,
    executables: Arc<RwLock<HashMap<String, PathBuf>>>,
    running_processes: Arc<RwLock<HashSet<String>>>,
    services: Arc<RwLock<HashMap<String, ServiceStatus>>>,
}

impl Default for InMemoryPlatformAdapter {
    fn default() -> Self {
        Self {
            capabilities: Arc::new(RwLock::new(PlatformCapabilities {
                platform: PlatformKind::Windows,
                os_version: "Test OS 1.0".to_string(),
                os_arch: "x86_64".to_string(),
                has_privileged_helper: false,
                supports_system_services: true,
                supports_firewall_management: true,
                firewall_backend: Some("mock-firewall".to_string()),
                supports_credential_vault: true,
            })),
            port_statuses: Arc::new(RwLock::new(HashMap::new())),
            executables: Arc::new(RwLock::new(HashMap::new())),
            running_processes: Arc::new(RwLock::new(HashSet::new())),
            services: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl InMemoryPlatformAdapter {
    /// Creates a new in-memory platform adapter with default mock capabilities.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates the mock capabilities.
    pub fn set_capabilities(&self, caps: PlatformCapabilities) {
        if let Ok(mut lock) = self.capabilities.write() {
            *lock = caps;
        }
    }

    /// Configures the status returned for a specific port.
    pub fn set_port_status(&self, port: u16, status: PortStatus) {
        if let Ok(mut lock) = self.port_statuses.write() {
            lock.insert(port, status);
        }
    }

    /// Registers a simulated executable path for PATH lookup.
    pub fn register_executable(&self, name: impl Into<String>, path: PathBuf) {
        if let Ok(mut lock) = self.executables.write() {
            lock.insert(name.into(), path);
        }
    }

    /// Marks a process as running or stopped.
    pub fn set_process_running(&self, name: impl Into<String>, running: bool) {
        if let Ok(mut lock) = self.running_processes.write() {
            let name_str = name.into();
            if running {
                lock.insert(name_str);
            } else {
                lock.remove(&name_str);
            }
        }
    }

    /// Configures the status of a named system service.
    pub fn set_service_status(&self, service: impl Into<String>, status: ServiceStatus) {
        if let Ok(mut lock) = self.services.write() {
            lock.insert(service.into(), status);
        }
    }
}

impl PlatformInfoPort for InMemoryPlatformAdapter {
    fn current_platform(&self) -> PlatformKind {
        self.capabilities
            .read()
            .map(|c| c.platform)
            .unwrap_or(PlatformKind::Unsupported)
    }

    fn get_capabilities(&self) -> PlatformCapabilities {
        self.capabilities
            .read()
            .map(|c| c.clone())
            .unwrap_or_else(|_| PlatformCapabilities {
                platform: PlatformKind::Unsupported,
                os_version: "unknown".to_string(),
                os_arch: "unknown".to_string(),
                has_privileged_helper: false,
                supports_system_services: false,
                supports_firewall_management: false,
                firewall_backend: None,
                supports_credential_vault: false,
            })
    }
}

impl PortInspectorPort for InMemoryPlatformAdapter {
    fn check_tcp_port(&self, port: u16) -> Result<PortStatus, AppError> {
        let lock = self
            .port_statuses
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(lock.get(&port).cloned().unwrap_or(PortStatus::Available))
    }
}

impl ProcessInspectorPort for InMemoryPlatformAdapter {
    fn find_executable_in_path(&self, binary_name: &str) -> Option<PathBuf> {
        self.executables
            .read()
            .ok()
            .and_then(|lock| lock.get(binary_name).cloned())
    }

    fn is_process_running(&self, process_name: &str) -> bool {
        self.running_processes
            .read()
            .map(|lock| lock.contains(process_name))
            .unwrap_or(false)
    }
}

impl ServiceManagerPort for InMemoryPlatformAdapter {
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatus, AppError> {
        let lock = self
            .services
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(lock
            .get(service_name)
            .copied()
            .unwrap_or(ServiceStatus::NotFound))
    }
}

impl SystemServiceDiscoveryPort for InMemoryPlatformAdapter {
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatus, AppError> {
        ServiceManagerPort::query_service_status(self, service_name)
    }

    fn query_service_binary_path(&self, service_name: &str) -> Option<PathBuf> {
        self.executables
            .read()
            .ok()
            .and_then(|lock| lock.get(service_name).cloned())
    }

    fn enumerate_services_matching(&self, keywords: &[&str]) -> Vec<DiscoveredSystemService> {
        let services_guard = self.services.read().ok();
        let Some(services) = services_guard else {
            return Vec::new();
        };
        let lower_kw: Vec<String> = keywords.iter().map(|k| k.to_ascii_lowercase()).collect();
        services
            .iter()
            .filter(|(name, _)| {
                let n = name.to_ascii_lowercase();
                lower_kw.iter().any(|k| n.contains(k))
            })
            .map(|(name, &status)| DiscoveredSystemService {
                name: name.clone(),
                display_name: name.clone(),
                binary_path: self.query_service_binary_path(name),
                status,
            })
            .collect()
    }

    fn is_process_running(&self, process_name: &str) -> bool {
        ProcessInspectorPort::is_process_running(self, process_name)
    }
}

/// In-memory thread-safe double for the privileged helper port.
#[derive(Debug, Clone)]
pub struct InMemoryPrivilegedHelperAdapter {
    health: Arc<RwLock<HelperHealth>>,
    recorded_requests: Arc<RwLock<Vec<PrivilegedRequest>>>,
    mock_responses: Arc<RwLock<HashMap<Uuid, PrivilegedResponse>>>,
    default_success: Arc<RwLock<bool>>,
}

impl Default for InMemoryPrivilegedHelperAdapter {
    fn default() -> Self {
        Self {
            health: Arc::new(RwLock::new(HelperHealth {
                protocol_version: HELPER_PROTOCOL_VERSION,
                is_elevated: true,
                platform: PlatformKind::Windows,
            })),
            recorded_requests: Arc::new(RwLock::new(Vec::new())),
            mock_responses: Arc::new(RwLock::new(HashMap::new())),
            default_success: Arc::new(RwLock::new(true)),
        }
    }
}

impl InMemoryPrivilegedHelperAdapter {
    /// Creates a new in-memory helper adapter with elevated health and default success.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the health state returned by `check_health`.
    pub fn set_health(&self, health: HelperHealth) {
        if let Ok(mut lock) = self.health.write() {
            *lock = health;
        }
    }

    /// Returns a snapshot of all requests dispatched to this helper.
    pub fn recorded_requests(&self) -> Vec<PrivilegedRequest> {
        self.recorded_requests
            .read()
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    /// Clears recorded requests.
    pub fn clear_recorded(&self) {
        if let Ok(mut lock) = self.recorded_requests.write() {
            lock.clear();
        }
    }

    /// Sets whether unconfigured requests succeed by default.
    pub fn set_default_success(&self, success: bool) {
        if let Ok(mut lock) = self.default_success.write() {
            *lock = success;
        }
    }

    /// Queues a specific response for a given request ID.
    pub fn queue_response(&self, request_id: Uuid, response: PrivilegedResponse) {
        if let Ok(mut lock) = self.mock_responses.write() {
            lock.insert(request_id, response);
        }
    }
}

impl PrivilegedHelperPort for InMemoryPrivilegedHelperAdapter {
    fn execute(&self, request: &PrivilegedRequest) -> Result<PrivilegedResponse, AppError> {
        if let Ok(mut recorded) = self.recorded_requests.write() {
            recorded.push(request.clone());
        }

        if let Ok(mut responses) = self.mock_responses.write() {
            if let Some(resp) = responses.remove(&request.id) {
                return Ok(resp);
            }
        }

        let is_success = self.default_success.read().map(|s| *s).unwrap_or(true);

        if is_success {
            Ok(PrivilegedResponse::success(
                request.id,
                Some(serde_json::json!({ "status": "simulated_before" })),
                Some(serde_json::json!({ "status": "simulated_after" })),
            ))
        } else {
            Ok(PrivilegedResponse::failure(
                request.id,
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    "Simulated in-memory helper execution error",
                )
                .with_rollback(true, true),
            ))
        }
    }

    fn check_health(&self) -> Result<HelperHealth, AppError> {
        self.health
            .read()
            .map(|h| h.clone())
            .map_err(|e| AppError::internal(format!("lock error: {e}")))
    }
}

use crate::domain::dns::{
    DnsDiagnosticResult, DnsRecord, DnsRecordType, DomainRegistryEntry, HostsFileEntry,
    HostsFileInspection,
};
use crate::ports::dns::{DnsResolverPort, DomainRepositoryPort, HostsFilePort};
use std::net::IpAddr;
use std::path::Path;

/// In-memory implementation of `DomainRepositoryPort`.
#[derive(Debug, Clone, Default)]
pub struct InMemoryDomainRepository {
    domains: Arc<RwLock<HashMap<String, DomainRegistryEntry>>>,
}

impl InMemoryDomainRepository {
    /// Creates a new empty in-memory domain repository.
    #[must_use]
    pub fn new() -> Self {
        Self {
            domains: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl DomainRepositoryPort for InMemoryDomainRepository {
    fn save(&self, entry: &DomainRegistryEntry) -> Result<(), AppError> {
        let mut domains = self
            .domains
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        domains.insert(entry.domain.as_str().to_string(), entry.clone());
        Ok(())
    }

    fn get_by_domain(&self, domain: &DomainName) -> Result<Option<DomainRegistryEntry>, AppError> {
        let domains = self
            .domains
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(domains.get(domain.as_str()).cloned())
    }

    fn list_all(&self) -> Result<Vec<DomainRegistryEntry>, AppError> {
        let domains = self
            .domains
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        let mut list: Vec<DomainRegistryEntry> = domains.values().cloned().collect();
        list.sort_by(|a, b| a.domain.as_str().cmp(b.domain.as_str()));
        Ok(list)
    }

    fn delete(&self, domain: &DomainName) -> Result<bool, AppError> {
        let mut domains = self
            .domains
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(domains.remove(domain.as_str()).is_some())
    }

    fn update_diagnostic(
        &self,
        domain: &DomainName,
        result: &DnsDiagnosticResult,
    ) -> Result<(), AppError> {
        let mut domains = self
            .domains
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        if let Some(entry) = domains.get_mut(domain.as_str()) {
            entry.last_diagnostic = Some(result.clone());
            Ok(())
        } else {
            Err(AppError::not_found(format!("domain not found: {domain}")))
        }
    }
}

type MockRecordMap = Arc<RwLock<HashMap<(String, DnsRecordType), Vec<DnsRecord>>>>;

/// Mock implementation of `DnsResolverPort` for unit testing.
#[derive(Debug, Clone, Default)]
pub struct MockDnsResolver {
    records: MockRecordMap,
    system_ips: Arc<RwLock<HashMap<String, Vec<IpAddr>>>>,
}

impl MockDnsResolver {
    /// Creates a new mock DNS resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-populates records for a domain and query type.
    pub fn set_records(&self, domain: &str, record_type: DnsRecordType, records: Vec<DnsRecord>) {
        if let Ok(mut map) = self.records.write() {
            map.insert((domain.to_ascii_lowercase(), record_type), records);
        }
    }

    /// Pre-populates system address resolution for a domain.
    pub fn set_system_ips(&self, domain: &str, ips: Vec<IpAddr>) {
        if let Ok(mut map) = self.system_ips.write() {
            map.insert(domain.to_ascii_lowercase(), ips);
        }
    }
}

impl DnsResolverPort for MockDnsResolver {
    fn query_records(
        &self,
        domain: &DomainName,
        record_type: DnsRecordType,
    ) -> Result<Vec<DnsRecord>, AppError> {
        let map = self
            .records
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(map
            .get(&(domain.as_str().to_ascii_lowercase(), record_type))
            .cloned()
            .unwrap_or_default())
    }

    fn resolve_system(&self, domain: &DomainName) -> Result<Vec<IpAddr>, AppError> {
        let map = self
            .system_ips
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(map
            .get(&domain.as_str().to_ascii_lowercase())
            .cloned()
            .unwrap_or_default())
    }
}

/// Mock implementation of `HostsFilePort` for unit testing.
#[derive(Debug, Clone)]
pub struct MockHostsFileReader {
    path: PathBuf,
    entries: Arc<RwLock<Vec<HostsFileEntry>>>,
}

impl MockHostsFileReader {
    /// Creates a new mock hosts file reader.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            entries: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Adds a hosts file entry to the mock.
    pub fn add_entry(&self, ip: IpAddr, hostname: &str) {
        if let Ok(mut entries) = self.entries.write() {
            let line_number = entries.len() + 1;
            entries.push(HostsFileEntry {
                ip,
                hostname: hostname.to_ascii_lowercase(),
                line_number,
                is_locops_managed: false,
            });
        }
    }
}

impl HostsFilePort for MockHostsFileReader {
    fn hosts_file_path(&self) -> &Path {
        &self.path
    }

    fn read_all_entries(&self) -> Result<Vec<HostsFileEntry>, AppError> {
        let entries = self
            .entries
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(entries.clone())
    }

    fn inspect_domain(&self, domain: &DomainName) -> Result<HostsFileInspection, AppError> {
        let entries = self.read_all_entries()?;
        let target = domain.as_str().to_ascii_lowercase();
        let matching: Vec<HostsFileEntry> = entries
            .into_iter()
            .filter(|e| e.hostname == target)
            .collect();

        Ok(HostsFileInspection {
            path: self.path.to_string_lossy().to_string(),
            exists: true,
            total_entries: matching.len(),
            matching_entries: matching,
        })
    }
}

/// In-memory thread-safe implementation of `CertificateRepositoryPort`.
#[derive(Debug, Clone, Default)]
pub struct InMemoryCertificateRepository {
    certs: Arc<RwLock<HashMap<String, CertificateMetadata>>>,
}

impl InMemoryCertificateRepository {
    /// Creates a new empty in-memory certificate repository.
    #[must_use]
    pub fn new() -> Self {
        Self {
            certs: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl CertificateRepositoryPort for InMemoryCertificateRepository {
    fn save(&self, cert: &CertificateMetadata) -> Result<(), AppError> {
        let mut guard = self
            .certs
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        guard.insert(cert.id.clone(), cert.clone());
        Ok(())
    }

    fn get_by_id(&self, id: &str) -> Result<Option<CertificateMetadata>, AppError> {
        let guard = self
            .certs
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(guard.get(id).cloned())
    }

    fn get_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<Option<CertificateMetadata>, AppError> {
        let guard = self
            .certs
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(guard
            .values()
            .find(|c| c.fingerprint_sha256 == fingerprint)
            .cloned())
    }

    fn list_all(&self) -> Result<Vec<CertificateMetadata>, AppError> {
        let guard = self
            .certs
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(guard.values().cloned().collect())
    }

    fn delete(&self, id: &str) -> Result<bool, AppError> {
        let mut guard = self
            .certs
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(guard.remove(id).is_some())
    }
}

/// In-memory test double for `CaTrustPort`.
#[derive(Debug, Clone, Default)]
pub struct InMemoryCaTrustAdapter {
    trusted_pems: Arc<RwLock<HashSet<String>>>,
}

impl InMemoryCaTrustAdapter {
    /// Creates a new empty in-memory CA trust adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            trusted_pems: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    /// Sets whether a CA root certificate PEM is considered trusted.
    pub fn set_trusted(&self, ca_root_pem: &str, trusted: bool) {
        if let Ok(mut guard) = self.trusted_pems.write() {
            if trusted {
                guard.insert(ca_root_pem.to_string());
            } else {
                guard.remove(ca_root_pem);
            }
        }
    }
}

impl CaTrustPort for InMemoryCaTrustAdapter {
    fn check_ca_trust(&self, ca_root_pem: &str, _thumbprint: &str) -> Result<bool, AppError> {
        let guard = self
            .trusted_pems
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(guard.contains(ca_root_pem))
    }

    fn install_ca_trust(&self, ca_root_pem: &str) -> Result<(), AppError> {
        let mut guard = self
            .trusted_pems
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        guard.insert(ca_root_pem.to_string());
        Ok(())
    }

    fn uninstall_ca_trust(&self, ca_root_pem: &str) -> Result<(), AppError> {
        let mut guard = self
            .trusted_pems
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        guard.remove(ca_root_pem);
        Ok(())
    }
}

/// In-memory test double for `FirewallManagerPort` supporting simulated failures and rollback tracking.
#[derive(Debug, Clone, Default)]
pub struct InMemoryFirewallManager {
    rules: Arc<RwLock<HashMap<String, ScopedFirewallRule>>>,
    fail_on_apply: Arc<RwLock<bool>>,
    fail_on_remove: Arc<RwLock<bool>>,
}

impl InMemoryFirewallManager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures whether future apply operations should simulate an OS-level failure.
    pub fn set_fail_on_apply(&self, fail: bool) {
        if let Ok(mut g) = self.fail_on_apply.write() {
            *g = fail;
        }
    }

    /// Configures whether future remove operations should simulate an OS-level failure.
    pub fn set_fail_on_remove(&self, fail: bool) {
        if let Ok(mut g) = self.fail_on_remove.write() {
            *g = fail;
        }
    }
}

impl FirewallManagerPort for InMemoryFirewallManager {
    fn query_scoped_rule(&self, rule_id: &str) -> Result<Option<ScopedFirewallRule>, AppError> {
        let rules = self
            .rules
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(rules.get(rule_id).cloned())
    }

    fn apply_scoped_rule(
        &self,
        rule: &ScopedFirewallRule,
    ) -> Result<FirewallTransitionRecord, AppError> {
        let now_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut rules = self
            .rules
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;

        let before = rules.get(&rule.rule_id).cloned();

        if *self.fail_on_apply.read().unwrap_or_else(|e| e.into_inner()) {
            return Err(AppError::platform(
                "Simulated firewall apply failure: netsh/iptables error",
            ));
        }

        rules.insert(rule.rule_id.clone(), rule.clone());

        Ok(FirewallTransitionRecord {
            operation: FirewallOperationKind::Apply,
            rule_id: rule.rule_id.clone(),
            before_rule: before,
            target_rule: Some(rule.clone()),
            observed_rule: Some(rule.clone()),
            success: true,
            rollback_attempted: false,
            rollback_succeeded: false,
            timestamp_epoch_s: now_epoch_s,
            error_message: None,
        })
    }

    fn remove_scoped_rule(&self, rule_id: &str) -> Result<FirewallTransitionRecord, AppError> {
        let now_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut rules = self
            .rules
            .write()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;

        let before = rules.get(rule_id).cloned();

        if *self
            .fail_on_remove
            .read()
            .unwrap_or_else(|e| e.into_inner())
        {
            return Err(AppError::platform(
                "Simulated firewall remove failure: access denied",
            ));
        }

        rules.remove(rule_id);

        Ok(FirewallTransitionRecord {
            operation: FirewallOperationKind::Remove,
            rule_id: rule_id.to_string(),
            before_rule: before,
            target_rule: None,
            observed_rule: None,
            success: true,
            rollback_attempted: false,
            rollback_succeeded: false,
            timestamp_epoch_s: now_epoch_s,
            error_message: None,
        })
    }
}

/// In-memory test double for `FirewallDiscoveryPort`.
#[derive(Debug, Clone, Default)]
pub struct InMemoryFirewallDiscovery {
    discovered_rules: Arc<RwLock<Vec<FirewallRule>>>,
}

impl InMemoryFirewallDiscovery {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_discovered_rules(&self, rules: Vec<FirewallRule>) {
        if let Ok(mut g) = self.discovered_rules.write() {
            *g = rules;
        }
    }
}

impl FirewallDiscoveryPort for InMemoryFirewallDiscovery {
    fn list_rules(&self) -> Result<Vec<FirewallRule>, AppError> {
        let rules = self
            .discovered_rules
            .read()
            .map_err(|e| AppError::internal(format!("lock error: {e}")))?;
        Ok(rules.clone())
    }
}
