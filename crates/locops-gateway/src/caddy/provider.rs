//! Production Caddy Gateway Provider implementation (ADR-0019, ADR-0020).
//!
//! Conforms to `GatewayProviderPort`, encapsulates Caddy-specific discovery,
//! Admin API interactions, candidate validation, and configuration snapshot lifecycle.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(3);

use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use locops_core::domain::config_history::redact_caddyfile_sensitive_headers;
use locops_core::domain::{
    AdminApiStatus, AppError, CaTrustStatus, CaddyConfigImportPreview, CaddyConfigInspection,
    CaddyConfigSourceFormat, CaddyLifecycleAssessment, CaddyLifecycleOutcome, GatewayCapabilities,
    GatewayConfigSnapshot, GatewayDiagnostics, GatewayKind, GatewayManagementMode,
    GatewayProviderInfo, GatewayStatus, RollbackOutcome, Route, ServiceStatus,
};
use locops_core::ports::{
    ApplyOutcome, GatewayProviderPort, PrivilegedHelperPort, SystemServiceDiscoveryPort,
    ValidationOutcome,
};

use crate::caddy::admin_client::{
    CaddyAdminClientPort, LoopbackCaddyAdminClient, MockCaddyAdminClient, DEFAULT_ADMIN_ENDPOINT,
};
use crate::caddy::config::{compute_routes_hash, redact_preserved_directive, CaddyConfigService};
use crate::caddy::discovery::CaddyDiscoveryService;
use crate::caddy::lifecycle::CaddyLifecycleService;

#[derive(Debug, Clone)]
struct CaddyProviderState {
    active_snapshot: GatewayConfigSnapshot,
    history: Vec<GatewayConfigSnapshot>,
}

/// Production Gateway Provider adapter for Caddy v2.
#[derive(Debug)]
pub struct CaddyGatewayProvider {
    discovery: CaddyDiscoveryService,
    lifecycle: CaddyLifecycleService,
    admin_client: Arc<dyn CaddyAdminClientPort>,
    config_service: CaddyConfigService,
    custom_binary_path: Option<PathBuf>,
    custom_admin_endpoint: Option<String>,
    simulated_status: Option<GatewayStatus>,
    preserved_directives: RwLock<Vec<String>>,
    state: RwLock<CaddyProviderState>,
    discovery_cache: RwLock<Option<(Instant, locops_core::domain::CaddyDiscoveryResult)>>,
}

impl Default for CaddyGatewayProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CaddyGatewayProvider {
    /// Creates a new Caddy gateway provider targeting system default paths and Admin API.
    #[must_use]
    pub fn new() -> Self {
        Self::with_overrides(None, None)
    }

    /// Creates a new Caddy gateway provider backed by an explicit `SystemServiceDiscoveryPort`.
    #[must_use]
    pub fn with_service_discovery(service_discovery: Arc<dyn SystemServiceDiscoveryPort>) -> Self {
        let initial_snapshot = GatewayConfigSnapshot {
            id: Uuid::new_v4().to_string(),
            timestamp_epoch_s: current_epoch_s(),
            routes: Vec::new(),
            config_hash: compute_routes_hash(&[]),
            mode: GatewayManagementMode::LocOpsManaged,
        };

        let admin_client: Arc<dyn CaddyAdminClientPort> = Arc::new(LoopbackCaddyAdminClient::new());
        let config_service = CaddyConfigService::new(Arc::clone(&admin_client));
        let discovery = CaddyDiscoveryService::with_service_discovery(service_discovery);
        let lifecycle = CaddyLifecycleService::with_discovery(discovery.clone());

        Self {
            discovery,
            lifecycle,
            admin_client,
            config_service,
            custom_binary_path: None,
            custom_admin_endpoint: None,
            simulated_status: None,
            preserved_directives: RwLock::new(Vec::new()),
            state: RwLock::new(CaddyProviderState {
                active_snapshot: initial_snapshot,
                history: Vec::new(),
            }),
            discovery_cache: RwLock::new(None),
        }
    }

    /// Creates a provider with optional custom executable path and Admin API endpoint.
    #[must_use]
    pub fn with_overrides(
        custom_binary_path: Option<PathBuf>,
        custom_admin_endpoint: Option<String>,
    ) -> Self {
        let initial_snapshot = GatewayConfigSnapshot {
            id: Uuid::new_v4().to_string(),
            timestamp_epoch_s: current_epoch_s(),
            routes: Vec::new(),
            config_hash: compute_routes_hash(&[]),
            mode: GatewayManagementMode::LocOpsManaged,
        };

        let admin_client: Arc<dyn CaddyAdminClientPort> = Arc::new(LoopbackCaddyAdminClient::new());
        let config_service = CaddyConfigService::new(Arc::clone(&admin_client));

        Self {
            discovery: CaddyDiscoveryService::new(),
            lifecycle: CaddyLifecycleService::new(),
            admin_client,
            config_service,
            custom_binary_path,
            custom_admin_endpoint,
            simulated_status: None,
            preserved_directives: RwLock::new(Vec::new()),
            state: RwLock::new(CaddyProviderState {
                active_snapshot: initial_snapshot,
                history: Vec::new(),
            }),
            discovery_cache: RwLock::new(None),
        }
    }

    /// Creates a simulated Caddy provider for testing environments without host installation.
    #[must_use]
    pub fn simulated() -> Self {
        Self::simulated_with_admin_client(Arc::new(MockCaddyAdminClient::reachable(Some("{}"))))
    }

    /// Creates a simulated Caddy provider backed by a custom [`CaddyAdminClientPort`].
    #[must_use]
    pub fn simulated_with_admin_client(admin_client: Arc<dyn CaddyAdminClientPort>) -> Self {
        let initial_snapshot = GatewayConfigSnapshot {
            id: Uuid::new_v4().to_string(),
            timestamp_epoch_s: current_epoch_s(),
            routes: Vec::new(),
            config_hash: compute_routes_hash(&[]),
            mode: GatewayManagementMode::LocOpsManaged,
        };
        let simulated_status = GatewayStatus {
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

        let config_service = CaddyConfigService::new(Arc::clone(&admin_client));

        Self {
            discovery: CaddyDiscoveryService::new(),
            lifecycle: CaddyLifecycleService::new(),
            admin_client,
            config_service,
            custom_binary_path: None,
            custom_admin_endpoint: None,
            simulated_status: Some(simulated_status),
            preserved_directives: RwLock::new(Vec::new()),
            state: RwLock::new(CaddyProviderState {
                active_snapshot: initial_snapshot,
                history: Vec::new(),
            }),
            discovery_cache: RwLock::new(None),
        }
    }

    /// Renders a candidate Caddyfile preview preserving unmanaged directives and custom certs.
    #[must_use]
    pub fn render_caddyfile_preview(
        &self,
        routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> String {
        let preserved = self.preserved_directives.read();
        self.config_service
            .generate_caddyfile_with_custom_certs(routes, &preserved, custom_certs)
    }

    /// Converts a configuration string between `Caddyfile` and `JSON` formats.
    pub fn convert_config_format(
        &self,
        content: &str,
        from_format: CaddyConfigSourceFormat,
        to_format: CaddyConfigSourceFormat,
    ) -> Result<crate::caddy::config::ConfigConversionResult, AppError> {
        self.convert_config_format_with_cert_hints(content, from_format, to_format, &HashMap::new())
    }

    /// Converts a configuration string between `Caddyfile` and `JSON` formats,
    /// using optional domain-to-(cert, key) hints for reconstructing `CustomCert` directives.
    pub fn convert_config_format_with_cert_hints(
        &self,
        content: &str,
        from_format: CaddyConfigSourceFormat,
        to_format: CaddyConfigSourceFormat,
        domain_cert_hints: &HashMap<String, (String, String)>,
    ) -> Result<crate::caddy::config::ConfigConversionResult, AppError> {
        let endpoint = self
            .custom_admin_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_ENDPOINT);
        let discovered_bin = if self.custom_binary_path.is_none() {
            self.discover_caddy().binary_path
        } else {
            None
        };
        let bin = self
            .custom_binary_path
            .as_deref()
            .or(discovered_bin.as_deref());
        self.config_service.convert_config_format_with_cert_hints(
            content,
            from_format,
            to_format,
            endpoint,
            bin,
            domain_cert_hints,
        )
    }

    /// Applies an exact raw configuration payload (`Caddyfile` or `JSON`) directly to Caddy.
    pub fn apply_raw_config_payload(
        &self,
        raw_content: &str,
        format: CaddyConfigSourceFormat,
    ) -> Result<(), AppError> {
        let endpoint = self
            .custom_admin_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_ENDPOINT);
        let bin = self.custom_binary_path.as_deref();
        let res = self
            .config_service
            .apply_raw_config_payload(raw_content, format, bin, endpoint);
        self.invalidate_discovery_cache();
        res
    }

    /// Sets an explicit custom executable path override.
    pub fn set_binary_path(&mut self, path: Option<PathBuf>) {
        self.custom_binary_path = path;
        self.invalidate_discovery_cache();
    }

    /// Sets an explicit Admin API endpoint override.
    pub fn set_admin_endpoint(&mut self, endpoint: Option<String>) {
        self.custom_admin_endpoint = endpoint;
        self.invalidate_discovery_cache();
    }

    /// Clears the cached discovery snapshot so the next discovery probe hits the host.
    pub fn invalidate_discovery_cache(&self) {
        *self.discovery_cache.write() = None;
    }

    /// Runs host discovery (using a short 3s TTL cache to avoid duplicate probes during startup)
    /// and returns a detailed `CaddyDiscoveryResult`.
    pub fn discover_caddy(&self) -> locops_core::domain::CaddyDiscoveryResult {
        if let Some((cached_at, ref cached)) = *self.discovery_cache.read() {
            if cached_at.elapsed() < DISCOVERY_CACHE_TTL {
                return cached.clone();
            }
        }
        let fresh = self.discovery.discover(
            self.custom_binary_path.as_deref(),
            self.custom_admin_endpoint.as_deref(),
        );
        *self.discovery_cache.write() = Some((Instant::now(), fresh.clone()));
        fresh
    }

    /// Starts Caddy background service via privileged helper.
    pub fn start_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let res = self.lifecycle.start(helper, service_name);
        self.invalidate_discovery_cache();
        res
    }

    /// Stops Caddy background service via privileged helper.
    pub fn stop_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let res = self.lifecycle.stop(helper, service_name);
        self.invalidate_discovery_cache();
        res
    }

    /// Restarts Caddy background service via privileged helper.
    pub fn restart_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let res = self.lifecycle.restart(helper, service_name);
        self.invalidate_discovery_cache();
        res
    }

    /// Enables Caddy background service via privileged helper.
    pub fn enable_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let res = self.lifecycle.enable(helper, service_name);
        self.invalidate_discovery_cache();
        res
    }

    /// Disables Caddy background service via privileged helper.
    pub fn disable_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let res = self.lifecycle.disable(helper, service_name);
        self.invalidate_discovery_cache();
        res
    }

    /// Provisions bundled Caddy and registers the `locops-caddy` Windows service.
    pub fn install_bundled_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        auto_start: bool,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let res = self.lifecycle.install_bundled_service(helper, auto_start);
        self.invalidate_discovery_cache();
        res
    }

    /// Removes an allowlisted Caddy service registration from the OS service manager.
    pub fn uninstall_service(
        &self,
        helper: &dyn PrivilegedHelperPort,
        service_name: Option<&str>,
    ) -> Result<CaddyLifecycleOutcome, AppError> {
        let res = self.lifecycle.uninstall_service(helper, service_name);
        self.invalidate_discovery_cache();
        res
    }

    /// Removes LocOps-managed bundled Caddy directories cleanly.
    pub fn remove_bundled_files(
        &self,
        helper: &dyn PrivilegedHelperPort,
    ) -> Result<bool, AppError> {
        let res = self.lifecycle.remove_bundled_files(helper);
        self.invalidate_discovery_cache();
        res
    }

    /// Evaluates Caddy installation and service registration status.
    pub fn assess_lifecycle(
        &self,
        helper: Option<&dyn PrivilegedHelperPort>,
    ) -> CaddyLifecycleAssessment {
        self.lifecycle.assess(helper)
    }

    /// Returns detailed inspection of active Caddy configuration.
    pub fn inspect_config_detailed(
        &self,
        raw_caddyfile: Option<&str>,
    ) -> Result<CaddyConfigInspection, AppError> {
        self.inspect_config_detailed_with_custom_certs(raw_caddyfile, &HashMap::new())
    }

    /// Returns detailed inspection of active Caddy configuration, rendering custom TLS cert
    /// directives with safe paths and redacting any sensitive header secrets before returning.
    pub fn inspect_config_detailed_with_custom_certs(
        &self,
        raw_caddyfile: Option<&str>,
        custom_certs: &HashMap<String, (String, String)>,
    ) -> Result<CaddyConfigInspection, AppError> {
        if let Some(caddyfile) = raw_caddyfile {
            return self.config_service.inspect(None, Some(caddyfile));
        }

        let state = self.state.read();
        let preserved = self.preserved_directives.read();
        if !state.active_snapshot.routes.is_empty() || !preserved.is_empty() {
            let generated = self.config_service.generate_caddyfile_with_custom_certs(
                &state.active_snapshot.routes,
                &preserved,
                custom_certs,
            );
            let redacted_raw = redact_caddyfile_sensitive_headers(&generated);
            let redacted_preserved: Vec<String> = preserved
                .iter()
                .map(|d| redact_preserved_directive(d))
                .collect();
            return Ok(CaddyConfigInspection {
                mode: if redacted_preserved.is_empty() {
                    GatewayManagementMode::LocOpsManaged
                } else {
                    GatewayManagementMode::Hybrid
                },
                raw_content: Some(redacted_raw),
                format: CaddyConfigSourceFormat::Caddyfile,
                discovered_routes: state.active_snapshot.routes.clone(),
                unmanaged_directives: redacted_preserved,
                is_valid: true,
                diagnostics: Vec::new(),
            });
        }

        let endpoint = self
            .custom_admin_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_ENDPOINT);
        self.config_service.inspect(Some(endpoint), None)
    }

    /// Previews an external configuration import before committing.
    pub fn preview_import_config(
        &self,
        content: &str,
        format: CaddyConfigSourceFormat,
    ) -> Result<CaddyConfigImportPreview, AppError> {
        self.config_service.preview_import(content, format)
    }

    /// Atomically applies an import preview, preserving unmanaged directives.
    pub fn apply_import_preview(
        &self,
        preview: &CaddyConfigImportPreview,
    ) -> Result<ApplyOutcome, AppError> {
        *self.preserved_directives.write() = preview.preserved_directives.clone();
        self.apply_candidate(&preview.imported_routes)
    }

    /// Atomically applies an import preview, preserving unmanaged directives and delivering
    /// custom TLS certificates in-memory via `tls.certificates.load_pem`.
    pub fn apply_import_preview_with_custom_cert_pems(
        &self,
        preview: &CaddyConfigImportPreview,
        custom_cert_pems: &HashMap<String, crate::caddy::CustomTlsPemPair>,
    ) -> Result<ApplyOutcome, AppError> {
        *self.preserved_directives.write() = preview.preserved_directives.clone();
        self.apply_candidate_with_custom_cert_pems(&preview.imported_routes, custom_cert_pems)
    }

    /// Returns the default Caddy data directory for certificate storage.
    #[must_use]
    pub fn default_data_dir() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var("APPDATA")
                .ok()
                .map(|d| PathBuf::from(d).join("Caddy"))
        }
        #[cfg(target_os = "linux")]
        {
            std::env::var("XDG_DATA_HOME")
                .ok()
                .map(|d| PathBuf::from(d).join("caddy"))
                .or_else(|| {
                    std::env::var("HOME")
                        .ok()
                        .map(|h| PathBuf::from(h).join(".local/share/caddy"))
                })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            None
        }
    }

    /// Returns the default Caddy certificates directory.
    #[must_use]
    pub fn default_certificates_dir() -> Option<PathBuf> {
        Self::default_data_dir().map(|d| d.join("certificates"))
    }

    /// Atomically applies candidate routes with explicit custom certificate path mappings.
    pub fn apply_candidate_with_custom_certs(
        &self,
        routes: &[Route],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> Result<ApplyOutcome, AppError> {
        let endpoint = self
            .custom_admin_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_ENDPOINT);
        let bin = self.custom_binary_path.as_deref();
        let preserved = self.preserved_directives.read().clone();

        let mut state = self.state.write();
        let CaddyProviderState {
            ref mut history,
            ref mut active_snapshot,
        } = *state;

        let res = self.config_service.apply_with_custom_certs(
            routes,
            &preserved,
            custom_certs,
            endpoint,
            bin,
            history,
            active_snapshot,
        );
        drop(state);
        self.invalidate_discovery_cache();
        res
    }

    /// Atomically applies candidate routes using in-memory `tls.certificates.load_pem` delivery.
    pub fn apply_candidate_with_custom_cert_pems(
        &self,
        routes: &[Route],
        custom_cert_pems: &HashMap<String, crate::caddy::CustomTlsPemPair>,
    ) -> Result<ApplyOutcome, AppError> {
        let endpoint = self
            .custom_admin_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_ENDPOINT);
        let bin = self.custom_binary_path.as_deref();
        let preserved = self.preserved_directives.read().clone();

        let mut state = self.state.write();
        let CaddyProviderState {
            ref mut history,
            ref mut active_snapshot,
        } = *state;

        let res = self.config_service.apply_with_custom_cert_pems(
            routes,
            &preserved,
            custom_cert_pems,
            endpoint,
            bin,
            history,
            active_snapshot,
        );
        drop(state);
        self.invalidate_discovery_cache();
        res
    }

    /// Queries live Caddy PKI local authority status or falls back to standard on-disk root.crt.
    pub fn get_pki_ca_status(&self) -> Result<CaTrustStatus, AppError> {
        let endpoint = self
            .custom_admin_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_ENDPOINT);

        // 1. Try querying Caddy Admin API via injected client
        if self.simulated_status.is_none() {
            if let Ok(ca_resp) = self.admin_client.get_pki_ca(endpoint, "local", 1500) {
                let mut root_pem = ca_resp.root_certificate;
                if root_pem.is_none() {
                    if let Ok(pem_chain) = self
                        .admin_client
                        .get_pki_ca_certificates(endpoint, "local", 1500)
                    {
                        root_pem = Some(pem_chain);
                    }
                }

                let thumbprint_sha256 = root_pem
                    .as_deref()
                    .and_then(compute_pem_der_sha256)
                    .unwrap_or_default();

                let root_cert_path = Self::default_data_dir().map(|d| {
                    d.join("pki")
                        .join("authorities")
                        .join("local")
                        .join("root.crt")
                        .display()
                        .to_string()
                });

                return Ok(CaTrustStatus {
                    ca_id: ca_resp.id,
                    ca_name: ca_resp.name,
                    root_common_name: ca_resp.root_common_name,
                    is_system_trusted: false,
                    root_cert_pem: root_pem,
                    root_cert_path,
                    trust_store_name: None,
                    thumbprint_sha256,
                    remediation_hint: None,
                });
            }
        }

        // 2. If Admin API is unavailable, inspect disk (skip host disk in simulated mode)
        if self.simulated_status.is_none() {
            if let Some(data_dir) = Self::default_data_dir() {
                let root_crt_path = data_dir
                    .join("pki")
                    .join("authorities")
                    .join("local")
                    .join("root.crt");
                if root_crt_path.exists() {
                    if let Ok(content) = std::fs::read_to_string(&root_crt_path) {
                        let thumbprint_sha256 =
                            compute_pem_der_sha256(&content).unwrap_or_default();

                        return Ok(CaTrustStatus {
                            ca_id: "local".to_string(),
                            ca_name: "Caddy Local Authority".to_string(),
                            root_common_name: "Caddy Local Authority Root".to_string(),
                            is_system_trusted: false,
                            root_cert_pem: Some(content),
                            root_cert_path: Some(root_crt_path.display().to_string()),
                            trust_store_name: None,
                            thumbprint_sha256,
                            remediation_hint: None,
                        });
                    }
                }
            }
        }

        // 3. Fallback when Caddy CA has not been provisioned yet
        Ok(CaTrustStatus {
            ca_id: "local".to_string(),
            ca_name: "Caddy Local Authority".to_string(),
            root_common_name: "Caddy Local Authority (not initialized)".to_string(),
            is_system_trusted: false,
            root_cert_pem: None,
            root_cert_path: None,
            trust_store_name: None,
            thumbprint_sha256: String::new(),
            remediation_hint: Some(
                "Start Caddy or apply at least one HTTPS route to initialize the local Certificate Authority."
                    .to_string(),
            ),
        })
    }
}

impl GatewayProviderPort for CaddyGatewayProvider {
    fn provider_name(&self) -> &str {
        "Caddy"
    }

    fn info(&self) -> GatewayProviderInfo {
        if self.simulated_status.is_some() {
            GatewayProviderInfo {
                name: "Caddy".to_string(),
                kind: GatewayKind::Caddy,
                version: Some("v2.8.4".to_string()),
                binary_path: Some(PathBuf::from("/usr/bin/caddy")),
            }
        } else {
            let disc = self.discover_caddy();
            disc.provider_info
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
            http3: true,
            active_config_inspection: true,
            native_config_export: true,
            metrics: true,
            supported_management_modes: vec![
                GatewayManagementMode::LocOpsManaged,
                GatewayManagementMode::ExternallyManaged,
                GatewayManagementMode::Hybrid,
            ],
        }
    }

    fn inspect_status(&self) -> Result<GatewayStatus, AppError> {
        let mut status = if let Some(ref sim) = self.simulated_status {
            sim.clone()
        } else {
            let disc = self.discover_caddy();
            disc.status
        };

        let state = self.state.read();
        status.active_routes_count = state.active_snapshot.routes.len();
        status.active_snapshot_id = Some(state.active_snapshot.id.clone());

        Ok(status)
    }

    fn inspect_active_config(&self) -> Result<GatewayConfigSnapshot, AppError> {
        let state = self.state.read();
        Ok(state.active_snapshot.clone())
    }

    fn validate_candidate(&self, routes: &[Route]) -> Result<ValidationOutcome, AppError> {
        let bin = self.custom_binary_path.as_deref();
        self.config_service.validate_candidate(routes, bin)
    }

    fn apply_candidate(&self, routes: &[Route]) -> Result<ApplyOutcome, AppError> {
        let endpoint = self
            .custom_admin_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_ENDPOINT);
        let bin = self.custom_binary_path.as_deref();
        let preserved = self.preserved_directives.read().clone();

        let mut state = self.state.write();
        let CaddyProviderState {
            ref mut history,
            ref mut active_snapshot,
        } = *state;

        let res =
            self.config_service
                .apply(routes, &preserved, endpoint, bin, history, active_snapshot);
        drop(state);
        self.invalidate_discovery_cache();
        res
    }

    fn rollback(&self, snapshot_id: Option<&str>) -> Result<RollbackOutcome, AppError> {
        let endpoint = self
            .custom_admin_endpoint
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_ENDPOINT);
        let preserved = self.preserved_directives.read().clone();

        let mut state = self.state.write();
        let CaddyProviderState {
            ref mut history,
            ref mut active_snapshot,
        } = *state;

        let res = self.config_service.rollback(
            endpoint,
            snapshot_id,
            &preserved,
            history,
            active_snapshot,
        );
        drop(state);
        self.invalidate_discovery_cache();
        res
    }

    fn collect_diagnostics(&self) -> Result<GatewayDiagnostics, AppError> {
        let disc = self.discover_caddy();
        let status = self.inspect_status()?;
        let capabilities = self.capabilities();

        let diagnostics_summary = format!(
            "Caddy Provider Diagnostics: installed={}, binary={:?}, version={:?}, service={:?}, admin_api={:?}, ports={:?}, diagnostic_notes={}",
            disc.is_installed,
            disc.binary_path,
            disc.version,
            disc.service_status,
            disc.admin_api_status,
            disc.listening_ports,
            disc.diagnostics.join("; ")
        );

        Ok(GatewayDiagnostics {
            provider_info: disc.provider_info,
            status,
            capabilities,
            diagnostics_summary,
            collected_at_epoch_s: current_epoch_s(),
        })
    }
}

fn compute_pem_der_sha256(pem: &str) -> Option<String> {
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("CERTIFICATE-----") {
            inside = true;
            continue;
        }
        if trimmed.starts_with("-----END ") {
            break;
        }
        if inside {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return None;
    }
    let der = decode_base64(&b64)?;
    let mut hasher = Sha256::new();
    hasher.update(&der);
    Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract_tests::run_gateway_provider_contract_tests;

    #[test]
    fn test_caddy_provider_satisfies_contract_suite() {
        let provider = CaddyGatewayProvider::simulated();
        run_gateway_provider_contract_tests(&provider);
    }

    #[test]
    fn test_inspect_with_custom_certs_shows_tls_paths_redacts_secrets_and_no_false_directives() {
        use locops_core::domain::{
            DomainName, HeaderDirection, HeaderRule, ProjectId, RouteStatus, TlsMode,
            UpstreamTarget,
        };

        let provider = CaddyGatewayProvider::simulated();
        let mut route = Route::new(
            ProjectId::new(),
            DomainName::parse("custom.localhost").unwrap(),
            UpstreamTarget::parse("127.0.0.1:4100").unwrap(),
            TlsMode::CustomCert,
            1000,
        )
        .with_options(
            true,
            vec![
                HeaderRule::new(
                    "Authorization",
                    "Bearer SECRET_ABC",
                    HeaderDirection::Request,
                ),
                HeaderRule::new("X-Public", "open-val", HeaderDirection::Response),
            ],
        );
        route.status = RouteStatus::Active;

        let mut pems = HashMap::new();
        pems.insert(
            "custom.localhost".to_string(),
            crate::caddy::CustomTlsPemPair {
                cert_pem: "CERT".to_string(),
                key_pem: "KEY_SECRET".to_string(),
            },
        );
        let outcome = provider
            .apply_candidate_with_custom_cert_pems(&[route], &pems)
            .expect("apply custom pem route");
        assert!(outcome.applied);

        let mut certs = HashMap::new();
        certs.insert(
            "custom.localhost".to_string(),
            (
                "C:/certs/cert-id.crt".to_string(),
                "C:/runtime/tls/cert-id.key".to_string(),
            ),
        );
        let inspection = provider
            .inspect_config_detailed_with_custom_certs(None, &certs)
            .expect("inspect");
        assert_eq!(inspection.mode, GatewayManagementMode::LocOpsManaged);
        assert!(
            inspection.unmanaged_directives.is_empty(),
            "Managed custom cert and headers must not appear in unmanaged_directives: {:?}",
            inspection.unmanaged_directives
        );
        let raw = inspection.raw_content.expect("raw_content");
        assert!(raw.contains(r#"tls "C:/certs/cert-id.crt" "C:/runtime/tls/cert-id.key""#));
        assert!(!raw.contains("tls internal"));
        assert!(!raw.contains("SECRET_ABC"));
        assert!(!raw.contains("KEY_SECRET"));
        assert!(raw.contains("header_up Authorization \"[REDACTED]\""));
        assert!(raw.contains("header_down X-Public \"open-val\""));
    }

    #[test]
    fn test_discover_caddy_uses_ttl_cache_and_invalidates() {
        let provider = CaddyGatewayProvider::with_overrides(
            Some(PathBuf::from("Z:\\non_existent_cached_caddy.exe")),
            Some("http://127.0.0.1:29999".to_string()),
        );
        let first = provider.discover_caddy();
        assert!(provider.discovery_cache.read().is_some());
        let second = provider.discover_caddy();
        assert_eq!(first.binary_path, second.binary_path);
        assert_eq!(first.diagnostics, second.diagnostics);

        provider.invalidate_discovery_cache();
        assert!(provider.discovery_cache.read().is_none());
    }
}
