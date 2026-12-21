//! Domain entities and value objects for Gateway Providers (e.g. Caddy, Nginx).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

use crate::domain::helper::ServiceAction;
use crate::domain::models::Route;
use crate::domain::platform::ServiceStatus;
use crate::ports::ValidationOutcome;

/// Categorization of the Gateway server engine.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewayKind {
    /// Caddy v2 (LocOps primary MVP provider).
    Caddy,
    /// Nginx (future provider).
    Nginx,
    /// Traefik (future provider).
    Traefik,
    /// Custom or test provider double.
    Custom(String),
}

impl fmt::Display for GatewayKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Caddy => write!(f, "caddy"),
            Self::Nginx => write!(f, "nginx"),
            Self::Traefik => write!(f, "traefik"),
            Self::Custom(name) => write!(f, "custom({name})"),
        }
    }
}

/// Normalized provider metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayProviderInfo {
    /// Human-readable name of the provider (e.g. "Caddy", "In-Memory Test Gateway").
    pub name: String,
    /// Engine kind classification.
    pub kind: GatewayKind,
    /// Detected version string (e.g. "v2.8.4"), or None if uninstalled/unknown.
    pub version: Option<String>,
    /// Path to the gateway executable binary, or None if not found.
    pub binary_path: Option<PathBuf>,
}

/// Management mode describing how LocOps interacts with the Gateway configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GatewayManagementMode {
    /// LocOps exclusively owns and manages configuration generation and updates.
    LocOpsManaged,
    /// Configuration is managed externally; LocOps acts in read-only / diagnostic inspection mode.
    ExternallyManaged,
    /// Hybrid mode with clearly defined LocOps-managed blocks/snippets within an external config.
    Hybrid,
}

impl fmt::Display for GatewayManagementMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocOpsManaged => write!(f, "locops_managed"),
            Self::ExternallyManaged => write!(f, "externally_managed"),
            Self::Hybrid => write!(f, "hybrid"),
        }
    }
}

/// Explicit declarative capabilities published by a Gateway Provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayCapabilities {
    /// Supports zero-downtime dynamic reload without dropping active client connections.
    pub zero_downtime_reload: bool,
    /// Supports dry-run candidate validation without applying mutations to live server.
    pub dry_run_validation: bool,
    /// Supports a local dynamic management API (e.g., Caddy Admin API on localhost:2019).
    pub dynamic_api: bool,
    /// Supports automated ACME TLS certificate lifecycle (e.g. Let's Encrypt / ZeroSSL).
    pub tls_automatic: bool,
    /// Supports user-provided custom TLS certificate and private key pairs.
    pub tls_custom_cert: bool,
    /// Supports local development internal CA / self-signed certificate generation.
    pub tls_internal_ca: bool,
    /// Supports WebSocket protocol upgrade proxying.
    pub websocket: bool,
    /// Supports HTTP/3 (QUIC) transport.
    pub http3: bool,
    /// Supports live inspection and read-back of active configuration.
    pub active_config_inspection: bool,
    /// Supports exporting candidate configuration in native syntax (e.g., Caddyfile or JSON).
    pub native_config_export: bool,
    /// Supports performance / runtime metrics collection.
    pub metrics: bool,
    /// Management modes supported by this provider.
    pub supported_management_modes: Vec<GatewayManagementMode>,
}

impl Default for GatewayCapabilities {
    fn default() -> Self {
        Self {
            zero_downtime_reload: false,
            dry_run_validation: false,
            dynamic_api: false,
            tls_automatic: false,
            tls_custom_cert: false,
            tls_internal_ca: false,
            websocket: false,
            http3: false,
            active_config_inspection: false,
            native_config_export: false,
            metrics: false,
            supported_management_modes: vec![GatewayManagementMode::LocOpsManaged],
        }
    }
}

/// Operational connectivity status of the Gateway's local management API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum AdminApiStatus {
    /// Local admin API is reachable and responding.
    Reachable { endpoint: String },
    /// Local admin API was expected but failed connection probe.
    Unreachable { endpoint: String, reason: String },
    /// Provider does not use an admin API or it is explicitly disabled.
    Disabled,
    /// Admin API status could not be verified.
    Unknown,
}

/// Comprehensive runtime operational status of a Gateway Provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayStatus {
    /// Whether the gateway executable is installed and available.
    pub is_installed: bool,
    /// Background operating system service status.
    pub service_status: ServiceStatus,
    /// Admin API probe status.
    pub admin_api_status: AdminApiStatus,
    /// Detected listening TCP ports (e.g. [80, 443, 2019]).
    pub listening_ports: Vec<u16>,
    /// Number of active routes currently served.
    pub active_routes_count: usize,
    /// Identifier of the currently active configuration snapshot.
    pub active_snapshot_id: Option<String>,
    /// Active management mode.
    pub mode: GatewayManagementMode,
    /// Timestamp of last reload / restart (epoch seconds).
    pub last_reload_epoch_s: Option<u64>,
}

/// Severity level for configuration validation diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

/// Structured diagnostic item produced by candidate configuration validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiagnostic {
    pub severity: DiagnosticSeverity,
    pub message: String,
    pub line: Option<u32>,
    pub directive: Option<String>,
}

/// Candidate configuration payload proposed for validation or apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayCandidate {
    /// Proposed list of routes.
    pub routes: Vec<Route>,
    /// Target engine version.
    pub target_version: Option<String>,
    /// Optional raw native configuration snippet or directives.
    pub raw_snippet: Option<String>,
}

impl GatewayCandidate {
    /// Creates a candidate from a simple slice of routes.
    #[must_use]
    pub fn from_routes(routes: Vec<Route>) -> Self {
        Self {
            routes,
            target_version: None,
            raw_snippet: None,
        }
    }
}

/// Immutable snapshot of gateway route configuration used for audits and rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayConfigSnapshot {
    /// Unique snapshot identifier (e.g. UUIDv4).
    pub id: String,
    /// Timestamp when snapshot was committed (epoch seconds).
    pub timestamp_epoch_s: u64,
    /// Active routes captured in this snapshot.
    pub routes: Vec<Route>,
    /// Cryptographic SHA-256 fingerprint of the normalized routing configuration.
    pub config_hash: String,
    /// Management mode active when snapshot was captured.
    pub mode: GatewayManagementMode,
}

/// Outcome of rolling back gateway configuration to a previous snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackOutcome {
    /// Whether rollback succeeded.
    pub restored: bool,
    /// Snapshot identifier restored.
    pub restored_snapshot_id: String,
    /// Number of active routes restored.
    pub restored_routes_count: usize,
    /// Human-readable outcome message.
    pub message: String,
}

impl RollbackOutcome {
    #[must_use]
    pub fn success(snapshot_id: String, routes_count: usize) -> Self {
        Self {
            restored: true,
            restored_snapshot_id: snapshot_id.clone(),
            restored_routes_count: routes_count,
            message: format!(
                "successfully rolled back to snapshot '{snapshot_id}' with {routes_count} routes"
            ),
        }
    }

    #[must_use]
    pub fn failure(snapshot_id: String, message: String) -> Self {
        Self {
            restored: false,
            restored_snapshot_id: snapshot_id,
            restored_routes_count: 0,
            message,
        }
    }
}

/// Aggregated runtime diagnostics collected from the Gateway for troubleshooting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayDiagnostics {
    pub provider_info: GatewayProviderInfo,
    pub status: GatewayStatus,
    pub capabilities: GatewayCapabilities,
    pub diagnostics_summary: String,
    pub collected_at_epoch_s: u64,
}

/// Detailed discovery report for Caddy installation, execution, and local service state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaddyDiscoveryResult {
    /// Static provider info: binary path, version, name.
    pub provider_info: GatewayProviderInfo,
    /// Whether Caddy executable binary was found.
    pub is_installed: bool,
    /// Discovered executable path, if found.
    pub binary_path: Option<PathBuf>,
    /// Whether `binary_path` points to LocOps-bundled/managed Caddy files.
    #[serde(default)]
    pub is_bundled_binary: bool,
    /// Path to detected LocOps-bundled/managed Caddy binary, if present on disk.
    #[serde(default)]
    pub bundled_binary_path: Option<PathBuf>,
    /// Discovered version string (e.g. "v2.8.4"), if extracted.
    pub version: Option<String>,
    /// Whether binary was found in system PATH.
    pub found_in_path: bool,
    /// Candidate binary paths checked during discovery.
    pub candidate_paths: Vec<PathBuf>,
    /// Operating system service status (e.g. "caddy" or "locops-caddy").
    pub service_status: ServiceStatus,
    /// Service name that was found (if any).
    pub service_name: Option<String>,
    /// Whether a standalone caddy process is running outside SCM/systemd.
    pub process_running: bool,
    /// Admin API probe status.
    pub admin_api_status: AdminApiStatus,
    /// Listening TCP ports detected on host (e.g. 80, 443, 2019).
    pub listening_ports: Vec<u16>,
    /// Consolidated runtime GatewayStatus ready for GatewayProviderPort.
    pub status: GatewayStatus,
    /// Informational warnings or diagnostics gathered during discovery.
    pub diagnostics: Vec<String>,
}

impl CaddyDiscoveryResult {
    /// Constructs a clean "Caddy not installed" discovery outcome.
    #[must_use]
    pub fn not_installed(
        candidate_paths: Vec<PathBuf>,
        service_status: ServiceStatus,
        diagnostics: Vec<String>,
    ) -> Self {
        let provider_info = GatewayProviderInfo {
            name: "Caddy".to_string(),
            kind: GatewayKind::Caddy,
            version: None,
            binary_path: None,
        };
        let status = GatewayStatus {
            is_installed: false,
            service_status,
            admin_api_status: AdminApiStatus::Disabled,
            listening_ports: Vec::new(),
            active_routes_count: 0,
            active_snapshot_id: None,
            mode: GatewayManagementMode::LocOpsManaged,
            last_reload_epoch_s: None,
        };
        Self {
            provider_info,
            is_installed: false,
            binary_path: None,
            is_bundled_binary: false,
            bundled_binary_path: None,
            version: None,
            found_in_path: false,
            candidate_paths,
            service_status,
            service_name: None,
            process_running: false,
            admin_api_status: AdminApiStatus::Disabled,
            listening_ports: Vec::new(),
            status,
            diagnostics,
        }
    }
}

/// Detailed outcome of executing a background service lifecycle action against Caddy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaddyLifecycleOutcome {
    /// The requested service action (start, stop, restart, enable, disable).
    pub action: ServiceAction,
    /// Whether the operation completed successfully and post-state matched expectation.
    pub success: bool,
    /// Allowlisted service name that was targeted ("caddy" or "locops-caddy").
    pub service_name: String,
    /// Status of the service prior to executing the action.
    pub before_status: ServiceStatus,
    /// Status of the service immediately following execution and verification.
    pub after_status: ServiceStatus,
    /// Human-readable diagnostic message describing the outcome.
    pub message: String,
    /// Whether rollback was attempted when post-operation verification failed.
    #[serde(default)]
    pub rollback_attempted: bool,
    /// Whether attempted rollback succeeded.
    #[serde(default)]
    pub rollback_succeeded: bool,
    /// Fresh post-action Caddy discovery snapshot.
    pub discovery: CaddyDiscoveryResult,
}

/// Comprehensive readiness and health assessment for Caddy service lifecycle management.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaddyLifecycleAssessment {
    /// Live host discovery snapshot.
    pub discovery: CaddyDiscoveryResult,
    /// Whether the background OS service is registered in SCM/systemd.
    pub is_service_registered: bool,
    /// Active service name, if found ("caddy" or "locops-caddy").
    pub service_name: Option<String>,
    /// Recommended primary action for the user (e.g. "start", "stop", "install", "download").
    pub recommended_action: String,
    /// Whether privilege escalation is required to control the service.
    pub requires_elevation: bool,
}

/// Supported formats for Caddy configuration ingestion and export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaddyConfigSourceFormat {
    /// Human-readable Caddyfile format.
    Caddyfile,
    /// Caddy's internal native JSON configuration format.
    Json,
}

impl fmt::Display for CaddyConfigSourceFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Caddyfile => write!(f, "caddyfile"),
            Self::Json => write!(f, "json"),
        }
    }
}

/// Detailed diagnostic inspection of Caddy active configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaddyConfigInspection {
    /// Management mode (managed, externally managed, hybrid).
    pub mode: GatewayManagementMode,
    /// Raw content of active configuration (Caddyfile text or JSON).
    pub raw_content: Option<String>,
    /// Format of the inspected configuration.
    pub format: CaddyConfigSourceFormat,
    /// Discovered routes parsed from configuration.
    pub discovered_routes: Vec<Route>,
    /// Unmanaged/external directives outside of standard reverse-proxy mapping.
    pub unmanaged_directives: Vec<String>,
    /// Whether the configuration is syntactically and structurally valid.
    pub is_valid: bool,
    /// Structured diagnostics and validation notes.
    pub diagnostics: Vec<ConfigDiagnostic>,
}

impl Default for CaddyConfigInspection {
    fn default() -> Self {
        Self {
            mode: GatewayManagementMode::LocOpsManaged,
            raw_content: None,
            format: CaddyConfigSourceFormat::Caddyfile,
            discovered_routes: Vec::new(),
            unmanaged_directives: Vec::new(),
            is_valid: true,
            diagnostics: Vec::new(),
        }
    }
}

/// Preview report generated before adopting an external Caddy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaddyConfigImportPreview {
    /// Detected or specified source format.
    pub source_format: CaddyConfigSourceFormat,
    /// Total count of routes discovered in source.
    pub total_routes_found: usize,
    /// Discovered routes proposed for import.
    pub imported_routes: Vec<Route>,
    /// Unknown or custom directives that will be preserved losslessly.
    pub preserved_directives: Vec<String>,
    /// Directives that cannot be safely mapped or imported.
    pub unsupported_directives: Vec<String>,
    /// Dry-run validation outcome for candidate routes.
    pub validation: ValidationOutcome,
    /// SHA-256 fingerprint of proposed candidate routes.
    pub candidate_hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_caddy_discovery_result_not_installed() {
        let res = CaddyDiscoveryResult::not_installed(
            vec![PathBuf::from("/usr/bin/caddy")],
            ServiceStatus::NotFound,
            vec!["Caddy executable not found in PATH or standard locations".to_string()],
        );
        assert!(!res.is_installed);
        assert_eq!(res.provider_info.name, "Caddy");
        assert_eq!(res.provider_info.kind, GatewayKind::Caddy);
        assert_eq!(res.service_status, ServiceStatus::NotFound);
        assert_eq!(res.admin_api_status, AdminApiStatus::Disabled);
        assert_eq!(res.candidate_paths.len(), 1);
        assert_eq!(res.diagnostics.len(), 1);
    }

    #[test]
    fn test_gateway_kind_display_and_serde() {
        let kind = GatewayKind::Caddy;
        assert_eq!(kind.to_string(), "caddy");

        let json = serde_json::to_string(&kind).expect("serialize");
        assert_eq!(json, "\"caddy\"");
        let deserialized: GatewayKind = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized, GatewayKind::Caddy);
    }

    #[test]
    fn test_capabilities_default() {
        let caps = GatewayCapabilities::default();
        assert!(!caps.zero_downtime_reload);
        assert!(!caps.tls_automatic);
        assert_eq!(
            caps.supported_management_modes,
            vec![GatewayManagementMode::LocOpsManaged]
        );
    }

    #[test]
    fn test_rollback_outcome_constructors() {
        let ok = RollbackOutcome::success("snap-123".to_string(), 4);
        assert!(ok.restored);
        assert_eq!(ok.restored_routes_count, 4);

        let err = RollbackOutcome::failure("snap-123".to_string(), "disk error".to_string());
        assert!(!err.restored);
        assert_eq!(err.message, "disk error");
    }

    #[test]
    fn test_caddy_config_source_format() {
        assert_eq!(CaddyConfigSourceFormat::Caddyfile.to_string(), "caddyfile");
        assert_eq!(CaddyConfigSourceFormat::Json.to_string(), "json");

        let json = serde_json::to_string(&CaddyConfigSourceFormat::Caddyfile).expect("serialize");
        assert_eq!(json, "\"caddyfile\"");
        let deserialized: CaddyConfigSourceFormat =
            serde_json::from_str(&json).expect("deserialize");
        assert_eq!(deserialized, CaddyConfigSourceFormat::Caddyfile);
    }
}
