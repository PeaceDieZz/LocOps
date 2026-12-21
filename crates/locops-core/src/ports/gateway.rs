//! Gateway Provider port defining abstract interfaces for web proxy engines (e.g. Caddy, Nginx).

use crate::domain::app_error::AppError;
use crate::domain::gateway::{
    GatewayCapabilities, GatewayConfigSnapshot, GatewayDiagnostics, GatewayProviderInfo,
    GatewayStatus, RollbackOutcome,
};
use crate::domain::models::Route;
use crate::ports::{ApplyOutcome, ValidationOutcome};

/// Port defining Gateway Provider operations (e.g. Caddy, Nginx).
pub trait GatewayProviderPort: Send + Sync {
    /// Returns the provider name (e.g. "Caddy", "Nginx", "Mock").
    fn provider_name(&self) -> &str;

    /// Returns static and runtime metadata of the provider.
    fn info(&self) -> GatewayProviderInfo;

    /// Returns declared capabilities and functional limitations.
    fn capabilities(&self) -> GatewayCapabilities;

    /// Inspects live runtime status (installation, service state, ports, API).
    fn inspect_status(&self) -> Result<GatewayStatus, AppError>;

    /// Reads the currently active route configuration snapshot from the gateway.
    fn inspect_active_config(&self) -> Result<GatewayConfigSnapshot, AppError>;

    /// Validates candidate routes without applying changes to the running gateway (dry-run).
    fn validate_candidate(&self, routes: &[Route]) -> Result<ValidationOutcome, AppError>;

    /// Atomically applies candidate routes to the running gateway with pre-snapshot safety.
    fn apply_candidate(&self, routes: &[Route]) -> Result<ApplyOutcome, AppError>;

    /// Rolls back gateway configuration to a specified previous snapshot or last-known-good state.
    fn rollback(&self, snapshot_id: Option<&str>) -> Result<RollbackOutcome, AppError>;

    /// Collects provider-specific diagnostics (redacted logs, active socket bindings, version info).
    fn collect_diagnostics(&self) -> Result<GatewayDiagnostics, AppError>;
}
