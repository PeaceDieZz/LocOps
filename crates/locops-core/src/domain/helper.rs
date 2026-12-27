//! Privileged helper protocol domain types, allowlisted operations, and request/response models.

use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

/// Current semantic version of the privileged helper protocol.
pub const HELPER_PROTOCOL_VERSION: u32 = 1;

/// Supported actions for background service management.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
    Install,
    Uninstall,
}

/// Traffic direction for firewall rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirection {
    Inbound,
    Outbound,
}

/// Transport-layer protocol for network rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

/// Operating system firewall profile scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProfile {
    Any,
    Domain,
    Private,
    Public,
}

impl FirewallProfile {
    /// Returns individual profile bitmask (`Domain=1`, `Private=2`, `Public=4`, `Any=7`).
    #[must_use]
    pub const fn bitmask(self) -> i32 {
        match self {
            Self::Domain => 1,
            Self::Private => 2,
            Self::Public => 4,
            Self::Any => 1 | 2 | 4,
        }
    }

    /// Combines a profile list and optional legacy single profile into canonical ordered distinct concrete profiles
    /// (`Domain`, `Private`, `Public`). Expands `Any` to all three; falls back to `[Private]` if empty.
    #[must_use]
    pub fn normalize_list(profiles: &[Self], legacy: Option<Self>) -> Vec<Self> {
        let mut mask = 0i32;
        if profiles.is_empty() {
            mask |= legacy.unwrap_or(Self::Private).bitmask();
        } else {
            for p in profiles {
                mask |= p.bitmask();
            }
        }
        Self::from_bitmask(mask)
    }

    /// Converts a Windows-style bitmask (`1=Domain, 2=Private, 4=Public, 7/0x7fffffff=All`) into concrete profiles.
    #[must_use]
    pub fn from_bitmask(mask: i32) -> Vec<Self> {
        if mask <= 0 || mask == 0x7fff_ffff {
            return vec![Self::Domain, Self::Private, Self::Public];
        }
        let mut out = Vec::new();
        if (mask & 1) != 0 {
            out.push(Self::Domain);
        }
        if (mask & 2) != 0 {
            out.push(Self::Private);
        }
        if (mask & 4) != 0 {
            out.push(Self::Public);
        }
        if out.is_empty() {
            vec![Self::Domain, Self::Private, Self::Public]
        } else {
            out
        }
    }

    /// Computes combined bitmask for a list + legacy fallback profile.
    #[must_use]
    pub fn to_bitmask(profiles: &[Self], legacy: Option<Self>) -> i32 {
        Self::normalize_list(profiles, legacy)
            .into_iter()
            .fold(0, |acc, p| acc | p.bitmask())
    }

    /// Maps normalized profiles back into a single optional legacy `FirewallProfile` (`Any` when all 3, `None` when 2).
    #[must_use]
    pub fn to_legacy_single(profiles: &[Self]) -> Option<Self> {
        let norm = Self::normalize_list(profiles, None);
        match norm.as_slice() {
            [single] => Some(*single),
            [Self::Domain, Self::Private, Self::Public] => Some(Self::Any),
            _ => None,
        }
    }
}

/// Action for firewall rules (allow traffic or block traffic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    #[default]
    Allow,
    Block,
}

fn default_firewall_action_allow() -> FirewallAction {
    FirewallAction::Allow
}

/// Specification of a single scoped firewall rule inside a batch request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallApplyRuleSpec {
    pub rule_id: String,
    pub display_name: String,
    pub direction: RuleDirection,
    #[serde(default = "default_firewall_action_allow")]
    pub action: FirewallAction,
    pub protocol: TransportProtocol,
    pub port: u16,
    pub profile: Option<FirewallProfile>,
    #[serde(default)]
    pub profiles: Vec<FirewallProfile>,
    pub remote_ips: Vec<String>,
}

/// Strictly allowlisted operations that the privileged helper is permitted to execute.
///
/// Any operation not explicitly listed here must fail closed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PrivilegedOperation {
    /// Control an allowlisted system service (e.g. Caddy).
    ServiceControl {
        service_name: String,
        action: ServiceAction,
    },
    /// Install an allowlisted background service.
    ServiceInstall {
        service_name: String,
        display_name: String,
        binary_path: PathBuf,
        arguments: Vec<String>,
        auto_start: bool,
    },
    /// Stop and uninstall an allowlisted background service.
    ServiceUninstall { service_name: String },
    /// Verify bundled Caddy by pinned SHA-256, provision into system-protected directory, and register service.
    ProvisionBundledCaddy { auto_start: bool },
    /// Remove LocOps-managed Caddy binaries from system-protected directory when service is absent/stopped.
    RemoveManagedCaddyFiles,
    /// Create or update a scoped local firewall rule.
    FirewallApply {
        rule_id: String,
        display_name: String,
        direction: RuleDirection,
        #[serde(default = "default_firewall_action_allow")]
        action: FirewallAction,
        protocol: TransportProtocol,
        port: u16,
        profile: Option<FirewallProfile>,
        #[serde(default)]
        profiles: Vec<FirewallProfile>,
        remote_ips: Vec<String>,
    },
    /// Create or update multiple scoped firewall rules inside a single elevated session.
    FirewallApplyBatch { rules: Vec<FirewallApplyRuleSpec> },
    /// Remove a previously created LocOps firewall rule.
    FirewallRemove { rule_id: String },
    /// Securely delivers an isolated secret to a background service credential directory.
    ServiceSecretDeliver {
        service_name: String,
        secret_id: String,
        env_var_name: Option<String>,
        payload: Vec<u8>,
    },
    /// Securely overwrites and deletes a delivered service secret.
    ServiceSecretRevoke {
        service_name: String,
        secret_id: String,
    },
    /// Queries delivery status and SHA-256 hash of a service secret.
    ServiceSecretQuery {
        service_name: String,
        secret_id: String,
    },
    /// Upserts `127.0.0.1 <domain>` into the isolated LocOps Managed Hosts block.
    HostsEntryUpsert { domain: String },
    /// Removes `<domain>` strictly from inside the isolated LocOps Managed Hosts block.
    HostsEntryRemove { domain: String },
}

impl fmt::Debug for PrivilegedOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServiceControl {
                service_name,
                action,
            } => f
                .debug_struct("ServiceControl")
                .field("service_name", service_name)
                .field("action", action)
                .finish(),
            Self::ServiceInstall {
                service_name,
                display_name,
                binary_path,
                arguments,
                auto_start,
            } => f
                .debug_struct("ServiceInstall")
                .field("service_name", service_name)
                .field("display_name", display_name)
                .field("binary_path", binary_path)
                .field("arguments", arguments)
                .field("auto_start", auto_start)
                .finish(),
            Self::ServiceUninstall { service_name } => f
                .debug_struct("ServiceUninstall")
                .field("service_name", service_name)
                .finish(),
            Self::ProvisionBundledCaddy { auto_start } => f
                .debug_struct("ProvisionBundledCaddy")
                .field("auto_start", auto_start)
                .finish(),
            Self::RemoveManagedCaddyFiles => f.write_str("RemoveManagedCaddyFiles"),
            Self::FirewallApply {
                rule_id,
                display_name,
                direction,
                action,
                protocol,
                port,
                profile,
                profiles,
                remote_ips,
            } => f
                .debug_struct("FirewallApply")
                .field("rule_id", rule_id)
                .field("display_name", display_name)
                .field("direction", direction)
                .field("action", action)
                .field("protocol", protocol)
                .field("port", port)
                .field("profile", profile)
                .field("profiles", profiles)
                .field("remote_ips", remote_ips)
                .finish(),
            Self::FirewallApplyBatch { rules } => f
                .debug_struct("FirewallApplyBatch")
                .field("rules_count", &rules.len())
                .finish(),
            Self::FirewallRemove { rule_id } => f
                .debug_struct("FirewallRemove")
                .field("rule_id", rule_id)
                .finish(),
            Self::ServiceSecretDeliver {
                service_name,
                secret_id,
                env_var_name,
                payload,
            } => f
                .debug_struct("ServiceSecretDeliver")
                .field("service_name", service_name)
                .field("secret_id", secret_id)
                .field("env_var_name", env_var_name)
                .field("payload", &format!("[REDACTED {} bytes]", payload.len()))
                .finish(),
            Self::ServiceSecretRevoke {
                service_name,
                secret_id,
            } => f
                .debug_struct("ServiceSecretRevoke")
                .field("service_name", service_name)
                .field("secret_id", secret_id)
                .finish(),
            Self::ServiceSecretQuery {
                service_name,
                secret_id,
            } => f
                .debug_struct("ServiceSecretQuery")
                .field("service_name", service_name)
                .field("secret_id", secret_id)
                .finish(),
            Self::HostsEntryUpsert { domain } => f
                .debug_struct("HostsEntryUpsert")
                .field("domain", domain)
                .finish(),
            Self::HostsEntryRemove { domain } => f
                .debug_struct("HostsEntryRemove")
                .field("domain", domain)
                .finish(),
        }
    }
}

impl Drop for PrivilegedOperation {
    fn drop(&mut self) {
        if let Self::ServiceSecretDeliver { payload, .. } = self {
            payload.zeroize();
        }
    }
}

/// Diagnostic snapshot representing a delivered background service secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveredSecretSnapshot {
    /// Service name the secret was provisioned for (e.g. "caddy").
    pub service_name: String,
    /// Logical secret identifier (e.g. "cloudflare_token").
    pub secret_id: String,
    /// Fully qualified target path on the host filesystem.
    pub target_path: String,
    /// Whether the secret file currently exists on disk.
    pub exists: bool,
    /// Hex-encoded SHA-256 hash of the delivered secret content (for drift detection).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
    /// Associated environment variable name if mapped into service.env.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_var_name: Option<String>,
}

/// Authenticated context of the calling unprivileged process.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerContext {
    /// Process ID of the unprivileged client.
    pub client_pid: u32,
    /// Cryptographic session token / nonce for the active user session.
    pub session_token: String,
}

impl fmt::Debug for CallerContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerContext")
            .field("client_pid", &self.client_pid)
            .field("session_token", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CallerContext {
    fn drop(&mut self) {
        self.session_token.zeroize();
    }
}

/// Normalized request envelope transmitted across the privileged IPC channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedRequest {
    /// Unique identifier for this operation request (used for idempotency and audit).
    pub id: Uuid,
    /// Protocol version (must match `HELPER_PROTOCOL_VERSION`).
    pub version: u32,
    /// Epoch timestamp when the request was generated.
    pub timestamp_epoch_s: u64,
    /// Caller identity metadata.
    pub caller: CallerContext,
    /// Concrete privileged operation payload.
    pub operation: PrivilegedOperation,
}

impl PrivilegedRequest {
    /// Constructs a new validated `PrivilegedRequest` with current timestamp and random UUID.
    #[must_use]
    pub fn new(
        operation: PrivilegedOperation,
        client_pid: u32,
        session_token: impl Into<String>,
    ) -> Self {
        let timestamp_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Self {
            id: Uuid::new_v4(),
            version: HELPER_PROTOCOL_VERSION,
            timestamp_epoch_s,
            caller: CallerContext {
                client_pid,
                session_token: session_token.into(),
            },
            operation,
        }
    }
}

/// Machine-readable error codes for privileged helper operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HelperErrorCode {
    /// Protocol version mismatch or unsupported protocol version.
    InvalidVersion,
    /// Session token mismatch or untrusted caller process.
    UnauthorizedCaller,
    /// Operation is not in the allowlist or was rejected by policy.
    DisallowedOperation,
    /// Malformed or dangerous parameters (e.g. paths in temporary directories).
    InvalidArguments,
    /// Operating system operation failed during execution.
    ExecutionFailed,
    /// Rollback could not be completed after a failure.
    RollbackFailed,
    /// Operation timed out.
    Timeout,
}

/// Error details returned by the privileged helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperError {
    /// Normalized error code.
    pub code: HelperErrorCode,
    /// Human-readable diagnostic message (free of secrets).
    pub message: String,
    /// Whether a rollback was attempted following the failure.
    pub rollback_attempted: bool,
    /// Whether the rollback was successful.
    pub rollback_succeeded: bool,
}

impl HelperError {
    /// Creates a new `HelperError`.
    #[must_use]
    pub fn new(code: HelperErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            rollback_attempted: false,
            rollback_succeeded: false,
        }
    }

    /// Attaches rollback execution outcome metadata.
    #[must_use]
    pub fn with_rollback(mut self, attempted: bool, succeeded: bool) -> Self {
        self.rollback_attempted = attempted;
        self.rollback_succeeded = succeeded;
        self
    }
}

/// Response envelope returned by the privileged helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivilegedResponse {
    /// Request identifier matching the originating request.
    pub request_id: Uuid,
    /// Whether the operation succeeded completely.
    pub success: bool,
    /// Error details if the operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<HelperError>,
    /// State snapshot captured immediately prior to mutation (for audit/rollback).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_state: Option<serde_json::Value>,
    /// State snapshot verified after mutation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_state: Option<serde_json::Value>,
}

impl PrivilegedResponse {
    /// Constructs a successful response envelope.
    #[must_use]
    pub fn success(
        request_id: Uuid,
        before_state: Option<serde_json::Value>,
        after_state: Option<serde_json::Value>,
    ) -> Self {
        Self {
            request_id,
            success: true,
            error: None,
            before_state,
            after_state,
        }
    }

    /// Constructs a failure response envelope.
    #[must_use]
    pub fn failure(request_id: Uuid, error: HelperError) -> Self {
        Self {
            request_id,
            success: false,
            error: Some(error),
            before_state: None,
            after_state: None,
        }
    }
}
