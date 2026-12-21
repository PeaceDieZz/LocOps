pub use crate::domain::helper::{
    FirewallAction, FirewallProfile, RuleDirection, TransportProtocol,
};

/// Observed firewall rule discovered from the host operating system.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FirewallRule {
    pub name: String,
    pub enabled: bool,
    pub direction: RuleDirection,
    pub action: FirewallAction,
    pub profile: Option<FirewallProfile>,
    #[serde(default)]
    pub profiles: Vec<FirewallProfile>,
    #[serde(default)]
    pub protocol: Option<TransportProtocol>,
    #[serde(default)]
    pub local_ports: Option<String>,
    #[serde(default)]
    pub application_name: Option<String>,
    #[serde(default)]
    pub service_name: Option<String>,
}

impl FirewallRule {
    /// Returns the effective normalized profile list (`Domain`, `Private`, `Public`).
    #[must_use]
    pub fn effective_profiles(&self) -> Vec<FirewallProfile> {
        FirewallProfile::normalize_list(&self.profiles, self.profile)
    }
}

/// Fully-specified scoped firewall rule managed by LocOps.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScopedFirewallRule {
    pub rule_id: String,
    pub display_name: String,
    pub direction: RuleDirection,
    pub action: FirewallAction,
    pub protocol: TransportProtocol,
    pub port: u16,
    pub profile: Option<FirewallProfile>,
    #[serde(default)]
    pub profiles: Vec<FirewallProfile>,
    pub remote_ips: Vec<String>,
    pub enabled: bool,
}

impl ScopedFirewallRule {
    /// Constructs a basic inbound TCP rule.
    #[must_use]
    pub fn new_inbound_tcp(
        rule_id: impl Into<String>,
        display_name: impl Into<String>,
        port: u16,
        action: FirewallAction,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            display_name: display_name.into(),
            direction: RuleDirection::Inbound,
            action,
            protocol: TransportProtocol::Tcp,
            port,
            profile: None,
            profiles: Vec::new(),
            remote_ips: Vec::new(),
            enabled: true,
        }
    }

    /// Attaches remote source IP or CIDR scope.
    #[must_use]
    pub fn with_remote_ips(mut self, ips: Vec<String>) -> Self {
        self.remote_ips = ips;
        self
    }

    /// Attaches explicit network profiles while syncing the legacy single-profile field.
    #[must_use]
    pub fn with_profiles(mut self, profiles: Vec<FirewallProfile>) -> Self {
        let normalized = FirewallProfile::normalize_list(&profiles, self.profile);
        self.profile = FirewallProfile::to_legacy_single(&normalized);
        self.profiles = normalized;
        self
    }

    /// Returns normalized profile list (`Domain`, `Private`, `Public`).
    #[must_use]
    pub fn effective_profiles(&self) -> Vec<FirewallProfile> {
        FirewallProfile::normalize_list(&self.profiles, self.profile)
    }
}

/// Kind of mutating firewall operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallOperationKind {
    Apply,
    Remove,
}

/// Record tracking the operational mutation lifecycle of a firewall rule for audit and rollback.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FirewallTransitionRecord {
    pub operation: FirewallOperationKind,
    pub rule_id: String,
    pub before_rule: Option<ScopedFirewallRule>,
    pub target_rule: Option<ScopedFirewallRule>,
    pub observed_rule: Option<ScopedFirewallRule>,
    pub success: bool,
    pub rollback_attempted: bool,
    pub rollback_succeeded: bool,
    pub timestamp_epoch_s: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}
