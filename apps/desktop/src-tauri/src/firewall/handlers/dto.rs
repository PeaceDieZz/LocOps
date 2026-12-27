use locops_core::domain::firewall::FirewallAction;
use locops_core::domain::helper::FirewallProfile;
use serde::{Deserialize, Serialize};

/// Effective 3-state status for a Gateway firewall port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayPortState {
    Open,
    Blocked,
    NotConfigured,
}

/// External unmanaged Windows Firewall rule blocking one of the Gateway ports (80/443).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalFirewallConflictDto {
    pub rule_name: String,
    pub profiles: Vec<String>,
    pub application_path: Option<String>,
    pub ports: Vec<u16>,
}

/// Result of automatically synchronizing custom firewall ports bound to one or more routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteFirewallSyncOutcome {
    pub synced_ports: Vec<u16>,
    pub action: Option<FirewallActionDto>,
    pub removed: bool,
    pub warning: Option<String>,
}

/// Status of the primary Caddy Gateway listening ports (80 HTTP and 443 HTTPS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayPortsStatus {
    pub port80_open: bool,
    pub port443_open: bool,
    pub port80_rule_exists: bool,
    pub port443_rule_exists: bool,
    pub port80_state: GatewayPortState,
    pub port443_state: GatewayPortState,
    pub port80_external_open: bool,
    pub port443_external_open: bool,
    pub profile: String,
    #[serde(default)]
    pub profiles: Vec<String>,
    pub port80_locops_action: Option<FirewallActionDto>,
    pub port443_locops_action: Option<FirewallActionDto>,
    #[serde(default)]
    pub external_blocking_rules: Vec<ExternalFirewallConflictDto>,
    pub details: String,
}

/// Canonical IPC action enum serializing as `"Allow" | "Block"` to match TypeScript `FirewallAction`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallActionDto {
    Allow,
    Block,
}

impl From<FirewallAction> for FirewallActionDto {
    fn from(value: FirewallAction) -> Self {
        match value {
            FirewallAction::Allow => Self::Allow,
            FirewallAction::Block => Self::Block,
        }
    }
}

/// DTO for a LocOps-managed scoped firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedFirewallRuleDto {
    pub rule_id: String,
    pub system_name: String,
    pub display_name: String,
    pub direction: String,
    pub action: FirewallActionDto,
    pub protocol: String,
    pub port: u16,
    pub profile: String,
    #[serde(default)]
    pub profiles: Vec<String>,
    pub remote_ips: Vec<String>,
    pub enabled: bool,
    pub route_id: Option<String>,
    pub route_domain: Option<String>,
}

/// DTO for an unmanaged system firewall rule discovered from the host OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredFirewallRuleDto {
    pub name: String,
    pub enabled: bool,
    pub direction: String,
    pub action: FirewallActionDto,
}

/// Unified response containing both LocOps-managed and system discovered rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRulesResponse {
    pub managed_rules: Vec<ManagedFirewallRuleDto>,
    pub discovered_rules: Vec<DiscoveredFirewallRuleDto>,
}

/// Payload for creating or updating a scoped firewall rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateFirewallRulePayload {
    pub rule_id: String,
    pub display_name: String,
    pub direction: Option<String>,
    pub action: Option<String>,
    pub protocol: Option<String>,
    pub port: u16,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub remote_ips: Vec<String>,
    pub route_id: Option<String>,
}

pub(in crate::firewall) fn parse_firewall_profile(raw: Option<&str>) -> FirewallProfile {
    match raw.map(str::trim) {
        Some(p) if p.eq_ignore_ascii_case("public") => FirewallProfile::Public,
        Some(p) if p.eq_ignore_ascii_case("domain") => FirewallProfile::Domain,
        Some(p) if p.eq_ignore_ascii_case("any") || p.eq_ignore_ascii_case("all") => {
            FirewallProfile::Any
        }
        _ => FirewallProfile::Private,
    }
}

pub(in crate::firewall) fn parse_firewall_profiles(
    raw_list: &[String],
    legacy: Option<&str>,
) -> Vec<FirewallProfile> {
    if raw_list.is_empty() {
        let single = parse_firewall_profile(legacy);
        return FirewallProfile::normalize_list(&[], Some(single));
    }
    let parsed: Vec<FirewallProfile> = raw_list
        .iter()
        .map(|s| parse_firewall_profile(Some(s)))
        .collect();
    FirewallProfile::normalize_list(&parsed, None)
}

pub(super) fn profiles_to_strs(profiles: &[FirewallProfile]) -> Vec<String> {
    let norm = FirewallProfile::normalize_list(profiles, None);
    let mut out = Vec::with_capacity(norm.len());
    // Prefer consistent UI order: Private, Public, Domain
    for p in [
        FirewallProfile::Private,
        FirewallProfile::Public,
        FirewallProfile::Domain,
    ] {
        if norm.contains(&p) {
            out.push(match p {
                FirewallProfile::Private => "Private".to_string(),
                FirewallProfile::Public => "Public".to_string(),
                FirewallProfile::Domain => "Domain".to_string(),
                FirewallProfile::Any => unreachable!(),
            });
        }
    }
    out
}

pub(super) fn profile_to_str(profile: Option<FirewallProfile>) -> String {
    match profile {
        Some(FirewallProfile::Public) => "Public".to_string(),
        Some(FirewallProfile::Domain) => "Domain".to_string(),
        Some(FirewallProfile::Any) => "Any".to_string(),
        Some(FirewallProfile::Private) | None => "Private".to_string(),
    }
}

pub(super) fn profiles_summary_str(profiles: &[FirewallProfile]) -> String {
    let norm = FirewallProfile::normalize_list(profiles, None);
    match norm.as_slice() {
        [single] => profile_to_str(Some(*single)),
        [FirewallProfile::Domain, FirewallProfile::Private, FirewallProfile::Public] => {
            "Any".to_string()
        }
        _ => profiles_to_strs(&norm).join(", "),
    }
}
