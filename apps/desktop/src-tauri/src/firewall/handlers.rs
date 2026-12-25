//! Firewall and port management IPC command handlers (LOC-0053).

use std::sync::Arc;

use locops_core::application::firewall_service::FirewallService;
use locops_core::domain::app_error::AppError;
use locops_core::domain::config_history::RouteFirewallRuleSnapshot;
use locops_core::domain::firewall::{FirewallAction, FirewallRule, ScopedFirewallRule};
use locops_core::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};
use locops_core::ports::{FirewallDiscoveryPort, FirewallManagerPort, RouteRepositoryPort};
use locops_platform::firewall_parsers::port_spec_matches;
use locops_platform::{NativeFirewallDiscovery, NativeFirewallManager};
use locops_storage::SqliteStorage;
use serde::{Deserialize, Serialize};

/// Type alias for the native FirewallService backed by host platform discovery and manager.
pub type NativeFirewallService = FirewallService<NativeFirewallManager, NativeFirewallDiscovery>;

/// Creates a new native FirewallService.
#[must_use]
pub fn create_native_firewall_service() -> NativeFirewallService {
    FirewallService::new(
        Arc::new(NativeFirewallManager::new()),
        Arc::new(NativeFirewallDiscovery::new()),
    )
}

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

pub(super) fn parse_firewall_profile(raw: Option<&str>) -> FirewallProfile {
    match raw.map(str::trim) {
        Some(p) if p.eq_ignore_ascii_case("public") => FirewallProfile::Public,
        Some(p) if p.eq_ignore_ascii_case("domain") => FirewallProfile::Domain,
        Some(p) if p.eq_ignore_ascii_case("any") || p.eq_ignore_ascii_case("all") => {
            FirewallProfile::Any
        }
        _ => FirewallProfile::Private,
    }
}

pub(super) fn parse_firewall_profiles(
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

fn profiles_to_strs(profiles: &[FirewallProfile]) -> Vec<String> {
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

fn profile_to_str(profile: Option<FirewallProfile>) -> String {
    match profile {
        Some(FirewallProfile::Public) => "Public".to_string(),
        Some(FirewallProfile::Domain) => "Domain".to_string(),
        Some(FirewallProfile::Any) => "Any".to_string(),
        Some(FirewallProfile::Private) | None => "Private".to_string(),
    }
}

fn profiles_summary_str(profiles: &[FirewallProfile]) -> String {
    let norm = FirewallProfile::normalize_list(profiles, None);
    match norm.as_slice() {
        [single] => profile_to_str(Some(*single)),
        [FirewallProfile::Domain, FirewallProfile::Private, FirewallProfile::Public] => {
            "Any".to_string()
        }
        _ => profiles_to_strs(&norm).join(", "),
    }
}

fn normalize_exe_path_cmp(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(&trimmed);
    stripped.to_ascii_lowercase()
}

fn is_locops_managed_rule(rule: &FirewallRule) -> bool {
    rule.name.starts_with("LocOps:")
}

fn is_global_or_caddy_rule(
    rule: &FirewallRule,
    active_caddy_bin: Option<&std::path::Path>,
) -> bool {
    if rule
        .service_name
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return false;
    }

    if let Some(app_path) = rule
        .application_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(active_bin) = active_caddy_bin {
            let norm_rule = normalize_exe_path_cmp(app_path);
            let norm_active = normalize_exe_path_cmp(&active_bin.to_string_lossy());
            if !norm_active.is_empty() {
                return norm_rule == norm_active;
            }
        }
        let basename = app_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(app_path)
            .to_ascii_lowercase();
        return basename == "caddy.exe" || basename == "caddy";
    }

    true
}

fn profiles_overlap(
    rule: &FirewallRule,
    target_profiles: &[FirewallProfile],
    active_mask: Option<i32>,
) -> bool {
    let rule_mask = FirewallProfile::to_bitmask(&rule.effective_profiles(), None);
    let target_mask = FirewallProfile::to_bitmask(target_profiles, None);
    let mut effective = rule_mask & target_mask;
    if let Some(active) = active_mask {
        if active > 0 {
            effective &= active;
        }
    }
    effective != 0
}

fn active_host_profile_mask() -> Option<i32> {
    #[cfg(target_os = "windows")]
    {
        locops_platform::windows::firewall_manager::query_active_windows_profile_mask()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

fn discovered_rule_allows_tcp_port(
    rule: &FirewallRule,
    port: u16,
    target_profiles: &[FirewallProfile],
    active_mask: Option<i32>,
    active_caddy_bin: Option<&std::path::Path>,
) -> bool {
    !is_locops_managed_rule(rule)
        && is_global_or_caddy_rule(rule, active_caddy_bin)
        && rule.enabled
        && rule.direction == RuleDirection::Inbound
        && rule.action == FirewallAction::Allow
        && profiles_overlap(rule, target_profiles, active_mask)
        && matches!(rule.protocol, None | Some(TransportProtocol::Tcp))
        && rule
            .local_ports
            .as_deref()
            .is_some_and(|spec| port_spec_matches(spec, port))
}

fn discovered_rule_blocks_tcp_port(
    rule: &FirewallRule,
    port: u16,
    target_profiles: &[FirewallProfile],
    active_mask: Option<i32>,
    active_caddy_bin: Option<&std::path::Path>,
) -> bool {
    !is_locops_managed_rule(rule)
        && is_global_or_caddy_rule(rule, active_caddy_bin)
        && rule.enabled
        && rule.direction == RuleDirection::Inbound
        && rule.action == FirewallAction::Block
        && profiles_overlap(rule, target_profiles, active_mask)
        && matches!(rule.protocol, None | Some(TransportProtocol::Tcp))
        && rule
            .local_ports
            .as_deref()
            .is_some_and(|spec| port_spec_matches(spec, port))
}

fn evaluate_gateway_port<'a>(
    locops_rule: Option<&ScopedFirewallRule>,
    discovered: &'a [FirewallRule],
    port: u16,
    active_mask: Option<i32>,
    active_caddy_bin: Option<&std::path::Path>,
) -> (GatewayPortState, bool, bool, Vec<&'a FirewallRule>) {
    let target_profiles = locops_rule
        .map(ScopedFirewallRule::effective_profiles)
        .unwrap_or_else(|| {
            vec![
                FirewallProfile::Domain,
                FirewallProfile::Private,
                FirewallProfile::Public,
            ]
        });

    let external_allows = discovered.iter().any(|r| {
        discovered_rule_allows_tcp_port(r, port, &target_profiles, active_mask, active_caddy_bin)
    });
    let blocking_rules: Vec<&'a FirewallRule> = discovered
        .iter()
        .filter(|r| {
            discovered_rule_blocks_tcp_port(
                r,
                port,
                &target_profiles,
                active_mask,
                active_caddy_bin,
            )
        })
        .collect();
    let external_blocks = !blocking_rules.is_empty();

    match locops_rule {
        Some(rule) if rule.enabled && rule.action == FirewallAction::Block => {
            // Block always overrides any Allow rules on the host firewall
            (
                GatewayPortState::Blocked,
                false,
                external_allows,
                blocking_rules,
            )
        }
        Some(rule) if rule.enabled && rule.action == FirewallAction::Allow => {
            if external_blocks {
                (
                    GatewayPortState::Blocked,
                    false,
                    external_allows,
                    blocking_rules,
                )
            } else {
                (GatewayPortState::Open, true, external_allows, Vec::new())
            }
        }
        Some(_) => (
            GatewayPortState::Blocked,
            false,
            external_allows && !external_blocks,
            blocking_rules,
        ),
        None => {
            if external_blocks {
                (
                    GatewayPortState::NotConfigured,
                    false,
                    false,
                    blocking_rules,
                )
            } else {
                (
                    GatewayPortState::NotConfigured,
                    external_allows,
                    external_allows,
                    Vec::new(),
                )
            }
        }
    }
}

fn discovered_rule_allows_port(rule: &FirewallRule, port: u16, active_mask: Option<i32>) -> bool {
    let all_profiles = [
        FirewallProfile::Domain,
        FirewallProfile::Private,
        FirewallProfile::Public,
    ];
    is_global_or_caddy_rule(rule, None)
        && rule.enabled
        && rule.direction == RuleDirection::Inbound
        && rule.action == FirewallAction::Allow
        && profiles_overlap(rule, &all_profiles, active_mask)
        && rule
            .local_ports
            .as_deref()
            .is_some_and(|spec| port_spec_matches(spec, port))
}

fn collect_external_conflicts(
    rules80: &[&FirewallRule],
    rules443: &[&FirewallRule],
) -> Vec<ExternalFirewallConflictDto> {
    let mut conflicts: Vec<ExternalFirewallConflictDto> = Vec::new();
    for (port, slice) in [(80u16, rules80), (443u16, rules443)] {
        for r in slice {
            if let Some(existing) = conflicts.iter_mut().find(|c| c.rule_name == r.name) {
                if !existing.ports.contains(&port) {
                    existing.ports.push(port);
                }
            } else {
                conflicts.push(ExternalFirewallConflictDto {
                    rule_name: r.name.clone(),
                    profiles: profiles_to_strs(&r.effective_profiles()),
                    application_path: r.application_name.clone(),
                    ports: vec![port],
                });
            }
        }
    }
    conflicts
}

/// Checks the status of Caddy Gateway ports 80 and 443.
pub fn handle_get_gateway_ports_status<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
) -> Result<GatewayPortsStatus, AppError> {
    handle_get_gateway_ports_status_with_caddy(service, None)
}

/// Checks the status of Caddy Gateway ports 80 and 443, scoping external per-app rule checks
/// to `active_caddy_bin` when known.
pub fn handle_get_gateway_ports_status_with_caddy<
    M: FirewallManagerPort,
    D: FirewallDiscoveryPort,
>(
    service: &FirewallService<M, D>,
    active_caddy_bin: Option<&std::path::Path>,
) -> Result<GatewayPortsStatus, AppError> {
    let r80 = service.query_scoped_rule("caddy-http")?;
    let r443 = service.query_scoped_rule("caddy-https")?;

    let port80_rule_exists = r80.is_some();
    let port443_rule_exists = r443.is_some();
    let port80_locops_action = r80.as_ref().map(|r| FirewallActionDto::from(r.action));
    let port443_locops_action = r443.as_ref().map(|r| FirewallActionDto::from(r.action));

    let discovered = service.list_rules().unwrap_or_default();
    let active_mask = active_host_profile_mask();
    let (port80_state, port80_open, port80_external_open, blocks80) =
        evaluate_gateway_port(r80.as_ref(), &discovered, 80, active_mask, active_caddy_bin);
    let (port443_state, port443_open, port443_external_open, blocks443) = evaluate_gateway_port(
        r443.as_ref(),
        &discovered,
        443,
        active_mask,
        active_caddy_bin,
    );

    let effective_profiles = r80
        .as_ref()
        .map(ScopedFirewallRule::effective_profiles)
        .or_else(|| r443.as_ref().map(ScopedFirewallRule::effective_profiles))
        .unwrap_or_else(|| vec![FirewallProfile::Private]);
    let profile = profiles_summary_str(&effective_profiles);
    let profiles = profiles_to_strs(&effective_profiles);
    let external_blocking_rules = collect_external_conflicts(&blocks80, &blocks443);

    let details = if port80_open && port443_open {
        "Gateway ports 80 (HTTP) and 443 (HTTPS) are open and accepting inbound traffic".to_string()
    } else if !external_blocking_rules.is_empty()
        && port80_locops_action == Some(FirewallActionDto::Allow)
        && port443_locops_action == Some(FirewallActionDto::Allow)
    {
        let rule_names: Vec<&str> = external_blocking_rules
            .iter()
            .map(|c| c.rule_name.as_str())
            .collect();
        format!(
            "LocOps rules allow ports 80/443, but external Windows Firewall Block rule(s) override them: {}",
            rule_names.join(", ")
        )
    } else if port80_open {
        "Gateway port 80 is open; port 443 (HTTPS) is not opened".to_string()
    } else if port443_open {
        "Gateway port 443 is open; port 80 (HTTP) is not opened".to_string()
    } else {
        "Gateway ports 80 and 443 are closed in the firewall; inbound web traffic is blocked"
            .to_string()
    };

    Ok(GatewayPortsStatus {
        port80_open,
        port443_open,
        port80_rule_exists,
        port443_rule_exists,
        port80_state,
        port443_state,
        port80_external_open,
        port443_external_open,
        profile,
        profiles,
        port80_locops_action,
        port443_locops_action,
        external_blocking_rules,
        details,
    })
}

/// Opens Caddy Gateway ports 80 (HTTP) and 443 (HTTPS) in the firewall.
pub fn handle_open_gateway_ports<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    profile: Option<FirewallProfile>,
) -> Result<GatewayPortsStatus, AppError> {
    let target_profiles = profile.map(|p| FirewallProfile::normalize_list(&[], Some(p)));
    handle_open_gateway_ports_with_profiles(service, target_profiles, None)
}

/// Opens Caddy Gateway ports 80 (HTTP) and 443 (HTTPS) for one or more firewall profiles.
pub fn handle_open_gateway_ports_with_profiles<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    profiles: Option<Vec<FirewallProfile>>,
    active_caddy_bin: Option<&std::path::Path>,
) -> Result<GatewayPortsStatus, AppError> {
    let target_profiles = match profiles {
        Some(list) if !list.is_empty() => FirewallProfile::normalize_list(&list, None),
        _ => service
            .query_scoped_rule("caddy-http")?
            .map(|r| r.effective_profiles())
            .or_else(|| {
                service
                    .query_scoped_rule("caddy-https")
                    .ok()
                    .flatten()
                    .map(|r| r.effective_profiles())
            })
            .unwrap_or_else(|| vec![FirewallProfile::Private]),
    };
    let legacy_profile = FirewallProfile::to_legacy_single(&target_profiles);

    let rule_http = ScopedFirewallRule {
        rule_id: "caddy-http".to_string(),
        display_name: "LocOps Caddy HTTP (Port 80)".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 80,
        profile: legacy_profile,
        profiles: target_profiles.clone(),
        remote_ips: Vec::new(),
        enabled: true,
    };
    let rule_https = ScopedFirewallRule {
        rule_id: "caddy-https".to_string(),
        display_name: "LocOps Caddy HTTPS (Port 443)".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 443,
        profile: legacy_profile,
        profiles: target_profiles,
        remote_ips: Vec::new(),
        enabled: true,
    };

    service.apply_rules_batch(vec![rule_http, rule_https])?;

    handle_get_gateway_ports_status_with_caddy(service, active_caddy_bin)
}

/// Closes Caddy Gateway ports 80 (HTTP) and 443 (HTTPS) in the firewall.
pub fn handle_close_gateway_ports<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
) -> Result<GatewayPortsStatus, AppError> {
    handle_close_gateway_ports_with_caddy(service, None)
}

/// Closes Caddy Gateway ports 80 (HTTP) and 443 (HTTPS) with active binary conflict context.
pub fn handle_close_gateway_ports_with_caddy<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    active_caddy_bin: Option<&std::path::Path>,
) -> Result<GatewayPortsStatus, AppError> {
    let mut to_block = Vec::new();
    for rule_id in ["caddy-http", "caddy-https"] {
        if let Ok(Some(mut existing)) = service.query_scoped_rule(rule_id) {
            if existing.action != FirewallAction::Block {
                existing.action = FirewallAction::Block;
                to_block.push(existing);
            }
        }
    }
    if !to_block.is_empty() {
        service.apply_rules_batch(to_block)?;
    }

    handle_get_gateway_ports_status_with_caddy(service, active_caddy_bin)
}

/// Lists LocOps-managed rules and unmanaged OS discovered rules.
pub fn handle_list_firewall_rules<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    storage: &SqliteStorage,
) -> Result<FirewallRulesResponse, AppError> {
    // 1. Fetch active routes to correlate rule_id or port with route domains
    let routes = storage
        .route_repository()
        .list_all_routes()
        .unwrap_or_default();

    // 2. Discover OS rules
    let discovered_raw = service.list_rules().unwrap_or_default();

    let mut managed_rules = Vec::new();
    let mut discovered_rules = Vec::new();

    // 3. Known LocOps well-known rule IDs
    let mut managed_ids: Vec<String> = vec!["caddy-http".to_string(), "caddy-https".to_string()];

    // Add rule IDs from service transition history
    for record in service.get_transition_history() {
        if !managed_ids.contains(&record.rule_id) {
            managed_ids.push(record.rule_id);
        }
    }

    // Add any rule discovered with "LocOps:" prefix
    for r in &discovered_raw {
        if r.name.starts_with("LocOps: ") || r.name.starts_with("LocOps:") {
            let id = r
                .name
                .trim_start_matches("LocOps: ")
                .trim_start_matches("LocOps:")
                .trim();
            if !managed_ids.iter().any(|existing| existing == id) {
                managed_ids.push(id.to_string());
            }
        }
    }

    // Also collect rules linked to routes
    for route in &routes {
        let route_rule_id = format!("route-{}", route.id);
        if !managed_ids
            .iter()
            .any(|existing| existing == &route_rule_id)
        {
            managed_ids.push(route_rule_id);
        }
    }

    // 4. Query detailed parameters for each managed rule
    for id in managed_ids {
        if let Ok(Some(scoped)) = service.query_scoped_rule(&id) {
            let route_match = routes.iter().find(|r| {
                id == format!("route-{}", r.id)
                    || id.contains(&r.id.to_string())
                    || scoped.port == r.target.port()
            });

            managed_rules.push(ManagedFirewallRuleDto {
                rule_id: scoped.rule_id.clone(),
                system_name: format!("LocOps: {}", scoped.rule_id),
                display_name: scoped.display_name.clone(),
                direction: match scoped.direction {
                    RuleDirection::Inbound => "Inbound".to_string(),
                    RuleDirection::Outbound => "Outbound".to_string(),
                },
                action: FirewallActionDto::from(scoped.action),
                protocol: match scoped.protocol {
                    TransportProtocol::Tcp => "TCP".to_string(),
                    TransportProtocol::Udp => "UDP".to_string(),
                },
                port: scoped.port,
                profile: profiles_summary_str(&scoped.effective_profiles()),
                profiles: profiles_to_strs(&scoped.effective_profiles()),
                remote_ips: scoped.remote_ips.clone(),
                enabled: scoped.enabled,
                route_id: route_match.map(|r| r.id.to_string()),
                route_domain: route_match.map(|r| r.domain.as_str().to_string()),
            });
        }
    }

    // 5. Unmanaged rules (exclude LocOps rules)
    for r in discovered_raw {
        if !r.name.starts_with("LocOps:") && !r.name.starts_with("LocOps: ") {
            discovered_rules.push(DiscoveredFirewallRuleDto {
                name: r.name,
                enabled: r.enabled,
                direction: match r.direction {
                    RuleDirection::Inbound => "Inbound".to_string(),
                    RuleDirection::Outbound => "Outbound".to_string(),
                },
                action: FirewallActionDto::from(r.action),
            });
        }
    }

    Ok(FirewallRulesResponse {
        managed_rules,
        discovered_rules,
    })
}

/// Applies a scoped firewall rule.
pub fn handle_apply_firewall_rule<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    payload: CreateFirewallRulePayload,
) -> Result<ManagedFirewallRuleDto, AppError> {
    let direction = match payload.direction.as_deref() {
        Some("Outbound") | Some("outbound") => RuleDirection::Outbound,
        _ => RuleDirection::Inbound,
    };
    let action = match payload.action.as_deref() {
        Some("Block") | Some("block") => FirewallAction::Block,
        _ => FirewallAction::Allow,
    };
    let protocol = match payload.protocol.as_deref() {
        Some("UDP") | Some("udp") => TransportProtocol::Udp,
        _ => TransportProtocol::Tcp,
    };

    let profiles = parse_firewall_profiles(&payload.profiles, payload.profile.as_deref());
    let legacy_profile = FirewallProfile::to_legacy_single(&profiles);

    let rule = ScopedFirewallRule {
        rule_id: payload.rule_id.clone(),
        display_name: payload.display_name.clone(),
        direction,
        action,
        protocol,
        port: payload.port,
        profile: legacy_profile,
        profiles: profiles.clone(),
        remote_ips: payload.remote_ips.clone(),
        enabled: true,
    };

    let outcome = service.apply_rule(rule.clone())?;
    let observed = outcome.observed_rule.unwrap_or(rule);
    let eff_profiles = observed.effective_profiles();

    Ok(ManagedFirewallRuleDto {
        rule_id: observed.rule_id.clone(),
        system_name: format!("LocOps: {}", observed.rule_id),
        display_name: observed.display_name,
        direction: match observed.direction {
            RuleDirection::Inbound => "Inbound".to_string(),
            RuleDirection::Outbound => "Outbound".to_string(),
        },
        action: FirewallActionDto::from(observed.action),
        protocol: match observed.protocol {
            TransportProtocol::Tcp => "TCP".to_string(),
            TransportProtocol::Udp => "UDP".to_string(),
        },
        port: observed.port,
        profile: profiles_summary_str(&eff_profiles),
        profiles: profiles_to_strs(&eff_profiles),
        remote_ips: observed.remote_ips,
        enabled: observed.enabled,
        route_id: payload.route_id,
        route_domain: None,
    })
}

/// Toggles the action of a LocOps-managed firewall rule (Allow <-> Block).
pub fn handle_toggle_firewall_rule_action<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    rule_id: &str,
    target_action: &str,
) -> Result<FirewallActionDto, AppError> {
    let action = match target_action {
        "Block" | "block" => FirewallAction::Block,
        _ => FirewallAction::Allow,
    };

    let outcome = service.toggle_action(rule_id, action)?;
    let effective = outcome.observed_rule.map(|r| r.action).unwrap_or(action);
    Ok(FirewallActionDto::from(effective))
}

/// Removes a LocOps-managed firewall rule.
pub fn handle_remove_firewall_rule<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    rule_id: &str,
) -> Result<bool, AppError> {
    let outcome = service.remove_rule(rule_id)?;
    Ok(outcome.success)
}

/// Checks whether a specific port has an active inbound allow rule.
pub fn handle_check_port_status<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    port: u16,
) -> Result<bool, AppError> {
    let discovered = service.list_rules()?;
    let active_mask = active_host_profile_mask();
    let open = discovered
        .iter()
        .any(|r| discovered_rule_allows_port(r, port, active_mask));

    Ok(open)
}

pub use locops_core::application::firewall_service::is_rule_strictly_bound_to_routes;

fn collect_bound_rule_ids<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    route_ids: &[String],
) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut push_unique = |id: &str| {
        if !candidates.iter().any(|existing| existing == id) {
            candidates.push(id.to_string());
        }
    };

    if let Ok(discovered) = service.list_rules() {
        for r in discovered {
            if r.name.starts_with("LocOps: ") || r.name.starts_with("LocOps:") {
                let id = r
                    .name
                    .trim_start_matches("LocOps: ")
                    .trim_start_matches("LocOps:")
                    .trim();
                if is_rule_strictly_bound_to_routes(id, route_ids) {
                    push_unique(id);
                }
            }
        }
    }

    for record in service.get_transition_history() {
        if is_rule_strictly_bound_to_routes(&record.rule_id, route_ids) {
            push_unique(&record.rule_id);
        }
    }

    for rid in route_ids {
        let legacy_id = format!("route-{}", rid.trim());
        push_unique(&legacy_id);
    }

    candidates
}

/// Symmetrically synchronizes custom firewall rules strictly bound to `route_ids`
/// (`Allow` when `enabled`, `Block` when `!enabled`) in a single batch call.
/// Returns a non-fatal warning on elevation cancel/failure without throwing.
pub fn sync_route_bound_firewall_rules<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    route_ids: &[String],
    enabled: bool,
) -> RouteFirewallSyncOutcome {
    let target_action = if enabled {
        FirewallAction::Allow
    } else {
        FirewallAction::Block
    };

    if route_ids.is_empty() {
        return RouteFirewallSyncOutcome {
            synced_ports: Vec::new(),
            action: Some(FirewallActionDto::from(target_action)),
            removed: false,
            warning: None,
        };
    }

    let candidate_ids = collect_bound_rule_ids(service, route_ids);
    let mut batch = Vec::new();
    let mut ports = Vec::new();

    for rule_id in candidate_ids {
        match service.query_scoped_rule(&rule_id) {
            Ok(Some(mut rule)) if rule.action != target_action => {
                rule.action = target_action;
                ports.push(rule.port);
                batch.push(rule);
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(rule_id = %rule_id, error = %err.message, "Failed querying bound firewall rule");
            }
        }
    }

    if batch.is_empty() {
        return RouteFirewallSyncOutcome {
            synced_ports: Vec::new(),
            action: Some(FirewallActionDto::from(target_action)),
            removed: false,
            warning: None,
        };
    }

    match service.apply_rules_batch(batch) {
        Ok(_) => {
            ports.sort_unstable();
            ports.dedup();
            tracing::info!(
                ?ports,
                ?target_action,
                "Synchronized route-bound firewall ports"
            );
            RouteFirewallSyncOutcome {
                synced_ports: ports,
                action: Some(FirewallActionDto::from(target_action)),
                removed: false,
                warning: None,
            }
        }
        Err(err) => {
            tracing::warn!(error = %err.message, "Route-bound firewall sync did not complete");
            RouteFirewallSyncOutcome {
                synced_ports: Vec::new(),
                action: Some(FirewallActionDto::from(target_action)),
                removed: false,
                warning: Some(err.message),
            }
        }
    }
}

/// Removes custom firewall rules strictly bound to `route_ids` when routes or a project are deleted.
pub fn remove_route_bound_firewall_rules<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    route_ids: &[String],
) -> RouteFirewallSyncOutcome {
    if route_ids.is_empty() {
        return RouteFirewallSyncOutcome {
            synced_ports: Vec::new(),
            action: None,
            removed: true,
            warning: None,
        };
    }

    let candidate_ids = collect_bound_rule_ids(service, route_ids);
    let mut removed_ports = Vec::new();
    let mut first_warning: Option<String> = None;

    for rule_id in candidate_ids {
        if let Ok(Some(existing)) = service.query_scoped_rule(&rule_id) {
            match service.remove_rule(&rule_id) {
                Ok(_) => removed_ports.push(existing.port),
                Err(err) => {
                    tracing::warn!(rule_id = %rule_id, error = %err.message, "Failed removing route-bound firewall rule");
                    if first_warning.is_none() {
                        first_warning = Some(err.message);
                    }
                }
            }
        }
    }

    removed_ports.sort_unstable();
    removed_ports.dedup();
    RouteFirewallSyncOutcome {
        synced_ports: removed_ports,
        action: None,
        removed: true,
        warning: first_warning,
    }
}

fn find_bound_route_id(rule_id: &str, route_ids: &[String]) -> Option<String> {
    route_ids.iter().find_map(|rid| {
        let trimmed = rid.trim();
        if trimmed.is_empty() {
            return None;
        }
        let exact = format!("route-{trimmed}");
        let prefix = format!("route-{trimmed}-");
        if rule_id == exact || rule_id.starts_with(&prefix) {
            Some(trimmed.to_string())
        } else {
            None
        }
    })
}

/// Non-elevated capture of route-bound firewall rules for persistence inside `ManagedStateSnapshot`.
pub fn collect_route_firewall_snapshots<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    route_ids: &[String],
) -> Vec<RouteFirewallRuleSnapshot> {
    if route_ids.is_empty() {
        return Vec::new();
    }

    let candidate_ids = collect_bound_rule_ids(service, route_ids);
    let mut snapshots = Vec::new();
    for rule_id in candidate_ids {
        let Some(route_id) = find_bound_route_id(&rule_id, route_ids) else {
            continue;
        };
        if let Ok(Some(scoped)) = service.query_scoped_rule(&rule_id) {
            let profiles = scoped.effective_profiles();
            let profile =
                FirewallProfile::to_legacy_single(&profiles).unwrap_or(FirewallProfile::Private);
            snapshots.push(RouteFirewallRuleSnapshot {
                rule_id: scoped.rule_id,
                route_id,
                display_name: scoped.display_name,
                direction: scoped.direction,
                action: scoped.action,
                protocol: scoped.protocol,
                port: scoped.port,
                profile,
                remote_ips: scoped.remote_ips,
            });
        }
    }
    snapshots.sort_by(|a, b| {
        a.route_id
            .cmp(&b.route_id)
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    snapshots
}

/// Collects current route-bound firewall snapshots for all routes persisted in SQLite.
pub fn collect_all_route_firewall_snapshots_for_storage<
    M: FirewallManagerPort,
    D: FirewallDiscoveryPort,
>(
    service: &FirewallService<M, D>,
    storage: &SqliteStorage,
) -> Vec<RouteFirewallRuleSnapshot> {
    let route_ids: Vec<String> = storage
        .route_repository()
        .list_all_routes()
        .unwrap_or_default()
        .into_iter()
        .map(|r| r.id.to_string())
        .collect();
    collect_route_firewall_snapshots(service, &route_ids)
}

/// Synchronizes `route_firewall_rules` on the active snapshot when a route-bound firewall rule is added/removed.
pub fn sync_active_snapshot_firewall_rules<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    storage: &SqliteStorage,
) {
    let rules = collect_all_route_firewall_snapshots_for_storage(service, storage);
    let _ = storage
        .gateway_snapshot_repository()
        .update_active_snapshot_firewall_rules(&rules);
}

/// Restores missing route-bound firewall rules from a snapshot in a single batched elevation prompt.
/// Rules that already exist in the system firewall are skipped. Fails gracefully with a warning on UAC cancel.
pub fn restore_missing_route_firewall_rules<M: FirewallManagerPort, D: FirewallDiscoveryPort>(
    service: &FirewallService<M, D>,
    rules: &[RouteFirewallRuleSnapshot],
) -> RouteFirewallSyncOutcome {
    if rules.is_empty() {
        return RouteFirewallSyncOutcome {
            synced_ports: Vec::new(),
            action: None,
            removed: false,
            warning: None,
        };
    }

    let mut batch = Vec::new();
    let mut ports = Vec::new();
    for snap in rules {
        match service.query_scoped_rule(&snap.rule_id) {
            Ok(Some(_)) => continue, // Already exists in OS firewall
            Ok(None) | Err(_) => {
                ports.push(snap.port);
                batch.push(ScopedFirewallRule {
                    rule_id: snap.rule_id.clone(),
                    display_name: snap.display_name.clone(),
                    direction: snap.direction,
                    action: snap.action,
                    protocol: snap.protocol,
                    port: snap.port,
                    profile: Some(snap.profile),
                    profiles: vec![snap.profile],
                    remote_ips: snap.remote_ips.clone(),
                    enabled: true,
                });
            }
        }
    }

    if batch.is_empty() {
        return RouteFirewallSyncOutcome {
            synced_ports: Vec::new(),
            action: None,
            removed: false,
            warning: None,
        };
    }

    match service.apply_rules_batch(batch) {
        Ok(_) => {
            ports.sort_unstable();
            ports.dedup();
            tracing::info!(?ports, "Restored route-bound firewall rules from snapshot");
            RouteFirewallSyncOutcome {
                synced_ports: ports,
                action: Some(FirewallActionDto::Allow),
                removed: false,
                warning: None,
            }
        }
        Err(err) => {
            tracing::warn!(error = %err.message, "Snapshot firewall restoration did not complete");
            RouteFirewallSyncOutcome {
                synced_ports: Vec::new(),
                action: None,
                removed: false,
                warning: Some(err.message),
            }
        }
    }
}

/// Emits Tauri notifications/refresh events when route-bound firewall rules change or warn.
#[cfg(not(test))]
pub fn emit_route_firewall_sync_events(app: &tauri::AppHandle, outcome: &RouteFirewallSyncOutcome) {
    use tauri::Emitter;

    if !outcome.synced_ports.is_empty() {
        let _ = app.emit("locops://firewall-changed", ());
    }
    if !outcome.synced_ports.is_empty() || outcome.warning.is_some() {
        let _ = app.emit("locops://firewall-sync-notice", outcome);
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
