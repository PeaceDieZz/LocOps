use locops_core::application::firewall_service::FirewallService;
use locops_core::domain::app_error::AppError;
use locops_core::domain::firewall::{FirewallAction, FirewallRule, ScopedFirewallRule};
use locops_core::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};
use locops_core::ports::{FirewallDiscoveryPort, FirewallManagerPort};
use locops_platform::firewall_parsers::port_spec_matches;

use super::dto::{
    profiles_summary_str, profiles_to_strs, ExternalFirewallConflictDto, FirewallActionDto,
    GatewayPortState, GatewayPortsStatus,
};

fn normalize_exe_path_cmp(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(&trimmed);
    stripped.to_ascii_lowercase()
}

fn is_locops_managed_rule(rule: &FirewallRule) -> bool {
    rule.name.starts_with("LocOps:")
}

pub(super) fn is_global_or_caddy_rule(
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

pub(super) fn profiles_overlap(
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

pub(super) fn active_host_profile_mask() -> Option<i32> {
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
