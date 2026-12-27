pub use locops_core::application::firewall_service::is_rule_strictly_bound_to_routes;
use locops_core::application::firewall_service::FirewallService;
use locops_core::domain::app_error::AppError;
use locops_core::domain::config_history::RouteFirewallRuleSnapshot;
use locops_core::domain::firewall::{FirewallAction, FirewallRule, ScopedFirewallRule};
use locops_core::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};
use locops_core::ports::{FirewallDiscoveryPort, FirewallManagerPort, RouteRepositoryPort};
use locops_platform::firewall_parsers::port_spec_matches;
use locops_storage::SqliteStorage;

use super::dto::{
    parse_firewall_profiles, profiles_summary_str, profiles_to_strs, CreateFirewallRulePayload,
    DiscoveredFirewallRuleDto, FirewallActionDto, FirewallRulesResponse, ManagedFirewallRuleDto,
    RouteFirewallSyncOutcome,
};
use super::gateway_ports::{active_host_profile_mask, is_global_or_caddy_rule, profiles_overlap};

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
