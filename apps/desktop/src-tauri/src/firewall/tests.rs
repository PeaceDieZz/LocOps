use super::*;
use locops_core::application::in_memory::{InMemoryFirewallDiscovery, InMemoryFirewallManager};

fn make_test_service() -> (
    FirewallService<InMemoryFirewallManager, InMemoryFirewallDiscovery>,
    Arc<InMemoryFirewallManager>,
    Arc<InMemoryFirewallDiscovery>,
) {
    let manager = Arc::new(InMemoryFirewallManager::new());
    let discovery = Arc::new(InMemoryFirewallDiscovery::new());
    let service = FirewallService::new(manager.clone(), discovery.clone());
    (service, manager, discovery)
}

#[test]
fn test_handle_gateway_ports_lifecycle() {
    let (service, _, _) = make_test_service();

    // 1. Initially not configured
    let initial = handle_get_gateway_ports_status(&service).expect("get status");
    assert!(!initial.port80_open);
    assert!(!initial.port443_open);
    assert_eq!(initial.port80_state, GatewayPortState::NotConfigured);
    assert_eq!(initial.port443_state, GatewayPortState::NotConfigured);

    // 2. Open gateway ports with explicit Public profile
    let opened =
        handle_open_gateway_ports(&service, Some(FirewallProfile::Public)).expect("open ports");
    assert!(opened.port80_open);
    assert!(opened.port443_open);
    assert!(opened.port80_rule_exists);
    assert!(opened.port443_rule_exists);
    assert_eq!(opened.port80_state, GatewayPortState::Open);
    assert_eq!(opened.port443_state, GatewayPortState::Open);
    assert_eq!(opened.profile, "Public");

    // 3. Close gateway ports -> explicitly Blocked state
    let closed = handle_close_gateway_ports(&service).expect("close ports");
    assert!(!closed.port80_open);
    assert!(!closed.port443_open);
    assert_eq!(closed.port80_state, GatewayPortState::Blocked);
    assert_eq!(closed.port443_state, GatewayPortState::Blocked);
}

#[test]
fn test_block_rule_overrides_external_allow_on_gateway_status() {
    let (service, _, discovery) = make_test_service();

    // External Windows rule allows 80 and 443
    discovery.set_discovered_rules(vec![FirewallRule {
        name: "External HTTP Allow".to_string(),
        enabled: true,
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        protocol: Some(TransportProtocol::Tcp),
        local_ports: Some("80,443".to_string()),
        application_name: None,
        service_name: None,
    }]);

    // Before LocOps rules exist: NotConfigured, but external allow is visible
    let before = handle_get_gateway_ports_status(&service).expect("status");
    assert_eq!(before.port80_state, GatewayPortState::NotConfigured);
    assert!(before.port80_external_open);
    assert!(before.port80_open);

    // Once LocOps opens and blocks 80/443, Block takes strict precedence over external Allow
    handle_open_gateway_ports(&service, Some(FirewallProfile::Any)).expect("open");
    let blocked = handle_close_gateway_ports(&service).expect("block");
    assert_eq!(blocked.port80_state, GatewayPortState::Blocked);
    assert_eq!(blocked.port443_state, GatewayPortState::Blocked);
    assert!(!blocked.port80_open);
    assert!(!blocked.port443_open);
    assert!(blocked.port80_external_open);
    assert_eq!(blocked.profile, "Any");
}

#[test]
fn test_handle_apply_toggle_and_remove_rule() {
    let (service, _, _) = make_test_service();
    let storage = SqliteStorage::open_in_memory().expect("storage");

    // Apply a scoped rule
    let payload = CreateFirewallRulePayload {
        rule_id: "api-listener-8080".to_string(),
        display_name: "API Listener Port".to_string(),
        direction: Some("Inbound".to_string()),
        action: Some("Allow".to_string()),
        protocol: Some("TCP".to_string()),
        port: 8080,
        profile: Some("Any".to_string()),
        profiles: Vec::new(),
        remote_ips: vec!["127.0.0.1".to_string()],
        route_id: None,
    };

    let applied = handle_apply_firewall_rule(&service, payload).expect("apply rule");
    assert_eq!(applied.port, 8080);
    assert_eq!(applied.system_name, "LocOps: api-listener-8080");
    assert_eq!(applied.profile, "Any");
    assert_eq!(applied.action, FirewallActionDto::Allow);
    assert_eq!(serde_json::to_string(&applied.action).unwrap(), "\"Allow\"");

    // List rules
    let listed = handle_list_firewall_rules(&service, &storage).expect("list rules");
    let rule = listed
        .managed_rules
        .iter()
        .find(|r| r.rule_id == "api-listener-8080");
    assert!(rule.is_some());

    // Toggle action to Block
    let toggled =
        handle_toggle_firewall_rule_action(&service, "api-listener-8080", "Block").expect("toggle");
    assert_eq!(toggled, FirewallActionDto::Block);
    assert_eq!(serde_json::to_string(&toggled).unwrap(), "\"Block\"");

    // Remove rule
    let removed = handle_remove_firewall_rule(&service, "api-listener-8080").expect("remove");
    assert!(removed);
}

#[test]
fn test_gateway_ports_and_check_port_use_structured_ports_not_name_substrings() {
    let (service, _, discovery) = make_test_service();

    // A rule on port 8080 whose name contains "caddy" and "80" MUST NOT falsely open port 80
    discovery.set_discovered_rules(vec![FirewallRule {
        name: "Caddy Admin 8080 and Legacy 4430".to_string(),
        enabled: true,
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        protocol: Some(TransportProtocol::Tcp),
        local_ports: Some("8080,4430".to_string()),
        application_name: None,
        service_name: None,
    }]);

    let gw_status = handle_get_gateway_ports_status(&service).expect("gateway status must succeed");
    assert!(
        !gw_status.port80_open,
        "Port 8080 must not mark port 80 open"
    );
    assert!(
        !gw_status.port443_open,
        "Port 4430 must not mark port 443 open"
    );
    assert!(
        !handle_check_port_status(&service, 80).expect("check port 80"),
        "Port 80 must not be open"
    );
    assert!(
        handle_check_port_status(&service, 8080).expect("check port 8080"),
        "Port 8080 must be open"
    );

    // Structured TCP port list "80,443" opens both gateway ports even with a generic rule name
    discovery.set_discovered_rules(vec![FirewallRule {
        name: "Inbound Web Traffic".to_string(),
        enabled: true,
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        protocol: Some(TransportProtocol::Tcp),
        local_ports: Some("80,443".to_string()),
        application_name: None,
        service_name: None,
    }]);

    let gw_open = handle_get_gateway_ports_status(&service).expect("gateway status must succeed");
    assert!(gw_open.port80_open);
    assert!(gw_open.port443_open);
}

#[test]
fn test_unrelated_per_app_block_all_ports_does_not_poison_gateway_open_status() {
    let (service, _, discovery) = make_test_service();

    // Real Windows 10 host scenario: unrelated games/apps create per-app Inbound Block TCP * rules
    // plus per-app Steam Allow TCP * rules, alongside a global Block rule for port 8080.
    discovery.set_discovered_rules(vec![
        FirewallRule {
            name: "PianoGlow".to_string(),
            enabled: true,
            direction: RuleDirection::Inbound,
            action: FirewallAction::Block,
            profile: Some(FirewallProfile::Any),
            profiles: Vec::new(),
            protocol: Some(TransportProtocol::Tcp),
            local_ports: Some("*".to_string()),
            application_name: Some("C:\\Apps\\PianoGlow.exe".to_string()),
            service_name: None,
        },
        FirewallRule {
            name: "Steam".to_string(),
            enabled: true,
            direction: RuleDirection::Inbound,
            action: FirewallAction::Allow,
            profile: Some(FirewallProfile::Any),
            profiles: Vec::new(),
            protocol: Some(TransportProtocol::Tcp),
            local_ports: Some("*".to_string()),
            application_name: Some("C:\\Program Files (x86)\\Steam\\steam.exe".to_string()),
            service_name: None,
        },
        FirewallRule {
            name: "LocOps: caddy-http".to_string(),
            enabled: true,
            direction: RuleDirection::Inbound,
            action: FirewallAction::Allow,
            profile: Some(FirewallProfile::Private),
            profiles: vec![FirewallProfile::Private],
            protocol: Some(TransportProtocol::Tcp),
            local_ports: Some("80".to_string()),
            application_name: None,
            service_name: None,
        },
        FirewallRule {
            name: "Global Block HTTP 80".to_string(),
            enabled: true,
            direction: RuleDirection::Inbound,
            action: FirewallAction::Block,
            profile: Some(FirewallProfile::Public),
            profiles: vec![FirewallProfile::Public],
            protocol: Some(TransportProtocol::Tcp),
            local_ports: Some("80".to_string()),
            application_name: None,
            service_name: None,
        },
    ]);

    // Unrelated Steam Allow * must NOT mark port 9090 as externally open
    assert!(
        !handle_check_port_status(&service, 9090).expect("check port 9090"),
        "Per-app Allow * rule must not falsify port check"
    );

    // Open LocOps Gateway ports on Private profile
    let status = handle_open_gateway_ports(&service, Some(FirewallProfile::Private))
        .expect("open gateway ports");
    assert_eq!(status.port80_state, GatewayPortState::Open);
    assert_eq!(status.port443_state, GatewayPortState::Open);
    assert!(status.port80_open);
    assert!(status.port443_open);
    assert!(!status.port80_external_open);

    // Now add a GLOBAL Private Block rule for port 443 -> must still override Allow
    discovery.set_discovered_rules(vec![FirewallRule {
        name: "Global Block HTTPS 443".to_string(),
        enabled: true,
        direction: RuleDirection::Inbound,
        action: FirewallAction::Block,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        protocol: Some(TransportProtocol::Tcp),
        local_ports: Some("443".to_string()),
        application_name: None,
        service_name: None,
    }]);
    let after_global_block = handle_get_gateway_ports_status(&service).expect("gateway status");
    assert_eq!(after_global_block.port80_state, GatewayPortState::Open);
    assert_eq!(after_global_block.port443_state, GatewayPortState::Blocked);
    assert!(!after_global_block.port443_open);
    assert_eq!(after_global_block.external_blocking_rules.len(), 1);
    assert_eq!(
        after_global_block.external_blocking_rules[0].rule_name,
        "Global Block HTTPS 443"
    );
}

#[test]
fn test_multi_profile_gateway_open_and_active_caddy_conflict_detection() {
    let (service, _, discovery) = make_test_service();
    let active_caddy = std::path::PathBuf::from(r"D:\gateway\bin\caddy.exe");
    let other_caddy = std::path::PathBuf::from(r"C:\other\caddy.exe");

    discovery.set_discovered_rules(vec![FirewallRule {
        name: "Caddy".to_string(),
        enabled: true,
        direction: RuleDirection::Inbound,
        action: FirewallAction::Block,
        profile: Some(FirewallProfile::Public),
        profiles: vec![FirewallProfile::Public],
        protocol: Some(TransportProtocol::Tcp),
        local_ports: Some("*".to_string()),
        application_name: Some(other_caddy.to_string_lossy().to_string()),
        service_name: None,
    }]);

    // Unrelated other caddy.exe rule does not block active_caddy on Public/Private
    let status = handle_open_gateway_ports_with_profiles(
        &service,
        Some(vec![FirewallProfile::Private, FirewallProfile::Public]),
        Some(&active_caddy),
    )
    .expect("open multi profile");
    assert_eq!(
        status.profiles,
        vec!["Private".to_string(), "Public".to_string()]
    );
    assert_eq!(status.port80_state, GatewayPortState::Open);
    assert_eq!(status.port443_state, GatewayPortState::Open);
    assert!(status.external_blocking_rules.is_empty());

    // Matching active caddy.exe Public Block rule IS detected cleanly with LocOps Allow preserved
    discovery.set_discovered_rules(vec![FirewallRule {
        name: "Caddy".to_string(),
        enabled: true,
        direction: RuleDirection::Inbound,
        action: FirewallAction::Block,
        profile: Some(FirewallProfile::Public),
        profiles: vec![FirewallProfile::Public],
        protocol: Some(TransportProtocol::Tcp),
        local_ports: Some("*".to_string()),
        application_name: Some(active_caddy.to_string_lossy().to_string()),
        service_name: None,
    }]);

    let blocked = handle_get_gateway_ports_status_with_caddy(&service, Some(&active_caddy))
        .expect("status with conflict");
    assert_eq!(blocked.port80_state, GatewayPortState::Blocked);
    assert_eq!(blocked.port80_locops_action, Some(FirewallActionDto::Allow));
    assert_eq!(
        blocked.port443_locops_action,
        Some(FirewallActionDto::Allow)
    );
    assert_eq!(blocked.external_blocking_rules.len(), 1);
    assert_eq!(blocked.external_blocking_rules[0].rule_name, "Caddy");
    assert_eq!(blocked.external_blocking_rules[0].ports, vec![80, 443]);
}

#[test]
fn test_route_bound_firewall_sync_and_removal_isolation() {
    let (service, _, _) = make_test_service();
    let route_a = "route-uuid-aaa";
    let route_b = "route-uuid-bbb";

    // Seed gateway rules (80/443), a standalone port (9090), route A bound port (8080), and route B bound port (8443)
    handle_open_gateway_ports(&service, Some(FirewallProfile::Private)).expect("gateway ports");
    service
        .apply_rule(ScopedFirewallRule::new_inbound_tcp(
            "port-9090-tcp",
            "Standalone 9090",
            9090,
            FirewallAction::Allow,
        ))
        .expect("standalone");
    service
        .apply_rule(ScopedFirewallRule::new_inbound_tcp(
            format!("route-{route_a}-8080"),
            "Route A 8080",
            8080,
            FirewallAction::Allow,
        ))
        .expect("route A");
    service
        .apply_rule(ScopedFirewallRule::new_inbound_tcp(
            format!("route-{route_b}-8443"),
            "Route B 8443",
            8443,
            FirewallAction::Allow,
        ))
        .expect("route B");

    // Disable route A -> blocks ONLY 8080, leaves 80/443, 9090, and route B (8443) Allow
    let disable_out = sync_route_bound_firewall_rules(&service, &[route_a.to_string()], false);
    assert_eq!(disable_out.synced_ports, vec![8080]);
    assert_eq!(disable_out.action, Some(FirewallActionDto::Block));
    assert!(disable_out.warning.is_none());
    assert_eq!(
        service
            .query_scoped_rule(&format!("route-{route_a}-8080"))
            .unwrap()
            .unwrap()
            .action,
        FirewallAction::Block
    );
    assert_eq!(
        service
            .query_scoped_rule("caddy-http")
            .unwrap()
            .unwrap()
            .action,
        FirewallAction::Allow
    );
    assert_eq!(
        service
            .query_scoped_rule("port-9090-tcp")
            .unwrap()
            .unwrap()
            .action,
        FirewallAction::Allow
    );
    assert_eq!(
        service
            .query_scoped_rule(&format!("route-{route_b}-8443"))
            .unwrap()
            .unwrap()
            .action,
        FirewallAction::Allow
    );

    // Enable route A -> restores 8080 to Allow symmetrically
    let enable_out = sync_route_bound_firewall_rules(&service, &[route_a.to_string()], true);
    assert_eq!(enable_out.synced_ports, vec![8080]);
    assert_eq!(enable_out.action, Some(FirewallActionDto::Allow));
    assert_eq!(
        service
            .query_scoped_rule(&format!("route-{route_a}-8080"))
            .unwrap()
            .unwrap()
            .action,
        FirewallAction::Allow
    );

    // Remove route A -> deletes ONLY route A's bound port
    let remove_out = remove_route_bound_firewall_rules(&service, &[route_a.to_string()]);
    assert_eq!(remove_out.synced_ports, vec![8080]);
    assert!(remove_out.removed);
    assert!(service
        .query_scoped_rule(&format!("route-{route_a}-8080"))
        .unwrap()
        .is_none());
    assert!(service
        .query_scoped_rule(&format!("route-{route_b}-8443"))
        .unwrap()
        .is_some());
}

#[test]
fn test_collect_and_restore_missing_route_firewall_rules() {
    let (service, _, _) = make_test_service();

    let route_id = locops_core::domain::models::RouteId::new().to_string();
    let rule_id = format!("route-{route_id}-9091");

    handle_apply_firewall_rule(
        &service,
        CreateFirewallRulePayload {
            rule_id: rule_id.clone(),
            display_name: "Route custom.localhost:9091".to_string(),
            direction: Some("Inbound".to_string()),
            action: Some("Allow".to_string()),
            protocol: Some("TCP".to_string()),
            port: 9091,
            profile: Some("Private".to_string()),
            profiles: Vec::new(),
            remote_ips: Vec::new(),
            route_id: Some(route_id.clone()),
        },
    )
    .expect("create rule");

    let captured = collect_route_firewall_snapshots(&service, &[route_id]);
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].port, 9091);
    assert_eq!(captured[0].rule_id, rule_id);

    // Removing the rule simulates deleting the route/project
    let remove_out = remove_route_bound_firewall_rules(&service, &[captured[0].route_id.clone()]);
    assert_eq!(remove_out.synced_ports, vec![9091]);
    assert!(service.query_scoped_rule(&rule_id).unwrap().is_none());

    // Restoring missing rules brings back 9091 cleanly; second run skips already-present rules
    let restore_out = restore_missing_route_firewall_rules(&service, &captured);
    assert_eq!(restore_out.synced_ports, vec![9091]);
    assert!(restore_out.warning.is_none());
    assert_eq!(
        service.query_scoped_rule(&rule_id).unwrap().unwrap().port,
        9091
    );

    let noop_restore = restore_missing_route_firewall_rules(&service, &captured);
    assert!(noop_restore.synced_ports.is_empty());
    assert!(noop_restore.warning.is_none());
}
