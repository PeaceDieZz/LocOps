use std::sync::Arc;

use locops_core::application::firewall_service::FirewallService;
use locops_core::application::in_memory::{InMemoryFirewallDiscovery, InMemoryFirewallManager};
use locops_core::domain::firewall::{
    FirewallAction, FirewallOperationKind, FirewallRule, ScopedFirewallRule,
};
use locops_core::domain::helper::{FirewallProfile, RuleDirection, TransportProtocol};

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

fn sample_rule(rule_id: &str, action: FirewallAction) -> ScopedFirewallRule {
    ScopedFirewallRule {
        rule_id: rule_id.to_string(),
        display_name: format!("LocOps test rule for {rule_id}"),
        direction: RuleDirection::Inbound,
        action,
        protocol: TransportProtocol::Tcp,
        port: 8080,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        remote_ips: vec!["127.0.0.1".to_string()],
        enabled: true,
    }
}

#[test]
fn test_firewall_rule_validation() {
    let (service, _, _) = make_test_service();

    // Valid rule passes
    let valid = sample_rule("valid-rule-1", FirewallAction::Allow);
    assert!(service.apply_rule(valid).is_ok());

    // Invalid rule ID: spaces
    let mut bad_id = sample_rule("bad rule id with spaces", FirewallAction::Allow);
    assert!(service.apply_rule(bad_id.clone()).is_err());

    // Invalid rule ID: empty
    bad_id.rule_id = "".to_string();
    assert!(service.apply_rule(bad_id.clone()).is_err());

    // Invalid rule ID: too long (>64)
    bad_id.rule_id = "a".repeat(65);
    assert!(service.apply_rule(bad_id).is_err());

    // Invalid port 0
    let mut bad_port = sample_rule("port-0-rule", FirewallAction::Allow);
    bad_port.port = 0;
    assert!(service.apply_rule(bad_port).is_err());

    // Invalid display name: empty
    let mut bad_name = sample_rule("empty-name-rule", FirewallAction::Allow);
    bad_name.display_name = "   ".to_string();
    assert!(service.apply_rule(bad_name).is_err());

    // Invalid remote IP syntax
    let mut bad_ip = sample_rule("bad-ip-rule", FirewallAction::Allow);
    bad_ip.remote_ips = vec!["999.999.999.999".to_string()];
    assert!(service.apply_rule(bad_ip.clone()).is_err());

    // Invalid CIDR prefix
    bad_ip.remote_ips = vec!["192.168.1.0/200".to_string()];
    assert!(service.apply_rule(bad_ip.clone()).is_err());

    // Non-contiguous dotted netmask rejected
    bad_ip.remote_ips = vec!["192.168.1.0/255.0.255.0".to_string()];
    assert!(service.apply_rule(bad_ip).is_err());

    // Windows Firewall COM dotted netmasks normalize cleanly to IP / CIDR
    let mut com_ip_rule = sample_rule("win-com-mask-rule", FirewallAction::Allow);
    com_ip_rule.remote_ips = vec![
        "164.37.224.139/255.255.255.255".to_string(),
        "192.168.1.0/255.255.255.0".to_string(),
        "26.0.0.0/255.0.0.0".to_string(),
        "fe80::1-fe80::1".to_string(),
    ];
    let saved = service
        .apply_rule(com_ip_rule)
        .expect("normalized mask applies");
    assert_eq!(
        saved.observed_rule.expect("observed").remote_ips,
        vec![
            "164.37.224.139".to_string(),
            "192.168.1.0/24".to_string(),
            "26.0.0.0/8".to_string(),
            "fe80::1".to_string(),
        ]
    );
}

#[test]
fn test_firewall_service_apply_and_query() {
    let (service, _, discovery) = make_test_service();

    let rule = sample_rule("locops-caddy-http", FirewallAction::Allow);
    let outcome = service
        .apply_rule(rule.clone())
        .expect("rule apply must succeed");

    assert_eq!(outcome.operation, FirewallOperationKind::Apply);
    assert_eq!(outcome.rule_id, "locops-caddy-http");
    assert!(outcome.success);
    assert_eq!(outcome.before_rule, None);
    assert_eq!(outcome.target_rule, Some(rule.clone()));
    assert_eq!(outcome.observed_rule, Some(rule.clone()));

    // Query scoped rule
    let queried = service
        .query_scoped_rule("locops-caddy-http")
        .expect("query must succeed");
    assert_eq!(queried, Some(rule));

    // List rules delegates to discovery
    discovery.set_discovered_rules(vec![FirewallRule {
        name: "netsh-rule-1".to_string(),
        enabled: true,
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        protocol: Some(TransportProtocol::Tcp),
        local_ports: Some("80".to_string()),
        application_name: None,
        service_name: None,
    }]);

    let discovered = service.list_rules().expect("discovery must succeed");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].name, "netsh-rule-1");
}

#[test]
fn test_firewall_service_toggle_action_allow_block() {
    let (service, _, _) = make_test_service();

    let rule = sample_rule("locops-caddy-action", FirewallAction::Allow);
    service.apply_rule(rule).expect("apply must succeed");

    // Transition Allow -> Block
    let outcome = service
        .toggle_action("locops-caddy-action", FirewallAction::Block)
        .expect("toggle to block must succeed");
    assert!(outcome.success);
    assert_eq!(
        outcome.before_rule.as_ref().map(|r| r.action),
        Some(FirewallAction::Allow)
    );
    assert_eq!(
        outcome.observed_rule.as_ref().map(|r| r.action),
        Some(FirewallAction::Block)
    );

    let observed = service
        .query_scoped_rule("locops-caddy-action")
        .unwrap()
        .unwrap();
    assert_eq!(observed.action, FirewallAction::Block);

    // Transition Block -> Allow
    let outcome_back = service
        .toggle_action("locops-caddy-action", FirewallAction::Allow)
        .expect("toggle back to allow must succeed");
    assert!(outcome_back.success);
    assert_eq!(
        outcome_back.observed_rule.as_ref().map(|r| r.action),
        Some(FirewallAction::Allow)
    );

    // No-op toggle with identical action succeeds immediately
    let noop = service
        .toggle_action("locops-caddy-action", FirewallAction::Allow)
        .expect("noop toggle must succeed");
    assert!(noop.success);
    assert!(!noop.rollback_attempted);
}

#[test]
fn test_firewall_service_update_remote_ips_transition() {
    let (service, _, _) = make_test_service();

    let mut rule = sample_rule("locops-caddy-scoping", FirewallAction::Allow);
    rule.remote_ips = vec![]; // initially open to any IP
    service.apply_rule(rule).expect("apply must succeed");

    // Scope to specific CIDRs and IPs
    let new_ips = vec![
        "192.168.1.0/24".to_string(),
        "10.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let outcome = service
        .update_remote_ips("locops-caddy-scoping", new_ips.clone())
        .expect("update remote ips must succeed");

    assert!(outcome.success);
    assert_eq!(
        outcome.observed_rule.as_ref().map(|r| &r.remote_ips),
        Some(&new_ips)
    );

    // Invalid IP rejected and existing rule unmodified
    let bad_ips = vec!["not-an-ip".to_string()];
    let err = service
        .update_remote_ips("locops-caddy-scoping", bad_ips)
        .unwrap_err();
    assert!(err.to_string().contains("not-an-ip"));

    let intact = service
        .query_scoped_rule("locops-caddy-scoping")
        .unwrap()
        .unwrap();
    assert_eq!(intact.remote_ips, new_ips);
}

#[test]
fn test_firewall_service_simulated_failure_and_rollback() {
    let (service, manager, _) = make_test_service();

    // Baseline rule
    let baseline = sample_rule("locops-caddy-rb", FirewallAction::Allow);
    service
        .apply_rule(baseline.clone())
        .expect("baseline apply");

    // Simulate failure during update
    manager.set_fail_on_apply(true);

    let mut candidate = baseline.clone();
    candidate.action = FirewallAction::Block;
    candidate.port = 9090;

    let res = service.apply_rule(candidate);
    assert!(res.is_err());

    // Baseline rule remains intact in the manager
    let queried = service
        .query_scoped_rule("locops-caddy-rb")
        .unwrap()
        .unwrap();
    assert_eq!(queried, baseline);

    // Transition audit history records the failure and rollback verification
    let history = service.get_transition_history();
    let last_record = history.last().expect("history must have records");

    assert_eq!(last_record.rule_id, "locops-caddy-rb");
    assert!(!last_record.success);
    assert!(last_record.rollback_attempted);
    assert!(last_record.rollback_succeeded);
    assert_eq!(last_record.before_rule, Some(baseline.clone()));
    assert_eq!(last_record.observed_rule, Some(baseline));
    assert!(last_record.error_message.is_some());
}

#[test]
fn test_firewall_service_remove_rule_and_history() {
    let (service, manager, _) = make_test_service();

    let rule = sample_rule("locops-caddy-del", FirewallAction::Allow);
    service.apply_rule(rule.clone()).expect("apply");

    // Successful removal
    let outcome = service.remove_rule("locops-caddy-del").expect("remove");
    assert!(outcome.success);
    assert_eq!(outcome.operation, FirewallOperationKind::Remove);
    assert_eq!(service.query_scoped_rule("locops-caddy-del").unwrap(), None);

    // Re-apply and simulate failure on remove
    service.apply_rule(rule.clone()).expect("re-apply");
    manager.set_fail_on_remove(true);

    let res = service.remove_rule("locops-caddy-del");
    assert!(res.is_err());

    // Existing rule remains intact
    assert_eq!(
        service.query_scoped_rule("locops-caddy-del").unwrap(),
        Some(rule)
    );

    let history = service.get_transition_history();
    let last = history.last().unwrap();
    assert!(!last.success);
    assert!(last.rollback_attempted);
    assert!(last.rollback_succeeded);
}

#[test]
fn test_firewall_service_cidr_and_whitespace_validation() {
    let (service, _, _) = make_test_service();

    // Leading/trailing whitespace in rule_id must be rejected instead of silently trimmed
    let mut spaced = sample_rule(" caddy-http ", FirewallAction::Allow);
    assert!(
        service.apply_rule(spaced.clone()).is_err(),
        "Untrimmed rule_id with whitespace must fail validation"
    );
    assert!(service.query_scoped_rule(" caddy-http ").is_err());

    // IPv4 CIDR /33 must be rejected
    spaced.rule_id = "ipv4-bad-cidr".to_string();
    spaced.remote_ips = vec!["192.168.1.1/33".to_string()];
    assert!(
        service.apply_rule(spaced.clone()).is_err(),
        "IPv4 /33 prefix must be rejected"
    );

    // IPv4 /32 must succeed
    spaced.rule_id = "ipv4-host-cidr".to_string();
    spaced.remote_ips = vec!["192.168.1.1/32".to_string()];
    assert!(service.apply_rule(spaced.clone()).is_ok());

    // IPv6 /128 must succeed, /129 must be rejected
    spaced.rule_id = "ipv6-host-cidr".to_string();
    spaced.remote_ips = vec!["::1/128".to_string()];
    assert!(service.apply_rule(spaced.clone()).is_ok());

    spaced.rule_id = "ipv6-bad-cidr".to_string();
    spaced.remote_ips = vec!["::1/129".to_string()];
    assert!(
        service.apply_rule(spaced).is_err(),
        "IPv6 /129 prefix must be rejected"
    );
}
