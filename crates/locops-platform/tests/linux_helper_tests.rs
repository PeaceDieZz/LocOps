#![cfg(target_os = "linux")]

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use locops_core::domain::helper::{
    CallerContext, FirewallAction, HelperErrorCode, PrivilegedOperation, PrivilegedRequest,
    RuleDirection, ServiceAction, TransportProtocol, HELPER_PROTOCOL_VERSION,
};
use locops_core::domain::platform::PlatformKind;
use locops_core::ports::PrivilegedHelperPort;
use locops_platform::linux::{
    LinuxFirewallManager, LinuxPrivilegedHelperAdapter, LinuxServiceManager,
};
use uuid::Uuid;

fn make_test_request(op: PrivilegedOperation, token: &str) -> PrivilegedRequest {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock failed")
        .as_secs();

    PrivilegedRequest {
        id: Uuid::new_v4(),
        version: HELPER_PROTOCOL_VERSION,
        timestamp_epoch_s: now,
        caller: CallerContext {
            client_pid: std::process::id(),
            session_token: token.to_string(),
        },
        operation: op,
    }
}

#[test]
fn test_linux_privileged_helper_adapter_version_check() {
    let adapter = LinuxPrivilegedHelperAdapter::new();
    let mut req = make_test_request(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        "any-token",
    );
    req.version = 999;

    let res = adapter.execute(&req).expect("execution should not error");
    assert!(!res.success);
    let err = res.error.expect("expected error payload");
    assert_eq!(err.code, HelperErrorCode::InvalidVersion);
}

#[test]
fn test_linux_privileged_helper_adapter_token_verification() {
    let adapter = LinuxPrivilegedHelperAdapter::new().with_session_token("expected-token-12345");

    let req_bad = make_test_request(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        "wrong-token",
    );

    let res = adapter
        .execute(&req_bad)
        .expect("execution should not error");
    assert!(!res.success);
    let err = res.error.expect("expected error");
    assert_eq!(err.code, HelperErrorCode::UnauthorizedCaller);

    // Unconfigured adapter fails closed
    let unconfigured = LinuxPrivilegedHelperAdapter::new();
    let res_unconf = unconfigured.execute(&req_bad).expect("execute");
    assert!(!res_unconf.success);
    assert_eq!(
        res_unconf.error.as_ref().map(|e| e.code),
        Some(HelperErrorCode::UnauthorizedCaller)
    );
}

#[test]
fn test_linux_privileged_helper_adapter_disallowed_service_rejected() {
    let token = "test-token";
    let adapter = LinuxPrivilegedHelperAdapter::new().with_session_token(token);

    let req = make_test_request(
        PrivilegedOperation::ServiceControl {
            service_name: "nginx".to_string(),
            action: ServiceAction::Start,
        },
        token,
    );

    let res = adapter.execute(&req).expect("execution should not error");
    assert!(!res.success);
    let err = res.error.expect("expected error payload");
    assert_eq!(err.code, HelperErrorCode::DisallowedOperation);
}

#[test]
fn test_linux_privileged_helper_adapter_health() {
    let adapter = LinuxPrivilegedHelperAdapter::new();
    let health = adapter.check_health().expect("health check failed");

    assert_eq!(health.protocol_version, HELPER_PROTOCOL_VERSION);
    assert_eq!(health.platform, PlatformKind::Linux);
    // Unprivileged test runner in CI/dev will have is_elevated = false (euid != 0)
    // Root execution (if run under sudo) will have is_elevated = true
}

#[test]
fn test_linux_service_manager_unit_generation() {
    let unit = LinuxServiceManager::generate_unit_file(
        "Caddy Web Server\nExecStart=/bin/sh",
        Path::new("/usr/bin/caddy"),
        &[
            "run".to_string(),
            "--config".to_string(),
            "/etc/caddy/Caddyfile".to_string(),
        ],
    );

    assert!(unit.contains("Description=Caddy Web ServerExecStart=/bin/sh (managed by LocOps)"));
    assert!(unit.contains("DynamicUser=yes"));
    assert!(unit.contains("NoNewPrivileges=true"));
    assert!(
        unit.contains("ExecStart=\"/usr/bin/caddy\" \"run\" \"--config\" \"/etc/caddy/Caddyfile\"")
    );
    assert!(unit.contains("ExecReload=\"/usr/bin/caddy\" \"reload\""));
    assert!(unit.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE"));
    assert!(unit.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE"));
    assert!(unit.contains("WantedBy=multi-user.target"));
}

#[test]
fn test_linux_service_manager_disallowed_service_rejected() {
    let mgr = LinuxServiceManager::new();
    let err = mgr
        .query_service("systemd-resolved")
        .expect_err("should reject unallowed service");
    assert_eq!(err.code, HelperErrorCode::DisallowedOperation);

    let err2 = mgr
        .execute_action("sshd", ServiceAction::Restart)
        .expect_err("should reject sshd");
    assert_eq!(err2.code, HelperErrorCode::DisallowedOperation);
}

#[test]
fn test_linux_firewall_arg_builder_add_rule() {
    let args = LinuxFirewallManager::build_add_rule_args(
        "locops-caddy-https",
        RuleDirection::Inbound,
        FirewallAction::Allow,
        TransportProtocol::Tcp,
        443,
        &["192.168.1.50".to_string()],
    );

    assert_eq!(args[0], "-I");
    assert_eq!(args[1], "INPUT");
    assert_eq!(args[2], "-p");
    assert_eq!(args[3], "tcp");
    assert_eq!(args[4], "--dport");
    assert_eq!(args[5], "443");
    assert_eq!(args[6], "-s");
    assert_eq!(args[7], "192.168.1.50");
    assert_eq!(args[8], "-m");
    assert_eq!(args[9], "comment");
    assert_eq!(args[10], "--comment");
    assert_eq!(args[11], "LocOps: locops-caddy-https");
    assert_eq!(args[12], "-j");
    assert_eq!(args[13], "ACCEPT");

    let block_args = LinuxFirewallManager::build_add_rule_args(
        "locops-caddy-https",
        RuleDirection::Inbound,
        FirewallAction::Block,
        TransportProtocol::Tcp,
        443,
        &[],
    );
    assert_eq!(
        block_args,
        vec![
            "-I",
            "INPUT",
            "-p",
            "tcp",
            "--dport",
            "443",
            "-m",
            "comment",
            "--comment",
            "LocOps: locops-caddy-https",
            "-j",
            "DROP",
        ]
    );
}

#[test]
fn test_linux_firewall_arg_builder_outbound() {
    let args = LinuxFirewallManager::build_add_rule_args(
        "locops-outbound-dns",
        RuleDirection::Outbound,
        FirewallAction::Allow,
        TransportProtocol::Udp,
        53,
        &[],
    );

    assert_eq!(args[0], "-I");
    assert_eq!(args[1], "OUTPUT");
    assert_eq!(args[2], "-p");
    assert_eq!(args[3], "udp");
    assert_eq!(args[4], "--dport");
    assert_eq!(args[5], "53");
    assert_eq!(args[6], "-m");
    assert_eq!(args[7], "comment");
    assert_eq!(args[8], "--comment");
    assert_eq!(args[9], "LocOps: locops-outbound-dns");
    assert_eq!(args[10], "-j");
    assert_eq!(args[11], "ACCEPT");
}

#[test]
fn test_linux_service_secret_delivery_roundtrip_and_revocation() {
    let temp = tempfile::tempdir().expect("temp dir");
    let token = "test-token-12345";
    let adapter = LinuxPrivilegedHelperAdapter::new()
        .with_session_token(token)
        .with_secret_base_dir(temp.path().to_path_buf());

    let payload = b"linux_secret_data_789";

    // 1. Deliver secret
    let req_deliver = make_test_request(
        PrivilegedOperation::ServiceSecretDeliver {
            service_name: "caddy".to_string(),
            secret_id: "duckdns_token".to_string(),
            env_var_name: Some("DUCKDNS_API_TOKEN".to_string()),
            payload: payload.to_vec(),
        },
        token,
    );

    let resp_deliver = adapter.execute(&req_deliver).expect("execute deliver");
    assert!(resp_deliver.success);

    // 2. Query delivered secret
    let req_query = make_test_request(
        PrivilegedOperation::ServiceSecretQuery {
            service_name: "caddy".to_string(),
            secret_id: "duckdns_token".to_string(),
        },
        token,
    );

    let resp_query = adapter.execute(&req_query).expect("execute query");
    assert!(resp_query.success);
    let after_val = resp_query.after_state.expect("after_state");
    assert_eq!(after_val["exists"], true);
    assert!(after_val["payload_sha256"].is_string());

    // Verify service.env exists
    let env_file = temp.path().join("caddy").join("service.env");
    assert!(env_file.exists());
    let env_content = std::fs::read_to_string(&env_file).expect("read service.env");
    assert!(env_content.contains("DUCKDNS_API_TOKEN=linux_secret_data_789"));

    // 3. Revoke secret
    let req_revoke = make_test_request(
        PrivilegedOperation::ServiceSecretRevoke {
            service_name: "caddy".to_string(),
            secret_id: "duckdns_token".to_string(),
        },
        token,
    );

    let resp_revoke = adapter.execute(&req_revoke).expect("execute revoke");
    assert!(resp_revoke.success);

    // 4. Query again — should report exists: false
    let resp_query_after = adapter
        .execute(&req_query)
        .expect("execute query after revoke");
    assert_eq!(resp_query_after.after_state.unwrap()["exists"], false);
}

#[test]
fn test_linux_firewall_adapter_parsing() {
    let output = "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 80 -m comment --comment \"LocOps: test-http\" -j ACCEPT\n";
    let rules = locops_platform::linux::parse_iptables_output(output);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "LocOps: test-http");
    assert_eq!(rules[0].direction, RuleDirection::Inbound);
    assert_eq!(
        rules[0].action,
        locops_core::domain::firewall::FirewallAction::Allow
    );
}
