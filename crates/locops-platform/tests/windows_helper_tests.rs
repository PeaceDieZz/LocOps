#![cfg(target_os = "windows")]

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use locops_core::domain::helper::{
    CallerContext, FirewallAction, FirewallProfile, HelperErrorCode, PrivilegedOperation,
    PrivilegedRequest, ServiceAction, TransportProtocol, HELPER_PROTOCOL_VERSION,
};
use locops_core::domain::platform::PlatformKind;
use locops_core::ports::{FirewallDiscoveryPort, PrivilegedHelperPort};
use locops_platform::windows::firewall_manager::{
    com_mask_to_profile, com_mask_to_profiles, com_to_protocol, effective_com_remote_addresses,
    format_remote_addresses, format_rule_description, format_rule_description_with_scope,
    is_access_denied_hresult, parse_remote_addresses, parse_rule_description,
    parse_rule_description_and_scope, profile_to_com_mask, profiles_to_com_mask, protocol_to_com,
};
use locops_platform::windows::{
    WindowsFirewallAdapter, WindowsFirewallManager, WindowsPrivilegedHelperAdapter,
    WindowsServiceManager,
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
fn test_windows_firewall_com_mapping_helpers() {
    assert_eq!(protocol_to_com(TransportProtocol::Tcp), 6);
    assert_eq!(protocol_to_com(TransportProtocol::Udp), 17);
    assert_eq!(com_to_protocol(6), Some(TransportProtocol::Tcp));
    assert_eq!(com_to_protocol(17), Some(TransportProtocol::Udp));
    assert_eq!(com_to_protocol(256), None);

    assert_eq!(profile_to_com_mask(Some(FirewallProfile::Domain)), 1);
    assert_eq!(profile_to_com_mask(Some(FirewallProfile::Private)), 2);
    assert_eq!(profile_to_com_mask(Some(FirewallProfile::Public)), 4);
    assert_eq!(com_mask_to_profile(1), Some(FirewallProfile::Domain));
    assert_eq!(com_mask_to_profile(2), Some(FirewallProfile::Private));
    assert_eq!(com_mask_to_profile(4), Some(FirewallProfile::Public));
    assert_eq!(com_mask_to_profile(0x7fff_ffff), Some(FirewallProfile::Any));
    assert_eq!(com_mask_to_profile(7), Some(FirewallProfile::Any));
    assert_eq!(com_mask_to_profile(99), None);
    assert_eq!(
        com_mask_to_profiles(6),
        vec![FirewallProfile::Private, FirewallProfile::Public]
    );
    assert_eq!(
        com_mask_to_profiles(3),
        vec![FirewallProfile::Domain, FirewallProfile::Private]
    );
    assert_eq!(
        profiles_to_com_mask(&[FirewallProfile::Private, FirewallProfile::Public], None),
        6
    );
    assert_eq!(
        profiles_to_com_mask(
            &[
                FirewallProfile::Domain,
                FirewallProfile::Private,
                FirewallProfile::Public
            ],
            None
        ),
        0x7fff_ffff
    );

    let desc = format_rule_description("My API Port 8080", "LocOps: port-8080-tcp");
    assert_eq!(desc, "My API Port 8080 - Managed by LocOps");
    assert!(!desc.contains('|'));
    assert_eq!(
        parse_rule_description(&desc).as_deref(),
        Some("My API Port 8080")
    );
    let piped_desc = format_rule_description("Web | Dev", "LocOps: port-8081-tcp");
    assert!(!piped_desc.contains('|'));
    assert_eq!(piped_desc, "Web - Dev - Managed by LocOps");
    assert_eq!(
        parse_rule_description(&piped_desc).as_deref(),
        Some("Web - Dev")
    );
    assert_eq!(
        parse_rule_description("Legacy Rule | Managed by LocOps").as_deref(),
        Some("Legacy Rule")
    );
    assert_eq!(parse_rule_description("Managed by LocOps"), None);
    assert!(is_access_denied_hresult(0x8007_0005u32 as i32));
    assert!(!is_access_denied_hresult(0));

    assert_eq!(format_remote_addresses(&[]), "*");
    assert_eq!(
        format_remote_addresses(&["127.0.0.1".to_string(), "192.168.1.0/24".to_string()]),
        "127.0.0.1,192.168.1.0/24"
    );
    assert!(parse_remote_addresses("*").is_empty());
    assert!(parse_remote_addresses("Any").is_empty());
    assert_eq!(
        parse_remote_addresses("127.0.0.1, 10.0.0.0/8"),
        vec!["127.0.0.1".to_string(), "10.0.0.0/8".to_string()]
    );
    assert_eq!(
        parse_remote_addresses(
            "164.37.224.139/255.255.255.255,192.168.1.0/255.255.255.0,fe80::1-fe80::1"
        ),
        vec![
            "164.37.224.139".to_string(),
            "192.168.1.0/24".to_string(),
            "fe80::1".to_string(),
        ]
    );
    assert_eq!(
        WindowsFirewallManager::format_rule_name("caddy-http"),
        "LocOps: caddy-http"
    );

    // Block rules must block the entire port ("*") in COM while preserving IP allowlist in description
    let ips = vec![
        "192.168.1.50/255.255.255.255".to_string(),
        "10.0.0.0/24".to_string(),
    ];
    assert_eq!(
        effective_com_remote_addresses(FirewallAction::Block, &ips),
        "*"
    );
    assert_eq!(
        effective_com_remote_addresses(FirewallAction::Allow, &["192.168.1.50".to_string()]),
        "192.168.1.50"
    );
    let scoped_desc = format_rule_description_with_scope("My API", "LocOps: port-8080-tcp", &ips);
    assert!(!scoped_desc.contains('|'));
    let (parsed_label, parsed_scope) = parse_rule_description_and_scope(&scoped_desc);
    assert_eq!(parsed_label.as_deref(), Some("My API"));
    assert_eq!(
        parsed_scope,
        vec!["192.168.1.50".to_string(), "10.0.0.0/24".to_string()]
    );
}

#[test]
fn test_windows_firewall_com_discovery_smoke() {
    let adapter = WindowsFirewallAdapter::new();
    let rules = adapter
        .list_rules()
        .expect("Windows Firewall COM enumeration must succeed");
    assert!(
        !rules.is_empty(),
        "Expected at least one Windows Firewall rule"
    );
}

#[test]
fn test_service_manager_disallowed_service_rejected() {
    let manager = WindowsServiceManager::new();

    let res = manager.execute_action("unauthorized-service", ServiceAction::Start);
    assert!(res.is_err());
    let err = res.unwrap_err();
    assert_eq!(err.code, HelperErrorCode::DisallowedOperation);

    let res_install = manager.install_service(
        "malicious_svc",
        "Malicious Service",
        &PathBuf::from("C:\\bin\\malicious.exe"),
        &[],
        false,
    );
    assert!(res_install.is_err());
    assert_eq!(
        res_install.unwrap_err().code,
        HelperErrorCode::DisallowedOperation
    );
}

#[test]
fn test_windows_privileged_helper_adapter_health() {
    let adapter = WindowsPrivilegedHelperAdapter::new();
    let health = adapter.check_health().expect("health check failed");

    assert_eq!(health.protocol_version, HELPER_PROTOCOL_VERSION);
    assert_eq!(health.platform, PlatformKind::Windows);
    // is_elevated is a boolean representing current process elevation
    let _ = health.is_elevated;
}

#[test]
fn test_windows_privileged_helper_adapter_version_check() {
    let adapter = WindowsPrivilegedHelperAdapter::new();
    let mut req = make_test_request(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        "any-token",
    );
    req.version = 999;

    let resp = adapter.execute(&req).expect("execute");
    assert!(!resp.success);
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(HelperErrorCode::InvalidVersion)
    );
}

#[test]
fn test_windows_privileged_helper_adapter_token_verification() {
    let adapter =
        WindowsPrivilegedHelperAdapter::new().with_session_token("correct-session-secret");
    let req = make_test_request(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        "wrong-session-secret",
    );

    let resp = adapter.execute(&req).expect("execute");
    assert!(!resp.success);
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(HelperErrorCode::UnauthorizedCaller)
    );

    // Unconfigured adapter fails closed with UnauthorizedCaller
    let unconfigured = WindowsPrivilegedHelperAdapter::new();
    let req_no_tok = make_test_request(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        "some-token",
    );
    let resp_unconf = unconfigured.execute(&req_no_tok).expect("execute");
    assert!(!resp_unconf.success);
    assert_eq!(
        resp_unconf.error.as_ref().map(|e| e.code),
        Some(HelperErrorCode::UnauthorizedCaller)
    );

    // Prefix/substring bypass must also fail on WindowsServiceManager
    assert_eq!(
        WindowsServiceManager::new()
            .execute_action("caddy\" evil", ServiceAction::Start)
            .unwrap_err()
            .code,
        HelperErrorCode::DisallowedOperation
    );
}

#[test]
fn test_windows_privileged_helper_adapter_disallowed_service_rejected() {
    let token = "test-token";
    let adapter = WindowsPrivilegedHelperAdapter::new().with_session_token(token);
    let req = make_test_request(
        PrivilegedOperation::ServiceControl {
            service_name: "nginx".to_string(),
            action: ServiceAction::Start,
        },
        token,
    );

    let resp = adapter.execute(&req).expect("execute");
    assert!(!resp.success);
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(HelperErrorCode::DisallowedOperation)
    );
}

#[test]
fn test_windows_privileged_helper_adapter_invalid_path_rejected() {
    let token = "test-token";
    let adapter = WindowsPrivilegedHelperAdapter::new().with_session_token(token);
    let req = make_test_request(
        PrivilegedOperation::ServiceInstall {
            service_name: "caddy".to_string(),
            display_name: "Caddy Web Server".to_string(),
            binary_path: PathBuf::from("relative\\path\\caddy.exe"),
            arguments: vec![],
            auto_start: true,
        },
        token,
    );

    let resp = adapter.execute(&req).expect("execute");
    assert!(!resp.success);
    assert_eq!(
        resp.error.as_ref().map(|e| e.code),
        Some(HelperErrorCode::InvalidArguments)
    );
}

#[test]
fn test_windows_service_secret_delivery_roundtrip_and_revocation() {
    let temp = tempfile::tempdir().expect("temp dir");
    let token = "test-token-12345";
    let adapter = WindowsPrivilegedHelperAdapter::new()
        .with_session_token(token)
        .with_secret_base_dir(temp.path().to_path_buf());

    let payload = b"windows_secret_data_789";

    // 1. Deliver secret
    let req_deliver = make_test_request(
        PrivilegedOperation::ServiceSecretDeliver {
            service_name: "caddy".to_string(),
            secret_id: "cf_token".to_string(),
            env_var_name: Some("CLOUDFLARE_API_TOKEN".to_string()),
            payload: payload.to_vec(),
        },
        token,
    );

    let resp_deliver = adapter.execute(&req_deliver).expect("execute deliver");
    assert!(
        resp_deliver.success,
        "Delivery failed: {:?}",
        resp_deliver.error
    );

    // 1b. Newline injection in payload mapped to env_var_name must be rejected
    let req_newline = make_test_request(
        PrivilegedOperation::ServiceSecretDeliver {
            service_name: "caddy".to_string(),
            secret_id: "cf_token".to_string(),
            env_var_name: Some("CLOUDFLARE_API_TOKEN".to_string()),
            payload: b"ok\nMALICIOUS=1".to_vec(),
        },
        token,
    );
    let resp_newline = adapter.execute(&req_newline).expect("execute newline");
    assert!(!resp_newline.success);
    assert_eq!(
        resp_newline.error.as_ref().map(|e| e.code),
        Some(HelperErrorCode::InvalidArguments)
    );

    // 2. Query delivered secret
    let req_query = make_test_request(
        PrivilegedOperation::ServiceSecretQuery {
            service_name: "caddy".to_string(),
            secret_id: "cf_token".to_string(),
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
    assert!(env_content.contains("CLOUDFLARE_API_TOKEN=windows_secret_data_789"));

    // 3. Revoke secret
    let req_revoke = make_test_request(
        PrivilegedOperation::ServiceSecretRevoke {
            service_name: "caddy".to_string(),
            secret_id: "cf_token".to_string(),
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

    // 5. Revoking secret must also purge its mapped env var entry from service.env
    let env_after_revoke =
        std::fs::read_to_string(&env_file).expect("read service.env after revoke");
    assert!(
        !env_after_revoke.contains("CLOUDFLARE_API_TOKEN"),
        "revoked secret remained in service.env: {env_after_revoke}"
    );
}
