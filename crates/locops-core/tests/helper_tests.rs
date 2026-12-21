use std::path::PathBuf;

use locops_core::application::InMemoryPrivilegedHelperAdapter;
use locops_core::domain::{
    FirewallAction, FirewallProfile, HelperError, HelperErrorCode, PlatformKind,
    PrivilegedOperation, PrivilegedRequest, PrivilegedResponse, RuleDirection, ServiceAction,
    TransportProtocol, HELPER_PROTOCOL_VERSION,
};
use locops_core::ports::{HelperHealth, PrivilegedHelperPort};
use uuid::Uuid;

#[test]
fn test_privileged_operations_serde_roundtrip() {
    let service_ctrl = PrivilegedOperation::ServiceControl {
        service_name: "caddy".to_string(),
        action: ServiceAction::Restart,
    };
    let json = serde_json::to_string(&service_ctrl).expect("serialize");
    assert!(json.contains("\"type\":\"service_control\""));
    assert!(json.contains("\"restart\""));
    let de: PrivilegedOperation = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(service_ctrl, de);

    let firewall_apply = PrivilegedOperation::FirewallApply {
        rule_id: "locops-http-80".to_string(),
        display_name: "LocOps HTTP Port 80".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 80,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        remote_ips: vec!["127.0.0.1".to_string(), "192.168.1.0/24".to_string()],
    };
    let json_fw = serde_json::to_string(&firewall_apply).expect("serialize");
    assert!(json_fw.contains("\"type\":\"firewall_apply\""));
    assert!(json_fw.contains("\"inbound\""));
    assert!(json_fw.contains("\"tcp\""));
    let de_fw: PrivilegedOperation = serde_json::from_str(&json_fw).expect("deserialize");
    assert_eq!(firewall_apply, de_fw);

    let service_install = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy Web Server".to_string(),
        binary_path: PathBuf::from("C:\\Program Files\\Caddy\\caddy.exe"),
        arguments: vec!["run".to_string(), "--config".to_string()],
        auto_start: true,
    };
    let json_install = serde_json::to_string(&service_install).expect("serialize");
    assert!(json_install.contains("\"type\":\"service_install\""));
    let de_install: PrivilegedOperation = serde_json::from_str(&json_install).expect("deserialize");
    assert_eq!(service_install, de_install);
}

#[test]
fn test_privileged_request_envelope_creation() {
    let op = PrivilegedOperation::FirewallRemove {
        rule_id: "locops-http-80".to_string(),
    };
    let req = PrivilegedRequest::new(op.clone(), 1234, "secret_nonce_token");

    assert_eq!(req.version, HELPER_PROTOCOL_VERSION);
    assert_eq!(req.caller.client_pid, 1234);
    assert_eq!(req.caller.session_token, "secret_nonce_token");
    assert_eq!(req.operation, op);
    assert!(req.timestamp_epoch_s > 0);

    let json = serde_json::to_string(&req).expect("serialize");
    let de: PrivilegedRequest = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(req, de);
}

#[test]
fn test_privileged_response_success_and_failure() {
    let req_id = Uuid::new_v4();

    let success = PrivilegedResponse::success(
        req_id,
        Some(serde_json::json!({ "active": false })),
        Some(serde_json::json!({ "active": true })),
    );
    assert!(success.success);
    assert!(success.error.is_none());
    assert_eq!(success.request_id, req_id);

    let err = HelperError::new(
        HelperErrorCode::DisallowedOperation,
        "Operation denied by policy",
    )
    .with_rollback(true, false);

    let failure = PrivilegedResponse::failure(req_id, err.clone());
    assert!(!failure.success);
    assert_eq!(failure.error, Some(err));
    assert!(failure.before_state.is_none());

    let json_fail = serde_json::to_string(&failure).expect("serialize");
    assert!(json_fail.contains("DISALLOWED_OPERATION"));
    assert!(json_fail.contains("\"rollback_attempted\":true"));
}

#[test]
fn test_in_memory_privileged_helper_adapter() {
    let adapter = InMemoryPrivilegedHelperAdapter::new();

    // Check default health
    let health = adapter.check_health().expect("health");
    assert_eq!(health.protocol_version, HELPER_PROTOCOL_VERSION);
    assert!(health.is_elevated);

    // Custom health
    adapter.set_health(HelperHealth {
        protocol_version: HELPER_PROTOCOL_VERSION,
        is_elevated: false,
        platform: PlatformKind::Linux,
    });
    let health_linux = adapter.check_health().expect("health");
    assert_eq!(health_linux.platform, PlatformKind::Linux);
    assert!(!health_linux.is_elevated);

    // Test execute records requests
    let op = PrivilegedOperation::ServiceControl {
        service_name: "caddy".to_string(),
        action: ServiceAction::Start,
    };
    let req = PrivilegedRequest::new(op.clone(), 9999, "test_token");
    let res = adapter.execute(&req).expect("execute");
    assert!(res.success);
    assert_eq!(res.request_id, req.id);

    let recorded = adapter.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].id, req.id);

    // Test default failure
    adapter.set_default_success(false);
    let req2 = PrivilegedRequest::new(op, 9999, "test_token");
    let res2 = adapter.execute(&req2).expect("execute failure");
    assert!(!res2.success);
    assert!(res2.error.is_some());
    assert_eq!(res2.error.unwrap().code, HelperErrorCode::ExecutionFailed);

    // Test queued specific response
    let req3_id = Uuid::new_v4();
    let queued = PrivilegedResponse::success(req3_id, None, None);
    adapter.queue_response(req3_id, queued.clone());

    let req3 = PrivilegedRequest {
        id: req3_id,
        version: HELPER_PROTOCOL_VERSION,
        timestamp_epoch_s: 100,
        caller: req.caller.clone(),
        operation: PrivilegedOperation::FirewallRemove {
            rule_id: "r1".to_string(),
        },
    };
    let res3 = adapter.execute(&req3).expect("execute queued");
    assert!(res3.success);
    assert_eq!(res3.request_id, req3_id);
}
