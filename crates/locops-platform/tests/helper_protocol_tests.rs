use std::io::Cursor;
use std::path::PathBuf;

use locops_core::domain::{
    FirewallAction, FirewallProfile, HelperErrorCode, PrivilegedOperation, PrivilegedRequest,
    PrivilegedResponse, RuleDirection, ServiceAction, TransportProtocol,
};
use locops_platform::helper::{
    decode_frame, encode_frame, generate_session_token, read_request, read_response, write_request,
    write_response, RequestValidator, MAX_FRAME_SIZE,
};

#[test]
fn test_framing_encode_decode_roundtrip() {
    let mut buffer = Vec::new();
    let payload = b"Hello Privileged Helper Wire Protocol";

    encode_frame(&mut buffer, payload).expect("encode frame");
    assert_eq!(buffer.len(), 4 + payload.len());

    let mut cursor = Cursor::new(buffer);
    let decoded = decode_frame(&mut cursor)
        .expect("decode frame")
        .expect("some payload");
    assert_eq!(decoded, payload);

    // After single frame, subsequent decode returns None (clean EOF)
    let eof = decode_frame(&mut cursor).expect("clean eof");
    assert!(eof.is_none());
}

#[test]
fn test_framing_multi_frame_stream() {
    let mut buffer = Vec::new();
    let f1 = b"frame_1";
    let f2 = b"frame_2";
    let f3 = b"frame_3";

    encode_frame(&mut buffer, f1).expect("enc 1");
    encode_frame(&mut buffer, f2).expect("enc 2");
    encode_frame(&mut buffer, f3).expect("enc 3");

    let mut cursor = Cursor::new(buffer);
    assert_eq!(decode_frame(&mut cursor).unwrap().unwrap(), f1);
    assert_eq!(decode_frame(&mut cursor).unwrap().unwrap(), f2);
    assert_eq!(decode_frame(&mut cursor).unwrap().unwrap(), f3);
    assert!(decode_frame(&mut cursor).unwrap().is_none());
}

#[test]
fn test_framing_rejects_oversized_frame() {
    let mut writer = Vec::new();
    let oversized_header = ((MAX_FRAME_SIZE + 1) as u32).to_be_bytes();
    writer.extend_from_slice(&oversized_header);

    let mut cursor = Cursor::new(writer);
    let err = decode_frame(&mut cursor);
    assert!(err.is_err());
    assert_eq!(err.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn test_request_response_wire_streaming() {
    let mut stream = Vec::new();

    let op = PrivilegedOperation::ServiceControl {
        service_name: "caddy".to_string(),
        action: ServiceAction::Restart,
    };
    let req = PrivilegedRequest::new(op, 4321, "session_xyz");
    write_request(&mut stream, &req).expect("write request");

    let resp = PrivilegedResponse::success(req.id, None, None);
    write_response(&mut stream, &resp).expect("write response");

    let mut cursor = Cursor::new(stream);
    let read_req = read_request(&mut cursor).unwrap().unwrap();
    assert_eq!(read_req, req);

    let read_res = read_response(&mut cursor).unwrap().unwrap();
    assert_eq!(read_res, resp);
    assert!(read_response(&mut cursor).unwrap().is_none());
}

#[test]
fn test_validator_accepts_valid_service_control() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    let op = PrivilegedOperation::ServiceControl {
        service_name: "caddy".to_string(),
        action: ServiceAction::Start,
    };
    let req = PrivilegedRequest::new(op, 1000, &token);
    assert!(validator.validate(&req).is_ok());

    // Also accepts locops-caddy
    let op2 = PrivilegedOperation::ServiceControl {
        service_name: "locops-caddy".to_string(),
        action: ServiceAction::Stop,
    };
    let req2 = PrivilegedRequest::new(op2, 1000, &token);
    assert!(validator.validate(&req2).is_ok());
}

#[test]
fn test_validator_rejects_disallowed_services() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    for bad_service in &[
        "nginx",
        "powershell",
        "cmd",
        "systemd-resolved",
        "my-gateway-evil",
        "caddy-evil",
        "locops-unknown",
    ] {
        let op = PrivilegedOperation::ServiceControl {
            service_name: bad_service.to_string(),
            action: ServiceAction::Start,
        };
        let req = PrivilegedRequest::new(op, 1000, &token);
        let err = validator.validate(&req).unwrap_err();
        assert_eq!(err.code, HelperErrorCode::DisallowedOperation);
    }

    // Untrimmed service name with whitespace must be rejected
    let op_ws = PrivilegedOperation::ServiceControl {
        service_name: " caddy ".to_string(),
        action: ServiceAction::Start,
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_ws, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::InvalidArguments
    );
}

#[test]
fn test_validator_enforces_version_and_authorization() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    let op = PrivilegedOperation::ServiceControl {
        service_name: "caddy".to_string(),
        action: ServiceAction::Start,
    };

    // Protocol version mismatch
    let mut req_bad_ver = PrivilegedRequest::new(op.clone(), 1000, &token);
    req_bad_ver.version = 999;
    let err_ver = validator.validate(&req_bad_ver).unwrap_err();
    assert_eq!(err_ver.code, HelperErrorCode::InvalidVersion);

    // PID 0
    let req_pid_zero = PrivilegedRequest::new(op.clone(), 0, &token);
    let err_pid = validator.validate(&req_pid_zero).unwrap_err();
    assert_eq!(err_pid.code, HelperErrorCode::UnauthorizedCaller);

    // Mismatched token
    let req_bad_token = PrivilegedRequest::new(op, 1000, "attacker_spoofed_token");
    let err_tok = validator.validate(&req_bad_token).unwrap_err();
    assert_eq!(err_tok.code, HelperErrorCode::UnauthorizedCaller);
}

#[test]
fn test_validator_service_install_path_and_arg_safety() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    // Relative path rejected
    let op_relative = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy".to_string(),
        binary_path: PathBuf::from("relative/caddy.exe"),
        arguments: vec![],
        auto_start: true,
    };
    let err_rel = validator
        .validate(&PrivilegedRequest::new(op_relative, 1000, &token))
        .unwrap_err();
    assert_eq!(err_rel.code, HelperErrorCode::InvalidArguments);

    // Temp path rejected
    let op_temp = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy".to_string(),
        binary_path: PathBuf::from("C:\\Users\\User\\AppData\\Local\\Temp\\caddy.exe"),
        arguments: vec![],
        auto_start: true,
    };
    let err_temp = validator
        .validate(&PrivilegedRequest::new(op_temp, 1000, &token))
        .unwrap_err();
    assert_eq!(err_temp.code, HelperErrorCode::InvalidArguments);

    // Path traversal rejected
    let op_traversal = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy".to_string(),
        binary_path: PathBuf::from("C:\\tools\\..\\evil.exe"),
        arguments: vec![],
        auto_start: true,
    };
    let err_trav = validator
        .validate(&PrivilegedRequest::new(op_traversal, 1000, &token))
        .unwrap_err();
    assert_eq!(err_trav.code, HelperErrorCode::InvalidArguments);

    // User-owned or unapproved directories rejected
    let op_user_dir = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy".to_string(),
        binary_path: PathBuf::from("C:\\tools\\caddy\\caddy.exe"),
        arguments: vec![],
        auto_start: true,
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_user_dir, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::InvalidArguments
    );

    // Unconfigured RequestValidator fails closed
    let unconfigured = RequestValidator::new();
    let op_ctrl_fail_closed = PrivilegedOperation::ServiceControl {
        service_name: "caddy".to_string(),
        action: ServiceAction::Start,
    };
    assert_eq!(
        unconfigured
            .validate(&PrivilegedRequest::new(op_ctrl_fail_closed, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::UnauthorizedCaller
    );

    // Shell injection characters / backslashes / % specifiers in arguments rejected
    #[cfg(target_os = "windows")]
    let approved_bin = PathBuf::from("C:\\Program Files\\Caddy\\caddy.exe");
    #[cfg(not(target_os = "windows"))]
    let approved_bin = PathBuf::from("/usr/bin/caddy");

    #[cfg(target_os = "windows")]
    let bad_args = ["&& rm -rf C:\\", "%spec%", "arg\x0bctrl", "two words"];
    #[cfg(not(target_os = "windows"))]
    let bad_args = [
        "&& rm -rf /",
        "arg\\cont",
        "%spec%",
        "arg\x0bctrl",
        "two words",
    ];

    for bad_arg in bad_args {
        let op_shell = PrivilegedOperation::ServiceInstall {
            service_name: "caddy".to_string(),
            display_name: "Caddy".to_string(),
            binary_path: approved_bin.clone(),
            arguments: vec!["run".to_string(), bad_arg.to_string()],
            auto_start: true,
        };
        let err_shell = validator
            .validate(&PrivilegedRequest::new(op_shell, 1000, &token))
            .unwrap_err();
        assert_eq!(err_shell.code, HelperErrorCode::InvalidArguments);
    }

    // Valid path and arguments accepted
    #[cfg(target_os = "windows")]
    let valid_path = PathBuf::from("C:\\Program Files\\Caddy\\caddy.exe");
    #[cfg(not(target_os = "windows"))]
    let valid_path = PathBuf::from("/usr/bin/caddy");

    #[cfg(target_os = "windows")]
    let config_arg = "C:\\ProgramData\\LocOps\\Caddyfile".to_string();
    #[cfg(not(target_os = "windows"))]
    let config_arg = "/etc/caddy/Caddyfile".to_string();

    let op_valid = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy Service".to_string(),
        binary_path: valid_path,
        arguments: vec!["run".to_string(), "--config".to_string(), config_arg],
        auto_start: true,
    };
    assert!(validator
        .validate(&PrivilegedRequest::new(op_valid, 1000, &token))
        .is_ok());
}

#[test]
fn test_validator_firewall_rule_safety() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    // Invalid port 0 rejected
    let op_port0 = PrivilegedOperation::FirewallApply {
        rule_id: "locops-fw-1".to_string(),
        display_name: "Test Rule".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 0,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        remote_ips: vec!["127.0.0.1".to_string()],
    };
    let err_port = validator
        .validate(&PrivilegedRequest::new(op_port0, 1000, &token))
        .unwrap_err();
    assert_eq!(err_port.code, HelperErrorCode::InvalidArguments);

    // Invalid rule ID with spaces/special characters rejected
    let op_bad_id = PrivilegedOperation::FirewallRemove {
        rule_id: "rule id with spaces; rm".to_string(),
    };
    let err_id = validator
        .validate(&PrivilegedRequest::new(op_bad_id, 1000, &token))
        .unwrap_err();
    assert_eq!(err_id.code, HelperErrorCode::InvalidArguments);

    // Malformed IP rejected
    let op_bad_ip = PrivilegedOperation::FirewallApply {
        rule_id: "locops-fw-1".to_string(),
        display_name: "Test Rule".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 80,
        profile: None,
        profiles: Vec::new(),
        remote_ips: vec!["999.999.999.999".to_string()],
    };
    let err_ip = validator
        .validate(&PrivilegedRequest::new(op_bad_ip, 1000, &token))
        .unwrap_err();
    assert_eq!(err_ip.code, HelperErrorCode::InvalidArguments);

    // Valid firewall apply accepted
    let op_valid_fw = PrivilegedOperation::FirewallApply {
        rule_id: "locops-http-80".to_string(),
        display_name: "LocOps Inbound HTTP".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 80,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private, FirewallProfile::Public],
        remote_ips: vec![
            "127.0.0.1".to_string(),
            "10.0.0.0/8".to_string(),
            "::1".to_string(),
        ],
    };
    assert!(validator
        .validate(&PrivilegedRequest::new(op_valid_fw, 1000, &token))
        .is_ok());

    // Valid firewall remove accepted
    let op_valid_remove = PrivilegedOperation::FirewallRemove {
        rule_id: "locops-http-80".to_string(),
    };
    assert!(validator
        .validate(&PrivilegedRequest::new(op_valid_remove, 1000, &token))
        .is_ok());
}

#[test]
fn test_validator_service_secret_delivery_safety() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    // Reject disallowed service
    let op_bad_svc = PrivilegedOperation::ServiceSecretDeliver {
        service_name: "nginx".to_string(),
        secret_id: "cf_token".to_string(),
        env_var_name: Some("CLOUDFLARE_TOKEN".to_string()),
        payload: b"secret_data_123".to_vec(),
    };
    let err_svc = validator
        .validate(&PrivilegedRequest::new(op_bad_svc, 1000, &token))
        .unwrap_err();
    assert_eq!(err_svc.code, HelperErrorCode::DisallowedOperation);

    // Reject path traversal secret_id
    let op_traversal = PrivilegedOperation::ServiceSecretDeliver {
        service_name: "caddy".to_string(),
        secret_id: "../escape".to_string(),
        env_var_name: None,
        payload: b"secret_data_123".to_vec(),
    };
    let err_trav = validator
        .validate(&PrivilegedRequest::new(op_traversal, 1000, &token))
        .unwrap_err();
    assert_eq!(err_trav.code, HelperErrorCode::InvalidArguments);

    // Reject oversized payload (> 64 KB)
    let op_oversized = PrivilegedOperation::ServiceSecretDeliver {
        service_name: "caddy".to_string(),
        secret_id: "huge_secret".to_string(),
        env_var_name: None,
        payload: vec![0u8; 65537],
    };
    let err_size = validator
        .validate(&PrivilegedRequest::new(op_oversized, 1000, &token))
        .unwrap_err();
    assert_eq!(err_size.code, HelperErrorCode::InvalidArguments);

    // Reject invalid env var name (lowercase or starting with digit)
    let op_bad_env = PrivilegedOperation::ServiceSecretDeliver {
        service_name: "caddy".to_string(),
        secret_id: "cf_token".to_string(),
        env_var_name: Some("lowercase_token".to_string()),
        payload: b"secret_data_123".to_vec(),
    };
    let err_env = validator
        .validate(&PrivilegedRequest::new(op_bad_env, 1000, &token))
        .unwrap_err();
    assert_eq!(err_env.code, HelperErrorCode::InvalidArguments);

    // Reject newline / NUL injection when mapped into service.env
    let op_env_newline = PrivilegedOperation::ServiceSecretDeliver {
        service_name: "caddy".to_string(),
        secret_id: "cf_token".to_string(),
        env_var_name: Some("CLOUDFLARE_API_TOKEN".to_string()),
        payload: b"ok\nLD_PRELOAD=/tmp/evil.so".to_vec(),
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_env_newline, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::InvalidArguments
    );

    // Accept valid delivery
    let op_valid = PrivilegedOperation::ServiceSecretDeliver {
        service_name: "caddy".to_string(),
        secret_id: "cloudflare_token".to_string(),
        env_var_name: Some("CLOUDFLARE_API_TOKEN".to_string()),
        payload: b"valid_secret_payload_456".to_vec(),
    };
    assert!(validator
        .validate(&PrivilegedRequest::new(op_valid, 1000, &token))
        .is_ok());

    // Accept valid revoke
    let op_revoke = PrivilegedOperation::ServiceSecretRevoke {
        service_name: "caddy".to_string(),
        secret_id: "cloudflare_token".to_string(),
    };
    assert!(validator
        .validate(&PrivilegedRequest::new(op_revoke, 1000, &token))
        .is_ok());

    // Accept valid query
    let op_query = PrivilegedOperation::ServiceSecretQuery {
        service_name: "caddy".to_string(),
        secret_id: "cloudflare_token".to_string(),
    };
    assert!(validator
        .validate(&PrivilegedRequest::new(op_query, 1000, &token))
        .is_ok());
}

#[test]
fn test_validator_rejects_arbitrary_binaries_untrimmed_ids_and_control_chars() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    // Non-caddy executable rejected on both Windows & Linux
    #[cfg(target_os = "windows")]
    let non_caddy = PathBuf::from("C:\\Windows\\System32\\cmd.exe");
    #[cfg(not(target_os = "windows"))]
    let non_caddy = PathBuf::from("/bin/sh");

    let op_bin = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy Service".to_string(),
        binary_path: non_caddy,
        arguments: vec![],
        auto_start: true,
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_bin, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::InvalidArguments
    );

    // Control characters in display_name rejected
    #[cfg(target_os = "windows")]
    let valid_caddy = PathBuf::from("C:\\Program Files\\Caddy\\caddy.exe");
    #[cfg(not(target_os = "windows"))]
    let valid_caddy = PathBuf::from("/usr/bin/caddy");

    let op_ctrl = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy\nEvil".to_string(),
        binary_path: valid_caddy.clone(),
        arguments: vec![],
        auto_start: true,
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_ctrl, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::InvalidArguments
    );

    // Quote injection in arguments rejected
    let op_quote = PrivilegedOperation::ServiceInstall {
        service_name: "caddy".to_string(),
        display_name: "Caddy Service".to_string(),
        binary_path: valid_caddy,
        arguments: vec!["--config".to_string(), "\"/etc/evil\"".to_string()],
        auto_start: true,
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_quote, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::InvalidArguments
    );

    // Untrimmed rule ID rejected
    let op_untrimmed_rule = PrivilegedOperation::FirewallRemove {
        rule_id: " caddy-http ".to_string(),
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_untrimmed_rule, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::InvalidArguments
    );
}

#[test]
fn test_validator_wave1_blocks_arbitrary_caddy_subcommands_port_2019_and_excess_remote_ips() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    #[cfg(target_os = "windows")]
    let valid_caddy = PathBuf::from("C:\\Program Files\\Caddy\\caddy.exe");
    #[cfg(not(target_os = "windows"))]
    let valid_caddy = PathBuf::from("/usr/bin/caddy");

    #[cfg(target_os = "windows")]
    let user_cfg = "C:\\Users\\Alice\\evil.caddyfile".to_string();
    #[cfg(not(target_os = "windows"))]
    let user_cfg = "/home/alice/evil.caddyfile".to_string();

    // Arbitrary Caddy subcommands & --envfile & user-owned --config must fail
    for bad_args in [
        vec![],
        vec!["file-server".to_string()],
        vec!["run".to_string(), "--envfile".to_string(), user_cfg.clone()],
        vec!["run".to_string(), "--config".to_string(), user_cfg],
        vec!["run".to_string(), "--watch".to_string()],
    ] {
        let op = PrivilegedOperation::ServiceInstall {
            service_name: "caddy".to_string(),
            display_name: "Caddy Service".to_string(),
            binary_path: valid_caddy.clone(),
            arguments: bad_args,
            auto_start: false,
        };
        assert_eq!(
            validator
                .validate(&PrivilegedRequest::new(op, 1000, &token))
                .unwrap_err()
                .code,
            HelperErrorCode::InvalidArguments
        );
    }

    // Inbound Allow on Caddy Admin API port 2019 is forbidden
    let op_admin_port = PrivilegedOperation::FirewallApply {
        rule_id: "locops-admin-expose".to_string(),
        display_name: "Expose Admin".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 2019,
        profile: Some(FirewallProfile::Public),
        profiles: vec![FirewallProfile::Public],
        remote_ips: vec![],
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_admin_port, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::DisallowedOperation
    );

    // Excessive remote_ips > 64 is rejected
    let many_ips: Vec<String> = (1..=65).map(|i| format!("10.0.0.{i}")).collect();
    let op_many_ips = PrivilegedOperation::FirewallApply {
        rule_id: "locops-many-ips".to_string(),
        display_name: "Too Many IPs".to_string(),
        direction: RuleDirection::Inbound,
        action: FirewallAction::Allow,
        protocol: TransportProtocol::Tcp,
        port: 8443,
        profile: Some(FirewallProfile::Private),
        profiles: vec![FirewallProfile::Private],
        remote_ips: many_ips,
    };
    assert_eq!(
        validator
            .validate(&PrivilegedRequest::new(op_many_ips, 1000, &token))
            .unwrap_err()
            .code,
        HelperErrorCode::InvalidArguments
    );
}

#[test]
fn test_validator_managed_hosts_allowlist_and_sanitization() {
    let token = generate_session_token();
    let validator = RequestValidator::with_session_token(&token);

    for valid in [
        "app.test",
        "portal.local",
        "db.internal",
        "nas.lan",
        "service.home.arpa",
    ] {
        for op in [
            PrivilegedOperation::HostsEntryUpsert {
                domain: valid.to_string(),
            },
            PrivilegedOperation::HostsEntryRemove {
                domain: valid.to_string(),
            },
        ] {
            assert!(
                validator
                    .validate(&PrivilegedRequest::new(op, 1000, &token))
                    .is_ok(),
                "expected valid local TLD '{valid}' to pass validator"
            );
        }
    }

    for disallowed in ["example.com", "app.localhost", "localhost"] {
        let op = PrivilegedOperation::HostsEntryUpsert {
            domain: disallowed.to_string(),
        };
        assert_eq!(
            validator
                .validate(&PrivilegedRequest::new(op, 1000, &token))
                .unwrap_err()
                .code,
            HelperErrorCode::DisallowedOperation,
            "expected '{disallowed}' to return DisallowedOperation"
        );
    }

    for invalid in [
        "",
        " app.test",
        "app.test\n127.0.0.1 evil.com",
        "app.test # comment",
        "*.app.test",
        "127.0.0.1",
    ] {
        let op = PrivilegedOperation::HostsEntryUpsert {
            domain: invalid.to_string(),
        };
        assert_eq!(
            validator
                .validate(&PrivilegedRequest::new(op, 1000, &token))
                .unwrap_err()
                .code,
            HelperErrorCode::InvalidArguments,
            "expected '{invalid}' to return InvalidArguments"
        );
    }
}
