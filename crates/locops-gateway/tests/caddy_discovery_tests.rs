//! Integration tests for Caddy discovery service and SSRF-safe Admin API probing.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::thread;

use locops_core::domain::AdminApiStatus;
use locops_gateway::caddy::admin_client::{CaddyAdminClientPort, LoopbackCaddyAdminClient};
use locops_gateway::caddy::discovery::CaddyDiscoveryService;
use locops_gateway::caddy::provider::CaddyGatewayProvider;
use locops_gateway::contract_tests::run_gateway_provider_contract_tests;

#[test]
fn test_host_discovery_runs_without_panic() {
    let service = CaddyDiscoveryService::new();
    let result = service.discover(None, None);

    // Host discovery should return well-formed diagnostic output
    assert_eq!(result.provider_info.name, "Caddy");
    assert!(!result.candidate_paths.is_empty());
    assert!(!result.diagnostics.is_empty());

    // Status should accurately mirror is_installed
    assert_eq!(result.status.is_installed, result.is_installed);
}

#[test]
fn test_discovery_with_explicit_invalid_path() {
    let service = CaddyDiscoveryService::new();
    let invalid_path = PathBuf::from("Z:\\non_existent_locops_caddy_bin.exe");
    let result = service.discover(Some(&invalid_path), None);

    assert!(!result.is_installed);
    assert!(result.candidate_paths.contains(&invalid_path));
    assert!(result
        .diagnostics
        .iter()
        .any(|d| d.contains("does not exist or is not a file")));
}

#[test]
fn test_admin_client_probes_live_loopback_mock_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test port");
    let port = listener.local_addr().expect("local addr").port();

    let server_handle = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);

            let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"apps\":{\"http\":{}}}";
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            drop(stream);
        }
    });

    let client = LoopbackCaddyAdminClient::new();
    let endpoint = format!("http://127.0.0.1:{port}");

    let status = client.probe_admin_api(&endpoint, 2000);
    assert_eq!(
        status,
        AdminApiStatus::Reachable {
            endpoint: endpoint.clone()
        }
    );

    let config = client
        .get_active_config_json(&endpoint, 2000)
        .expect("get config")
        .expect("some config");
    assert!(config.contains("\"apps\""));

    server_handle.join().expect("join server thread");
}

#[test]
fn test_admin_client_handles_mock_500_server_error() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test port");
    let port = listener.local_addr().expect("local addr").port();

    let server_handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept connection");
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);

        let response =
            "HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\nserver fault";
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        drop(stream);
    });

    let client = LoopbackCaddyAdminClient::new();
    let endpoint = format!("http://127.0.0.1:{port}");

    let status = client.probe_admin_api(&endpoint, 2000);
    match status {
        AdminApiStatus::Unreachable { reason, .. } => {
            assert!(reason.contains("500"), "unexpected reason: {reason}");
        }
        _ => panic!("expected unreachable status on 500"),
    }

    server_handle.join().expect("join server thread");
}

#[test]
fn test_admin_client_strictly_rejects_ssrf() {
    let client = LoopbackCaddyAdminClient::new();

    let bad_endpoints = [
        "http://192.168.1.1:2019",
        "http://10.0.0.1:2019",
        "http://172.16.0.1:2019",
        "http://example.com:2019",
        "http://caddy.internal.corp:2019",
    ];

    for ep in &bad_endpoints {
        let status = client.probe_admin_api(ep, 500);
        match status {
            AdminApiStatus::Unreachable { reason, .. } => {
                assert!(
                    reason.contains("SSRF defense") || reason.contains("not a local loopback"),
                    "endpoint {ep} was not rejected for SSRF: {reason}"
                );
            }
            _ => panic!("expected SSRF rejection for {ep}"),
        }
    }
}

#[test]
fn test_caddy_provider_contract_suite_integration() {
    let provider = CaddyGatewayProvider::simulated();
    run_gateway_provider_contract_tests(&provider);
}
