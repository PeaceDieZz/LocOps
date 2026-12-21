use locops_core::domain::docker::{DockerAvailability, DockerPortProtocol, DockerPortReachability};
use locops_core::ports::DockerDiscoveryPort;
use locops_docker::{
    decode_chunked_http_body, parse_cli_ports_field, parse_cli_ps_ndjson,
    parse_engine_api_containers_json, parse_engine_version_json, validate_readonly_engine_path,
    InMemoryDockerDiscoveryAdapter,
};

#[test]
fn test_readonly_engine_path_allowlist_rejects_mutations_and_arbitrary_paths() {
    assert_eq!(
        validate_readonly_engine_path("/version").unwrap(),
        "/version"
    );
    assert_eq!(
        validate_readonly_engine_path("/containers/json?all=0").unwrap(),
        "/containers/json?all=0"
    );

    for disallowed in [
        "/containers/json?all=1",
        "/containers/abc/start",
        "/containers/abc/stop",
        "/containers/abc/exec",
        "/containers/abc/json",
        "/images/create",
        "/exec/123/start",
        "/../version",
        "",
    ] {
        assert!(
            validate_readonly_engine_path(disallowed).is_err(),
            "path '{disallowed}' must be rejected"
        );
    }
}

#[test]
fn test_engine_api_json_filters_non_running_and_masks_unsafe_labels() {
    let payload = r#"[
      {
        "Id": "abcdef1234567890fedcba",
        "Names": ["/api-server"],
        "Image": "ghcr.io/example/api:latest",
        "State": "running",
        "Status": "Up 2 hours",
        "Created": 1700000000,
        "Ports": [
          {"IP": "0.0.0.0", "PrivatePort": 8080, "PublicPort": 8080, "Type": "tcp"},
          {"IP": "::", "PrivatePort": 8080, "PublicPort": 8080, "Type": "tcp"},
          {"IP": "127.0.0.1", "PrivatePort": 9090, "PublicPort": 19090, "Type": "tcp"},
          {"PrivatePort": 9229, "Type": "tcp"}
        ],
        "Labels": {
          "com.docker.compose.project": "locops-stack",
          "com.docker.compose.service": "api",
          "org.opencontainers.image.version": "1.2.3",
          "DATABASE_PASSWORD": "super-secret-value",
          "com.example.secret_token": "tok_999"
        }
      },
      {
        "Id": "999999999999999999",
        "Names": ["/exited-job"],
        "Image": "busybox",
        "State": "exited",
        "Status": "Exited (0)",
        "Ports": [],
        "Labels": {}
      }
    ]"#;

    let parsed = parse_engine_api_containers_json(payload).unwrap();
    assert_eq!(parsed.len(), 1);
    let c = &parsed[0];
    assert_eq!(c.name, "api-server");
    assert_eq!(c.short_id, "abcdef123456");
    assert_eq!(c.compose_project.as_deref(), Some("locops-stack"));
    assert_eq!(c.compose_service.as_deref(), Some("api"));
    assert!(!c.safe_labels.contains_key("DATABASE_PASSWORD"));
    assert!(!c.safe_labels.contains_key("com.example.secret_token"));
    assert_eq!(
        c.safe_labels
            .get("org.opencontainers.image.version")
            .map(String::as_str),
        Some("1.2.3")
    );

    // 0.0.0.0 + :: for 8080->8080 deduplicated into 1 wildcard entry + 127.0.0.1:19090 + 9229 unpublished
    assert_eq!(c.ports.len(), 3);
    assert_eq!(
        c.ports[0].reachability,
        DockerPortReachability::AllInterfacesReachable
    );
    assert_eq!(
        c.ports[0].suggested_host_target.as_deref(),
        Some("127.0.0.1:8080")
    );
    assert_eq!(
        c.ports[1].reachability,
        DockerPortReachability::LoopbackReachable
    );
    assert_eq!(
        c.ports[1].suggested_host_target.as_deref(),
        Some("127.0.0.1:19090")
    );
    assert_eq!(
        c.ports[2].reachability,
        DockerPortReachability::UnpublishedContainerPort
    );
    assert_eq!(c.ports[2].suggested_host_target, None);
}

#[test]
fn test_cli_ps_ndjson_and_ports_parser() {
    let ndjson = concat!(
        r#"{"ID":"1111222233334444","Names":"web-frontend","Image":"node:22-alpine","State":"running","Status":"Up 5 minutes","CreatedAt":"2026-11-26","Ports":"127.0.0.1:3000->3000/tcp, 192.168.1.20:8443->443/udp, 5173/tcp","Labels":"com.docker.compose.project=demo,SECRET_KEY=leaked,com.docker.compose.service=web"}"#,
        "\n",
        r#"{"ID":"deadbeef00001111","Names":"stopped-db","Image":"postgres:16","State":"exited","Status":"Exited (0)","CreatedAt":"2026-11-25","Ports":"","Labels":""}"#
    );

    let parsed = parse_cli_ps_ndjson(ndjson).unwrap();
    assert_eq!(parsed.len(), 1);
    let c = &parsed[0];
    assert_eq!(c.name, "web-frontend");
    assert_eq!(c.short_id, "111122223333");
    assert!(!c.safe_labels.contains_key("SECRET_KEY"));
    assert_eq!(c.compose_project.as_deref(), Some("demo"));
    assert_eq!(c.compose_service.as_deref(), Some("web"));

    assert_eq!(c.ports.len(), 3);
    assert_eq!(c.ports[0].host_port, Some(3000));
    assert_eq!(
        c.ports[0].reachability,
        DockerPortReachability::LoopbackReachable
    );
    assert_eq!(c.ports[1].host_port, Some(8443));
    assert_eq!(c.ports[1].protocol, DockerPortProtocol::Udp);
    assert_eq!(
        c.ports[1].reachability,
        DockerPortReachability::SpecificHostInterface
    );
    assert_eq!(
        c.ports[1].suggested_host_target.as_deref(),
        Some("192.168.1.20:8443")
    );
    assert_eq!(c.ports[2].container_port, 5173);
    assert_eq!(
        c.ports[2].reachability,
        DockerPortReachability::UnpublishedContainerPort
    );
}

#[test]
fn test_cli_ports_parser_handles_ipv6_and_bounded_ranges() {
    let ports = parse_cli_ports_field(
        "[::]:8080->80/tcp, 0.0.0.0:8080->80/tcp, [::]:8080->80/udp, 8090-8092->80-82/sctp, 1-100->1-100/tcp, 1-33->1-33/tcp, 9000-8999->9000-8999/tcp, 0->80/tcp, 5000-5001/tcp",
    );
    // 8080/tcp deduplicated (1) + 8080/udp NOT collapsed with tcp (1) + 3 sctp range entries (3) + 2 unpublished container ports (2) = 7; >32 ranges, inverted & port 0 skipped
    assert_eq!(ports.len(), 7);
    assert!(ports
        .iter()
        .any(|p| p.host_port == Some(8080) && p.protocol == DockerPortProtocol::Tcp));
    assert!(ports
        .iter()
        .any(|p| p.host_port == Some(8080) && p.protocol == DockerPortProtocol::Udp));
    assert_eq!(
        ports
            .iter()
            .filter(|p| p.protocol == DockerPortProtocol::Sctp && p.host_port.is_some())
            .count(),
        3
    );

    // Exact boundary: 32 ports (end - start == 31) allowed
    let exact_32 = parse_cli_ports_field("7000-7031->7000-7031/tcp");
    assert_eq!(exact_32.len(), 32);
}

#[test]
fn test_parsers_edge_cases_labels_state_and_malformed_inputs() {
    assert_eq!(
        parse_engine_version_json(r#"{"Version":"  27.4.0 "}"#).as_deref(),
        Some("27.4.0")
    );
    assert_eq!(parse_engine_version_json(r#"{"Version":"   "}"#), None);
    assert_eq!(parse_engine_version_json("not-json"), None);

    assert!(parse_engine_api_containers_json("not-json").is_err());
    assert!(parse_cli_ps_ndjson("{\"ID\": ").is_err());

    let oversized_label = "a".repeat(257);
    let json = format!(
        r#"[{{
            "Id": "1234567890abcdef",
            "Names": [],
            "Image": "alpine",
            "State": "running",
            "Status": "Up 1m",
            "Ports": [{{"PrivatePort": 0, "PublicPort": 80}}, {{"IP": "127.0.0.1", "PrivatePort": 8080, "PublicPort": 0}}],
            "Labels": {{"org.opencontainers.image.title": "  ", "org.opencontainers.image.description": "{oversized_label}", "org.opencontainers.image.vendor": "LocOps"}}
        }}]"#
    );
    let containers = parse_engine_api_containers_json(&json).unwrap();
    assert_eq!(containers.len(), 1);
    assert_eq!(containers[0].name, "1234567890ab");
    assert!(!containers[0]
        .safe_labels
        .contains_key("org.opencontainers.image.title"));
    assert!(!containers[0]
        .safe_labels
        .contains_key("org.opencontainers.image.description"));
    assert_eq!(
        containers[0]
            .safe_labels
            .get("org.opencontainers.image.vendor")
            .map(String::as_str),
        Some("LocOps")
    );
    assert_eq!(containers[0].ports.len(), 1);
    assert_eq!(
        containers[0].ports[0].reachability,
        DockerPortReachability::UnpublishedContainerPort
    );

    // Empty State with "Up ..." Status fallback
    let ndjson = r#"{"ID":"fedcba987654","Names":"/worker","Image":"busybox","State":"","Status":"Up 2 hours","Ports":""}"#;
    let cli_containers = parse_cli_ps_ndjson(ndjson).unwrap();
    assert_eq!(cli_containers.len(), 1);
    assert_eq!(cli_containers[0].state, "running");
    assert_eq!(cli_containers[0].name, "worker");
}

#[test]
fn test_decode_chunked_http_body_handles_multi_chunk_extensions_and_rejects_truncation() {
    let valid = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    assert_eq!(decode_chunked_http_body(valid).unwrap(), "hello world");

    assert!(decode_chunked_http_body(b"5\r\nhello\r\n").is_err());
    assert!(decode_chunked_http_body(b"5\r\nhelloXX0\r\n\r\n").is_err());
    assert!(decode_chunked_http_body(b"zzzz\r\nhello\r\n0\r\n\r\n").is_err());
    assert!(decode_chunked_http_body(b"5\r\nhi").is_err());
    assert!(decode_chunked_http_body(b"300001\r\nabc\r\n0\r\n\r\n").is_err());
}

#[test]
fn test_in_memory_adapter_reports_availability() {
    let adapter =
        InMemoryDockerDiscoveryAdapter::with_availability(DockerAvailability::DaemonNotRunning);
    let report = adapter.discover_running_containers().unwrap();
    assert_eq!(report.availability, DockerAvailability::DaemonNotRunning);
    assert!(report.containers.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_unix_socket_discovery_chunked_and_version() {
    use locops_core::domain::docker::DockerBackendKind;
    use locops_docker::{query_unix_socket_readonly, NativeDockerDiscoveryAdapter};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("docker.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    assert!(query_unix_socket_readonly(&sock_path, "/containers/abc/start").is_err());

    let server_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut req_buf = [0u8; 512];
                let n = sock.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.starts_with("GET /containers/json?all=0 ") {
                    let body = r#"[{"Id":"abc1234567890","Names":["/unix-svc"],"Image":"nginx:alpine","State":"running","Status":"Up 1m","Ports":[{"IP":"127.0.0.1","PrivatePort":80,"PublicPort":8088,"Type":"tcp"}],"Labels":{}}]"#;
                    let chunk = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{chunk}"
                    );
                    let _ = sock.write_all(resp.as_bytes());
                } else if req.starts_with("GET /version ") {
                    let body = r#"{"Version":"27.3.1"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes());
                }
            }
        }
    });

    let adapter = NativeDockerDiscoveryAdapter::with_socket_path(sock_path.clone());
    let report = adapter.discover_running_containers().unwrap();
    let _ = server_thread.join();

    assert_eq!(report.availability, DockerAvailability::Available);
    assert_eq!(report.backend_kind, DockerBackendKind::UnixSocket);
    assert_eq!(report.engine_version.as_deref(), Some("27.3.1"));
    assert_eq!(report.containers.len(), 1);
    assert_eq!(report.containers[0].name, "unix-svc");
    assert_eq!(report.containers[0].ports[0].host_port, Some(8088));

    // HTTP 403 / malformed HTTP error handling on socket
    let err_sock = dir.path().join("err.sock");
    let err_listener = UnixListener::bind(&err_sock).unwrap();
    let err_thread = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = err_listener.accept() {
            let mut req_buf = [0u8; 256];
            let _ = sock.read(&mut req_buf);
            let _ = sock.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        }
    });
    assert!(query_unix_socket_readonly(&err_sock, "/version").is_err());
    let _ = err_thread.join();
}
