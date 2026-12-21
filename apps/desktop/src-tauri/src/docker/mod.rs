//! Narrow read-only Docker container discovery, published port probing, and quick-route suggestion IPC commands (LOC-0061, LOC-0062).

use std::net::IpAddr;

use locops_core::domain::app_error::AppError;
use locops_core::domain::docker::{
    build_docker_quick_route_suggestion, classify_docker_port_binding, DockerDiscoveryReport,
    DockerPortBinding, DockerQuickRouteReasonCode, DockerQuickRouteSuggestion,
};
use locops_core::domain::models::BackendProbeResult;
use locops_core::ports::{DockerDiscoveryPort, RouteRepositoryPort};
use locops_platform::{probe_upstream_target, DEFAULT_BACKEND_PROBE_TIMEOUT_MS};
use locops_storage::SqliteStorage;
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

/// Request payload for `docker_suggest_quick_route` (LOC-0062).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerQuickRouteRequest {
    pub container_name: String,
    pub compose_service: Option<String>,
    pub short_id: String,
    pub binding: DockerPortBinding,
    #[serde(default = "default_true")]
    pub probe_reachability: bool,
}

fn normalize_route_match_host(host: &str) -> String {
    let trimmed = host.trim();
    let clean = if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if clean.is_empty() || clean.eq_ignore_ascii_case("localhost") {
        return "127.0.0.1".to_string();
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        let canonical = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        if canonical.is_unspecified() {
            return "127.0.0.1".to_string();
        }
        return canonical.to_string();
    }
    clean.to_ascii_lowercase()
}

/// Validates that a host passed to `docker_probe_published_port` is strictly `"localhost"`
/// or a valid loopback / private-interface IP literal (blocking DNS hostnames, IPv4-mapped bypasses,
/// link-local metadata `169.254/16`, unspecified `0.0.0.0`/`::`, multicast, broadcast, and public IPs).
pub fn validate_docker_probe_target(host: &str, port: u16) -> Result<String, AppError> {
    if port == 0 {
        return Err(AppError::validation(
            "Published port number must be between 1 and 65535",
        ));
    }

    let trimmed = host.trim();
    let clean = if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if clean.is_empty() || clean.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::validation(
            "Published port host contains invalid characters",
        ));
    }

    if clean.eq_ignore_ascii_case("localhost") {
        return Ok("127.0.0.1".to_string());
    }

    let ip: IpAddr = clean.parse().map_err(|_| {
        AppError::validation(format!(
            "Published port host must be an IP literal or 'localhost', got '{host}'"
        ))
    })?;

    let canonical_ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };

    let is_permitted_local_ip = match canonical_ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && (v4.is_loopback() || v4.is_private())
        }
        IpAddr::V6(v6) => {
            let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            let is_ula = (v6.segments()[0] & 0xfe00) == 0xfc00;
            !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_link_local
                && (v6.is_loopback() || is_ula)
        }
    };

    if !is_permitted_local_ip {
        return Err(AppError::validation(format!(
            "Target IP '{ip}' is not permitted for published port reachability probe"
        )));
    }

    Ok(canonical_ip.to_string())
}

/// Pure handler delegating strictly to a read-only `DockerDiscoveryPort`.
pub fn handle_docker_discover_containers<D: DockerDiscoveryPort>(
    adapter: &D,
) -> Result<DockerDiscoveryReport, AppError> {
    adapter.discover_running_containers()
}

/// Pure handler validating the published host binding and probing TCP reachability.
pub fn handle_docker_probe_published_port(
    host: &str,
    port: u16,
) -> Result<BackendProbeResult, AppError> {
    let validated_host = validate_docker_probe_target(host, port)?;
    Ok(probe_upstream_target(
        &validated_host,
        port,
        DEFAULT_BACKEND_PROBE_TIMEOUT_MS,
    ))
}

/// Pure handler computing a safe collision-free Gateway quick-route suggestion from a Docker port binding.
pub fn handle_docker_suggest_quick_route(
    storage: &SqliteStorage,
    req: DockerQuickRouteRequest,
) -> Result<DockerQuickRouteSuggestion, AppError> {
    let existing_routes = storage.route_repository().list_all_routes()?;
    let existing_domains: Vec<String> = existing_routes
        .iter()
        .map(|r| r.domain.as_str().to_string())
        .collect();

    // Never trust caller-supplied reachability or suggested_host_target from WebView IPC:
    // re-derive normalized classification directly from host_ip, host_port, container_port, and protocol.
    let mut canonical_binding = classify_docker_port_binding(
        req.binding.container_port,
        req.binding.protocol,
        req.binding.host_ip.as_deref(),
        req.binding.host_port,
    );
    if canonical_binding.reachability
        == locops_core::domain::docker::DockerPortReachability::SpecificHostInterface
    {
        if let Some(ip) = canonical_binding
            .host_ip
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            canonical_binding.is_local_host_ip = locops_docker::is_ip_assigned_to_local_host(ip);
        }
    }

    let mut suggestion = build_docker_quick_route_suggestion(
        &req.container_name,
        req.compose_service.as_deref(),
        &req.short_id,
        &canonical_binding,
        &existing_domains,
    );

    if suggestion.eligible {
        let (Some(raw_host), Some(port)) =
            (suggestion.suggested_host.clone(), suggestion.suggested_port)
        else {
            suggestion.eligible = false;
            suggestion.reason_code = DockerQuickRouteReasonCode::IneligibleInvalidTarget;
            return Ok(suggestion);
        };

        let Ok(validated_host) = validate_docker_probe_target(&raw_host, port) else {
            suggestion.eligible = false;
            suggestion.reason_code = DockerQuickRouteReasonCode::IneligibleInvalidTarget;
            suggestion.suggested_domain = None;
            suggestion.suggested_host = None;
            suggestion.suggested_port = None;
            suggestion.caution_code = None;
            return Ok(suggestion);
        };

        suggestion.suggested_host = Some(validated_host.clone());
        let match_host = normalize_route_match_host(&validated_host);
        if let Some(existing) = existing_routes.iter().find(|r| {
            r.target.port() == port && normalize_route_match_host(r.target.host()) == match_host
        }) {
            suggestion.existing_route_id = Some(existing.id.to_string());
            suggestion.existing_route_domain = Some(existing.domain.to_string());
        }

        if req.probe_reachability {
            suggestion.probe_result = Some(probe_upstream_target(
                &validated_host,
                port,
                DEFAULT_BACKEND_PROBE_TIMEOUT_MS,
            ));
        }
    }

    Ok(suggestion)
}

#[cfg(not(test))]
#[tauri::command]
pub async fn docker_discover_containers(
    adapter: tauri::State<'_, locops_docker::NativeDockerDiscoveryAdapter>,
) -> Result<DockerDiscoveryReport, AppError> {
    let adapter_clone = adapter.inner().clone();
    tauri::async_runtime::spawn_blocking(move || handle_docker_discover_containers(&adapter_clone))
        .await
        .map_err(|e| AppError::internal(format!("Docker discovery task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn docker_probe_published_port(
    host: String,
    port: u16,
) -> Result<BackendProbeResult, AppError> {
    tauri::async_runtime::spawn_blocking(move || handle_docker_probe_published_port(&host, port))
        .await
        .map_err(|e| AppError::internal(format!("Docker port probe task failed: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn docker_suggest_quick_route(
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    request: DockerQuickRouteRequest,
) -> Result<DockerQuickRouteSuggestion, AppError> {
    let db = storage.require_ready()?;
    tauri::async_runtime::spawn_blocking(move || handle_docker_suggest_quick_route(&db, request))
        .await
        .map_err(|e| AppError::internal(format!("Docker quick route task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::domain::docker::{
        classify_docker_port_binding, DockerAvailability, DockerContainerSummary,
        DockerPortProtocol,
    };
    use locops_docker::InMemoryDockerDiscoveryAdapter;
    use std::collections::BTreeMap;
    use std::net::TcpListener;

    #[test]
    fn test_handle_docker_discover_containers_delegates_cleanly() {
        let container = DockerContainerSummary {
            id: "abc123def456".to_string(),
            short_id: "abc123def456".to_string(),
            name: "sample-api".to_string(),
            image: "nginx:alpine".to_string(),
            state: "running".to_string(),
            status: "Up 10m".to_string(),
            created_at: None,
            compose_project: Some("stack".to_string()),
            compose_service: Some("api".to_string()),
            safe_labels: BTreeMap::new(),
            ports: vec![classify_docker_port_binding(
                80,
                DockerPortProtocol::Tcp,
                Some("127.0.0.1"),
                Some(8080),
            )],
        };
        let adapter = InMemoryDockerDiscoveryAdapter::with_containers(vec![container]);
        let report = handle_docker_discover_containers(&adapter).unwrap();
        assert_eq!(report.availability, DockerAvailability::Available);
        assert_eq!(report.containers.len(), 1);
        assert_eq!(report.containers[0].name, "sample-api");
    }

    #[test]
    fn test_validate_and_probe_published_port() {
        assert_eq!(
            validate_docker_probe_target("127.0.0.1", 8080).unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            validate_docker_probe_target("localhost", 3000).unwrap(),
            "127.0.0.1"
        );
        assert_eq!(validate_docker_probe_target("[::1]", 8080).unwrap(), "::1");
        assert_eq!(
            validate_docker_probe_target("::ffff:127.0.0.1", 8080).unwrap(),
            "127.0.0.1"
        );
        assert_eq!(
            validate_docker_probe_target("192.168.1.25", 9000).unwrap(),
            "192.168.1.25"
        );
        assert_eq!(
            validate_docker_probe_target("fd00::10", 9000).unwrap(),
            "fd00::10"
        );

        for invalid in [
            "",
            "127.0.0.1:8080",
            "[127.0.0.1",
            "127.0.0.1]",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "::",
            "[::]",
            "::ffff:0.0.0.0",
            "224.0.0.1",
            "ff02::1",
            "::ffff:224.0.0.1",
            "255.255.255.255",
            "8.8.8.8",
            "evil.example.com",
            "fe80::1",
        ] {
            assert!(
                validate_docker_probe_target(invalid, 80).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
        assert!(validate_docker_probe_target("127.0.0.1", 0).is_err());

        // IPv4 live open listener + closed port reachability
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let res = handle_docker_probe_published_port("127.0.0.1", port).unwrap();
        assert!(res.is_reachable);
        drop(listener);
        let closed = handle_docker_probe_published_port("127.0.0.1", port).unwrap();
        assert!(!closed.is_reachable);

        // IPv6 loopback live listener if IPv6 loopback is enabled on host
        if let Ok(v6_listener) = TcpListener::bind("[::1]:0") {
            let v6_port = v6_listener.local_addr().unwrap().port();
            let v6_res = handle_docker_probe_published_port("[::1]", v6_port).unwrap();
            assert!(v6_res.is_reachable);
        }
    }

    #[test]
    fn test_handle_docker_suggest_quick_route_collisions_fail_closed_and_live_probe() {
        use locops_core::domain::models::{DomainName, Project, Route, TlsMode, UpstreamTarget};
        use locops_core::ports::ProjectRepositoryPort;

        let storage = SqliteStorage::open_in_memory().unwrap();
        let project = Project::new("demo", None, 1_700_000_000).unwrap();
        storage.project_repository().save_project(&project).unwrap();

        let existing = Route::new(
            project.id,
            DomainName::parse("api.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
            TlsMode::InternalCa,
            1_700_000_000,
        );
        storage.route_repository().save_route(&existing).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = listener.local_addr().unwrap().port();

        // Collision on domain + matching existing route on wildcard 8080
        let binding_existing =
            classify_docker_port_binding(80, DockerPortProtocol::Tcp, Some("0.0.0.0"), Some(8080));
        let suggestion_existing = handle_docker_suggest_quick_route(
            &storage,
            DockerQuickRouteRequest {
                container_name: "demo-api-1".to_string(),
                compose_service: Some("api".to_string()),
                short_id: "112233445566".to_string(),
                binding: binding_existing,
                probe_reachability: false,
            },
        )
        .unwrap();
        assert!(suggestion_existing.eligible);
        assert_eq!(
            suggestion_existing.suggested_domain.as_deref(),
            Some("api-2.localhost")
        );
        assert_eq!(
            suggestion_existing.existing_route_id.as_deref(),
            Some(existing.id.to_string().as_str())
        );
        assert_eq!(
            suggestion_existing.existing_route_domain.as_deref(),
            Some("api.localhost")
        );
        assert!(suggestion_existing.probe_result.is_none());

        // IPv6 [::1] existing route matching (and non-collision with 127.0.0.1)
        let v6_route = Route::new(
            project.id,
            DomainName::parse("v6.localhost").unwrap(),
            UpstreamTarget::new("[::1]", 8081).unwrap(),
            TlsMode::InternalCa,
            1_700_000_000,
        );
        storage.route_repository().save_route(&v6_route).unwrap();

        let binding_v6_match =
            classify_docker_port_binding(80, DockerPortProtocol::Tcp, Some("[::1]"), Some(8081));
        let s_v6 = handle_docker_suggest_quick_route(
            &storage,
            DockerQuickRouteRequest {
                container_name: "v6".to_string(),
                compose_service: None,
                short_id: "666666".to_string(),
                binding: binding_v6_match,
                probe_reachability: false,
            },
        )
        .unwrap();
        assert_eq!(
            s_v6.existing_route_id.as_deref(),
            Some(v6_route.id.to_string().as_str())
        );
        assert_eq!(
            UpstreamTarget::new(
                s_v6.suggested_host.as_deref().unwrap(),
                s_v6.suggested_port.unwrap(),
            )
            .unwrap()
            .address(),
            "[::1]:8081"
        );

        let binding_v4_different_ip = classify_docker_port_binding(
            80,
            DockerPortProtocol::Tcp,
            Some("127.0.0.1"),
            Some(8081),
        );
        let s_no_match = handle_docker_suggest_quick_route(
            &storage,
            DockerQuickRouteRequest {
                container_name: "v4".to_string(),
                compose_service: None,
                short_id: "444444".to_string(),
                binding: binding_v4_different_ip,
                probe_reachability: false,
            },
        )
        .unwrap();
        assert!(s_no_match.existing_route_id.is_none());

        // Live TCP probe on 127.0.0.1 (open) + closed port (reachable=false)
        let binding_live = classify_docker_port_binding(
            3000,
            DockerPortProtocol::Tcp,
            Some("127.0.0.1"),
            Some(live_port),
        );
        let suggestion_live = handle_docker_suggest_quick_route(
            &storage,
            DockerQuickRouteRequest {
                container_name: "web".to_string(),
                compose_service: None,
                short_id: "abcdef".to_string(),
                binding: binding_live.clone(),
                probe_reachability: true,
            },
        )
        .unwrap();
        assert!(suggestion_live.eligible);
        assert!(suggestion_live.probe_result.as_ref().unwrap().is_reachable);

        drop(listener);
        let suggestion_closed = handle_docker_suggest_quick_route(
            &storage,
            DockerQuickRouteRequest {
                container_name: "web".to_string(),
                compose_service: None,
                short_id: "abcdef".to_string(),
                binding: binding_live,
                probe_reachability: true,
            },
        )
        .unwrap();
        assert!(suggestion_closed.eligible);
        assert!(
            !suggestion_closed
                .probe_result
                .as_ref()
                .unwrap()
                .is_reachable
        );

        // JSON contract test (frontend camelCase omitting default probeReachability & composeService)
        let req_json = r#"{"containerName":"svc","shortId":"123","binding":{"container_port":80,"protocol":"tcp","host_ip":"127.0.0.1","host_port":8080,"reachability":"loopback_reachable","suggested_host_target":"127.0.0.1:8080","reachability_note_code":"loopback_published"}}"#;
        let parsed_req: DockerQuickRouteRequest = serde_json::from_str(req_json).unwrap();
        assert!(parsed_req.probe_reachability);
        assert!(parsed_req.compose_service.is_none());

        // Spoofed/crafted binding re-classification: LoopbackReachable claim with private LAN IP keeps caution
        let spoofed_private = DockerPortBinding {
            container_port: 80,
            protocol: DockerPortProtocol::Tcp,
            host_ip: Some("192.168.1.50".to_string()),
            host_port: Some(8099),
            reachability: locops_core::domain::docker::DockerPortReachability::LoopbackReachable,
            suggested_host_target: Some("127.0.0.1:8099".to_string()),
            is_local_host_ip: false,
            reachability_note_code: "loopback_published".to_string(),
        };
        let s_spoof_priv = handle_docker_suggest_quick_route(
            &storage,
            DockerQuickRouteRequest {
                container_name: "lan".to_string(),
                compose_service: None,
                short_id: "555".to_string(),
                binding: spoofed_private,
                probe_reachability: false,
            },
        )
        .unwrap();
        assert!(s_spoof_priv.eligible);
        assert_eq!(
            s_spoof_priv.reason_code,
            DockerQuickRouteReasonCode::ReadySpecificInterface
        );
        assert_eq!(
            s_spoof_priv.caution_code.as_deref(),
            Some("specific_interface_binding")
        );

        // UDP, SCTP, and Unpublished through handle_docker_suggest_quick_route
        for (proto, hp, expected_reason) in [
            (
                DockerPortProtocol::Udp,
                Some(5353),
                DockerQuickRouteReasonCode::IneligibleNonTcp,
            ),
            (
                DockerPortProtocol::Sctp,
                Some(3868),
                DockerQuickRouteReasonCode::IneligibleNonTcp,
            ),
            (
                DockerPortProtocol::Tcp,
                None,
                DockerQuickRouteReasonCode::IneligibleUnpublished,
            ),
        ] {
            let b = classify_docker_port_binding(80, proto, Some("127.0.0.1"), hp);
            let res = handle_docker_suggest_quick_route(
                &storage,
                DockerQuickRouteRequest {
                    container_name: "inelig".to_string(),
                    compose_service: None,
                    short_id: "777".to_string(),
                    binding: b,
                    probe_reachability: true,
                },
            )
            .unwrap();
            assert!(!res.eligible);
            assert_eq!(res.reason_code, expected_reason);
            assert!(res.probe_result.is_none());
            assert!(res.existing_route_id.is_none());
        }

        // Fail-closed rejection across all disallowed/crafted target vectors
        for forbidden_ip in [
            "8.8.8.8",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "fe80::1",
            "224.0.0.1",
            "255.255.255.255",
            "evil.example.com",
        ] {
            let crafted = DockerPortBinding {
                container_port: 80,
                protocol: DockerPortProtocol::Tcp,
                host_ip: Some(forbidden_ip.to_string()),
                host_port: Some(8088),
                reachability:
                    locops_core::domain::docker::DockerPortReachability::AllInterfacesReachable,
                suggested_host_target: Some("127.0.0.1:8088".to_string()),
                is_local_host_ip: false,
                reachability_note_code: "spoofed".to_string(),
            };
            let rejected = handle_docker_suggest_quick_route(
                &storage,
                DockerQuickRouteRequest {
                    container_name: "blocked".to_string(),
                    compose_service: None,
                    short_id: "000111".to_string(),
                    binding: crafted,
                    probe_reachability: true,
                },
            )
            .unwrap();
            assert!(
                !rejected.eligible,
                "expected rejection for '{forbidden_ip}'"
            );
            assert_eq!(
                rejected.reason_code,
                DockerQuickRouteReasonCode::IneligibleInvalidTarget
            );
            assert!(rejected.probe_result.is_none());
            assert!(rejected.suggested_domain.is_none());
            assert!(rejected.suggested_host.is_none());
            assert!(rejected.suggested_port.is_none());
            assert!(rejected.caution_code.is_none());
        }
    }
}
