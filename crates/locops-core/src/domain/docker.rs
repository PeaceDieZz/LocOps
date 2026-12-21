//! Pure domain models for read-only Docker container and published host port discovery (LOC-0061).

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::domain::models::{BackendProbeResult, DomainName, TlsMode};

/// Overall operational availability of the local Docker discovery backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerAvailability {
    Available,
    CliNotFound,
    DaemonNotRunning,
    PermissionDenied,
    UnsupportedPlatform,
    Error,
}

impl fmt::Display for DockerAvailability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Available => "available",
            Self::CliNotFound => "cli_not_found",
            Self::DaemonNotRunning => "daemon_not_running",
            Self::PermissionDenied => "permission_denied",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::Error => "error",
        };
        write!(f, "{s}")
    }
}

/// Read-only transport backend used to inspect running Docker containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerBackendKind {
    UnixSocket,
    RootlessUnixSocket,
    CliReadOnly,
    InMemory,
    Unavailable,
}

/// Transport protocol declared on a container port binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerPortProtocol {
    Tcp,
    Udp,
    Sctp,
}

impl fmt::Display for DockerPortProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
        };
        write!(f, "{s}")
    }
}

/// Reachability classification from a host-installed Caddy Gateway to a container port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerPortReachability {
    LoopbackReachable,
    AllInterfacesReachable,
    SpecificHostInterface,
    UnpublishedContainerPort,
}

/// Normalized port binding exposed by a running container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerPortBinding {
    pub container_port: u16,
    pub protocol: DockerPortProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    pub reachability: DockerPortReachability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_host_target: Option<String>,
    #[serde(default)]
    pub is_local_host_ip: bool,
    pub reachability_note_code: String,
}

/// Normalized read-only summary of a single running container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerContainerSummary {
    pub id: String,
    pub short_id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_service: Option<String>,
    #[serde(default)]
    pub safe_labels: BTreeMap<String, String>,
    #[serde(default)]
    pub ports: Vec<DockerPortBinding>,
}

/// Read-only Docker Engine / container discovery report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerDiscoveryReport {
    pub availability: DockerAvailability,
    pub backend_kind: DockerBackendKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_notice_code: Option<String>,
    #[serde(default)]
    pub containers: Vec<DockerContainerSummary>,
    pub collected_at_epoch_s: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_details: Option<String>,
}

/// Classifies a container port binding into host reachability and suggests a host Caddy upstream target.
#[must_use]
pub fn classify_docker_port_binding(
    container_port: u16,
    protocol: DockerPortProtocol,
    host_ip: Option<&str>,
    host_port: Option<u16>,
) -> DockerPortBinding {
    let Some(hp) = host_port.filter(|&p| p > 0) else {
        return DockerPortBinding {
            container_port,
            protocol,
            host_ip: None,
            host_port: None,
            reachability: DockerPortReachability::UnpublishedContainerPort,
            suggested_host_target: None,
            is_local_host_ip: false,
            reachability_note_code: "unpublished_container_port".to_string(),
        };
    };

    let raw_ip = host_ip.map(str::trim).unwrap_or("");
    let stripped_ip = if raw_ip.starts_with('[') && raw_ip.ends_with(']') && raw_ip.len() >= 2 {
        &raw_ip[1..raw_ip.len() - 1]
    } else {
        raw_ip
    };

    if stripped_ip.eq_ignore_ascii_case("localhost") {
        return DockerPortBinding {
            container_port,
            protocol,
            host_ip: Some("127.0.0.1".to_string()),
            host_port: Some(hp),
            reachability: DockerPortReachability::LoopbackReachable,
            suggested_host_target: Some(format!("127.0.0.1:{hp}")),
            is_local_host_ip: true,
            reachability_note_code: "loopback_published".to_string(),
        };
    }

    if stripped_ip.is_empty() || stripped_ip == "0.0.0.0" || stripped_ip == "::" {
        let normalized_ip = if stripped_ip == "::" {
            "::".to_string()
        } else {
            "0.0.0.0".to_string()
        };
        return DockerPortBinding {
            container_port,
            protocol,
            host_ip: Some(normalized_ip),
            host_port: Some(hp),
            reachability: DockerPortReachability::AllInterfacesReachable,
            suggested_host_target: Some(format!("127.0.0.1:{hp}")),
            is_local_host_ip: false,
            reachability_note_code: "all_interfaces_published".to_string(),
        };
    }

    if let Ok(ip) = stripped_ip.parse::<IpAddr>() {
        if ip.is_loopback() {
            let suggested = match ip {
                IpAddr::V6(_) => format!("[{ip}]:{hp}"),
                IpAddr::V4(_) => format!("{ip}:{hp}"),
            };
            return DockerPortBinding {
                container_port,
                protocol,
                host_ip: Some(ip.to_string()),
                host_port: Some(hp),
                reachability: DockerPortReachability::LoopbackReachable,
                suggested_host_target: Some(suggested),
                is_local_host_ip: true,
                reachability_note_code: "loopback_published".to_string(),
            };
        }
        if ip.is_unspecified() {
            return DockerPortBinding {
                container_port,
                protocol,
                host_ip: Some(ip.to_string()),
                host_port: Some(hp),
                reachability: DockerPortReachability::AllInterfacesReachable,
                suggested_host_target: Some(format!("127.0.0.1:{hp}")),
                is_local_host_ip: false,
                reachability_note_code: "all_interfaces_published".to_string(),
            };
        }

        let suggested = match ip {
            IpAddr::V6(_) => format!("[{ip}]:{hp}"),
            IpAddr::V4(_) => format!("{ip}:{hp}"),
        };
        return DockerPortBinding {
            container_port,
            protocol,
            host_ip: Some(ip.to_string()),
            host_port: Some(hp),
            reachability: DockerPortReachability::SpecificHostInterface,
            suggested_host_target: Some(suggested),
            is_local_host_ip: false,
            reachability_note_code: "specific_interface_published".to_string(),
        };
    }

    // Fallback for malformed host IP metadata
    DockerPortBinding {
        container_port,
        protocol,
        host_ip: (!raw_ip.is_empty()).then(|| raw_ip.to_string()),
        host_port: Some(hp),
        reachability: DockerPortReachability::SpecificHostInterface,
        suggested_host_target: None,
        is_local_host_ip: false,
        reachability_note_code: "specific_interface_published".to_string(),
    }
}

/// Eligibility classification for quick Gateway route creation from a Docker container port binding (LOC-0062).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerQuickRouteReasonCode {
    ReadyLoopback,
    ReadyAllInterfaces,
    ReadySpecificInterface,
    IneligibleUnpublished,
    IneligibleNonTcp,
    IneligibleInvalidTarget,
}

/// Pre-filled quick Gateway route suggestion (or ineligibility explanation) derived from a Docker port binding (LOC-0062).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerQuickRouteSuggestion {
    pub eligible: bool,
    pub reason_code: DockerQuickRouteReasonCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_port: Option<u16>,
    pub suggested_tls_mode: TlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caution_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_example_cli: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_example_compose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_route_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_route_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_result: Option<BackendProbeResult>,
}

/// Converts arbitrary container/Compose service names into an RFC 1123 single DNS label (`[a-z0-9-]`, <= 48 chars).
#[must_use]
pub fn sanitize_docker_domain_label(raw: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(raw.len().min(48));
    let mut prev_hyphen = true;

    for ch in raw.trim().chars().take(256) {
        if cleaned.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            cleaned.push(ch.to_ascii_lowercase());
            prev_hyphen = false;
        } else if !prev_hyphen {
            cleaned.push('-');
            prev_hyphen = true;
        }
    }

    while cleaned.ends_with('-') {
        cleaned.pop();
    }

    (!cleaned.is_empty()).then_some(cleaned)
}

/// Suggests a collision-free `<service>.localhost` domain guaranteed to satisfy `DomainName::parse`.
#[must_use]
pub fn suggest_unique_docker_domain(
    container_name: &str,
    compose_service: Option<&str>,
    short_id: &str,
    existing_domains: &[String],
) -> String {
    let base_label = compose_service
        .and_then(sanitize_docker_domain_label)
        .or_else(|| sanitize_docker_domain_label(container_name))
        .unwrap_or_else(|| {
            let short_slug =
                sanitize_docker_domain_label(short_id).unwrap_or_else(|| "app".to_string());
            format!("container-{short_slug}")
        });

    let taken: HashSet<String> = existing_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .collect();

    let first_candidate = format!("{base_label}.localhost");
    if !taken.contains(&first_candidate) && DomainName::parse(&first_candidate).is_ok() {
        return first_candidate;
    }

    for suffix in 2..=999 {
        let candidate = format!("{base_label}-{suffix}.localhost");
        if !taken.contains(&candidate) && DomainName::parse(&candidate).is_ok() {
            return candidate;
        }
    }

    "docker-app.localhost".to_string()
}

/// Evaluates whether a container port binding can route host Caddy traffic and builds a safe suggestion or explanation.
#[must_use]
pub fn build_docker_quick_route_suggestion(
    container_name: &str,
    compose_service: Option<&str>,
    short_id: &str,
    binding: &DockerPortBinding,
    existing_domains: &[String],
) -> DockerQuickRouteSuggestion {
    if binding.protocol != DockerPortProtocol::Tcp {
        return DockerQuickRouteSuggestion {
            eligible: false,
            reason_code: DockerQuickRouteReasonCode::IneligibleNonTcp,
            suggested_domain: None,
            suggested_host: None,
            suggested_port: None,
            suggested_tls_mode: TlsMode::InternalCa,
            caution_code: None,
            publish_example_cli: None,
            publish_example_compose: None,
            existing_route_id: None,
            existing_route_domain: None,
            probe_result: None,
        };
    }

    let Some(host_port) = binding.host_port.filter(|&p| p > 0) else {
        let cp = binding.container_port;
        return DockerQuickRouteSuggestion {
            eligible: false,
            reason_code: DockerQuickRouteReasonCode::IneligibleUnpublished,
            suggested_domain: None,
            suggested_host: None,
            suggested_port: None,
            suggested_tls_mode: TlsMode::InternalCa,
            caution_code: None,
            publish_example_cli: Some(format!("-p 127.0.0.1:{cp}:{cp}")),
            publish_example_compose: Some(format!("127.0.0.1:{cp}:{cp}")),
            existing_route_id: None,
            existing_route_domain: None,
            probe_result: None,
        };
    };

    if binding.reachability == DockerPortReachability::UnpublishedContainerPort {
        let cp = binding.container_port;
        return DockerQuickRouteSuggestion {
            eligible: false,
            reason_code: DockerQuickRouteReasonCode::IneligibleUnpublished,
            suggested_domain: None,
            suggested_host: None,
            suggested_port: None,
            suggested_tls_mode: TlsMode::InternalCa,
            caution_code: None,
            publish_example_cli: Some(format!("-p 127.0.0.1:{cp}:{cp}")),
            publish_example_compose: Some(format!("127.0.0.1:{cp}:{cp}")),
            existing_route_id: None,
            existing_route_domain: None,
            probe_result: None,
        };
    }

    let (reason_code, suggested_host, caution_code) = match binding.reachability {
        DockerPortReachability::LoopbackReachable => {
            let raw = binding.host_ip.as_deref().unwrap_or("127.0.0.1").trim();
            let stripped = if raw.starts_with('[') && raw.ends_with(']') && raw.len() >= 2 {
                &raw[1..raw.len() - 1]
            } else {
                raw
            };
            let normalized = if stripped.is_empty() || stripped.eq_ignore_ascii_case("localhost") {
                "127.0.0.1".to_string()
            } else if let Ok(ip) = stripped.parse::<IpAddr>() {
                if !ip.is_loopback() {
                    return DockerQuickRouteSuggestion {
                        eligible: false,
                        reason_code: DockerQuickRouteReasonCode::IneligibleInvalidTarget,
                        suggested_domain: None,
                        suggested_host: None,
                        suggested_port: None,
                        suggested_tls_mode: TlsMode::InternalCa,
                        caution_code: None,
                        publish_example_cli: None,
                        publish_example_compose: None,
                        existing_route_id: None,
                        existing_route_domain: None,
                        probe_result: None,
                    };
                }
                ip.to_string()
            } else {
                return DockerQuickRouteSuggestion {
                    eligible: false,
                    reason_code: DockerQuickRouteReasonCode::IneligibleInvalidTarget,
                    suggested_domain: None,
                    suggested_host: None,
                    suggested_port: None,
                    suggested_tls_mode: TlsMode::InternalCa,
                    caution_code: None,
                    publish_example_cli: None,
                    publish_example_compose: None,
                    existing_route_id: None,
                    existing_route_domain: None,
                    probe_result: None,
                };
            };
            (DockerQuickRouteReasonCode::ReadyLoopback, normalized, None)
        }
        DockerPortReachability::AllInterfacesReachable => (
            DockerQuickRouteReasonCode::ReadyAllInterfaces,
            "127.0.0.1".to_string(),
            None,
        ),
        DockerPortReachability::SpecificHostInterface => {
            let Some(_) = binding.suggested_host_target.as_deref() else {
                return DockerQuickRouteSuggestion {
                    eligible: false,
                    reason_code: DockerQuickRouteReasonCode::IneligibleInvalidTarget,
                    suggested_domain: None,
                    suggested_host: None,
                    suggested_port: None,
                    suggested_tls_mode: TlsMode::InternalCa,
                    caution_code: None,
                    publish_example_cli: None,
                    publish_example_compose: None,
                    existing_route_id: None,
                    existing_route_domain: None,
                    probe_result: None,
                };
            };
            let raw = binding.host_ip.as_deref().unwrap_or("").trim();
            let stripped = if raw.starts_with('[') && raw.ends_with(']') && raw.len() >= 2 {
                &raw[1..raw.len() - 1]
            } else {
                raw
            };
            let Ok(ip) = stripped.parse::<IpAddr>() else {
                return DockerQuickRouteSuggestion {
                    eligible: false,
                    reason_code: DockerQuickRouteReasonCode::IneligibleInvalidTarget,
                    suggested_domain: None,
                    suggested_host: None,
                    suggested_port: None,
                    suggested_tls_mode: TlsMode::InternalCa,
                    caution_code: None,
                    publish_example_cli: None,
                    publish_example_compose: None,
                    existing_route_id: None,
                    existing_route_domain: None,
                    probe_result: None,
                };
            };
            (
                DockerQuickRouteReasonCode::ReadySpecificInterface,
                ip.to_string(),
                Some(if binding.is_local_host_ip {
                    "local_host_lan_binding".to_string()
                } else {
                    "specific_interface_binding".to_string()
                }),
            )
        }
        DockerPortReachability::UnpublishedContainerPort => unreachable!(),
    };

    let suggested_domain =
        suggest_unique_docker_domain(container_name, compose_service, short_id, existing_domains);

    DockerQuickRouteSuggestion {
        eligible: true,
        reason_code,
        suggested_domain: Some(suggested_domain),
        suggested_host: Some(suggested_host),
        suggested_port: Some(host_port),
        suggested_tls_mode: TlsMode::InternalCa,
        caution_code,
        publish_example_cli: None,
        publish_example_compose: None,
        existing_route_id: None,
        existing_route_domain: None,
        probe_result: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_docker_port_bindings() {
        let loopback = classify_docker_port_binding(
            80,
            DockerPortProtocol::Tcp,
            Some("127.0.0.1"),
            Some(3010),
        );
        assert_eq!(
            loopback.reachability,
            DockerPortReachability::LoopbackReachable
        );
        assert_eq!(
            loopback.suggested_host_target.as_deref(),
            Some("127.0.0.1:3010")
        );

        let wildcard =
            classify_docker_port_binding(80, DockerPortProtocol::Tcp, Some("0.0.0.0"), Some(8080));
        assert_eq!(
            wildcard.reachability,
            DockerPortReachability::AllInterfacesReachable
        );
        assert_eq!(
            wildcard.suggested_host_target.as_deref(),
            Some("127.0.0.1:8080")
        );

        let specific = classify_docker_port_binding(
            9000,
            DockerPortProtocol::Udp,
            Some("192.168.1.50"),
            Some(9000),
        );
        assert_eq!(
            specific.reachability,
            DockerPortReachability::SpecificHostInterface
        );
        assert_eq!(
            specific.suggested_host_target.as_deref(),
            Some("192.168.1.50:9000")
        );

        let unpublished = classify_docker_port_binding(3000, DockerPortProtocol::Tcp, None, None);
        assert_eq!(
            unpublished.reachability,
            DockerPortReachability::UnpublishedContainerPort
        );
        assert_eq!(unpublished.suggested_host_target, None);

        let zero_port =
            classify_docker_port_binding(3000, DockerPortProtocol::Tcp, Some("127.0.0.1"), Some(0));
        assert_eq!(
            zero_port.reachability,
            DockerPortReachability::UnpublishedContainerPort
        );

        let v6_loopback =
            classify_docker_port_binding(80, DockerPortProtocol::Tcp, Some("[::1]"), Some(8081));
        assert_eq!(
            v6_loopback.reachability,
            DockerPortReachability::LoopbackReachable
        );
        assert_eq!(
            v6_loopback.suggested_host_target.as_deref(),
            Some("[::1]:8081")
        );

        let v6_wildcard =
            classify_docker_port_binding(80, DockerPortProtocol::Tcp, Some("::"), Some(8082));
        assert_eq!(
            v6_wildcard.reachability,
            DockerPortReachability::AllInterfacesReachable
        );
        assert_eq!(
            v6_wildcard.suggested_host_target.as_deref(),
            Some("127.0.0.1:8082")
        );

        let localhost_bind = classify_docker_port_binding(
            3000,
            DockerPortProtocol::Tcp,
            Some("localhost"),
            Some(3001),
        );
        assert_eq!(
            localhost_bind.reachability,
            DockerPortReachability::LoopbackReachable
        );
        assert_eq!(
            localhost_bind.suggested_host_target.as_deref(),
            Some("127.0.0.1:3001")
        );

        let malformed = classify_docker_port_binding(
            80,
            DockerPortProtocol::Tcp,
            Some("not-an-ip"),
            Some(8083),
        );
        assert_eq!(
            malformed.reachability,
            DockerPortReachability::SpecificHostInterface
        );
        assert_eq!(malformed.suggested_host_target, None);
    }

    #[test]
    fn test_sanitize_and_suggest_unique_docker_domain() {
        assert_eq!(
            sanitize_docker_domain_label("My_API.v2/prod").as_deref(),
            Some("my-api-v2-prod")
        );
        assert_eq!(
            sanitize_docker_domain_label("---web_app---").as_deref(),
            Some("web-app")
        );
        assert_eq!(sanitize_docker_domain_label("...___///"), None);

        let long_input = "a".repeat(60);
        let truncated = sanitize_docker_domain_label(&long_input).unwrap();
        assert_eq!(truncated.len(), 48);

        let boundary_hyphen = format!("{}_b", "a".repeat(47));
        assert_eq!(
            sanitize_docker_domain_label(&boundary_hyphen).as_deref(),
            Some("a".repeat(47).as_str())
        );

        let huge_punct = "-".repeat(10_000);
        assert_eq!(sanitize_docker_domain_label(&huge_punct), None);

        let existing = vec![" API.LOCALHOST ".to_string(), "api-2.localhost".to_string()];
        let next =
            suggest_unique_docker_domain("demo-stack-api-1", Some("api"), "abc123", &existing);
        assert_eq!(next, "api-3.localhost");
        assert!(DomainName::parse(&next).is_ok());

        let invalid_compose_fallback =
            suggest_unique_docker_domain("worker-one", Some("___"), "abc123", &[]);
        assert_eq!(invalid_compose_fallback, "worker-one.localhost");

        let fallback = suggest_unique_docker_domain("___", None, "9f8e7d6c", &[]);
        assert_eq!(fallback, "container-9f8e7d6c.localhost");
        assert!(DomainName::parse(&fallback).is_ok());

        let double_fallback = suggest_unique_docker_domain("___", None, "___", &[]);
        assert_eq!(double_fallback, "container-app.localhost");
    }

    #[test]
    fn test_build_docker_quick_route_suggestion_all_reasons() {
        let loopback = classify_docker_port_binding(
            80,
            DockerPortProtocol::Tcp,
            Some("127.0.0.1"),
            Some(8080),
        );
        let s_loop = build_docker_quick_route_suggestion(
            "stack-web-1",
            Some("web"),
            "11223344",
            &loopback,
            &[],
        );
        assert!(s_loop.eligible);
        assert_eq!(
            s_loop.reason_code,
            DockerQuickRouteReasonCode::ReadyLoopback
        );
        assert_eq!(s_loop.suggested_domain.as_deref(), Some("web.localhost"));
        assert_eq!(s_loop.suggested_host.as_deref(), Some("127.0.0.1"));
        assert_eq!(s_loop.suggested_port, Some(8080));
        assert_eq!(s_loop.suggested_tls_mode, TlsMode::InternalCa);

        let wildcard =
            classify_docker_port_binding(3000, DockerPortProtocol::Tcp, Some("::"), Some(3000));
        let s_wild = build_docker_quick_route_suggestion("api", None, "11223344", &wildcard, &[]);
        assert!(s_wild.eligible);
        assert_eq!(
            s_wild.reason_code,
            DockerQuickRouteReasonCode::ReadyAllInterfaces
        );
        assert_eq!(s_wild.suggested_host.as_deref(), Some("127.0.0.1"));

        let specific = classify_docker_port_binding(
            8000,
            DockerPortProtocol::Tcp,
            Some("192.168.1.50"),
            Some(8000),
        );
        let s_spec = build_docker_quick_route_suggestion("admin", None, "11223344", &specific, &[]);
        assert!(s_spec.eligible);
        assert_eq!(
            s_spec.reason_code,
            DockerQuickRouteReasonCode::ReadySpecificInterface
        );
        assert_eq!(
            s_spec.caution_code.as_deref(),
            Some("specific_interface_binding")
        );

        let mut local_lan = specific;
        local_lan.is_local_host_ip = true;
        let s_local_lan =
            build_docker_quick_route_suggestion("admin", None, "11223344", &local_lan, &[]);
        assert!(s_local_lan.eligible);
        assert_eq!(
            s_local_lan.caution_code.as_deref(),
            Some("local_host_lan_binding")
        );

        let unpublished = classify_docker_port_binding(9229, DockerPortProtocol::Tcp, None, None);
        let s_unpub =
            build_docker_quick_route_suggestion("node", None, "11223344", &unpublished, &[]);
        assert!(!s_unpub.eligible);
        assert_eq!(
            s_unpub.reason_code,
            DockerQuickRouteReasonCode::IneligibleUnpublished
        );
        assert_eq!(
            s_unpub.publish_example_cli.as_deref(),
            Some("-p 127.0.0.1:9229:9229")
        );
        assert_eq!(
            s_unpub.publish_example_compose.as_deref(),
            Some("127.0.0.1:9229:9229")
        );

        let udp = classify_docker_port_binding(
            53,
            DockerPortProtocol::Udp,
            Some("127.0.0.1"),
            Some(5353),
        );
        let s_udp = build_docker_quick_route_suggestion("dns", None, "11223344", &udp, &[]);
        assert!(!s_udp.eligible);
        assert_eq!(
            s_udp.reason_code,
            DockerQuickRouteReasonCode::IneligibleNonTcp
        );

        let sctp = classify_docker_port_binding(
            3868,
            DockerPortProtocol::Sctp,
            Some("127.0.0.1"),
            Some(3868),
        );
        let s_sctp = build_docker_quick_route_suggestion("sig", None, "11223344", &sctp, &[]);
        assert!(!s_sctp.eligible);
        assert_eq!(
            s_sctp.reason_code,
            DockerQuickRouteReasonCode::IneligibleNonTcp
        );

        let invalid = classify_docker_port_binding(
            80,
            DockerPortProtocol::Tcp,
            Some("bad-host-meta"),
            Some(8080),
        );
        let s_inv = build_docker_quick_route_suggestion("bad", None, "11223344", &invalid, &[]);
        assert!(!s_inv.eligible);
        assert_eq!(
            s_inv.reason_code,
            DockerQuickRouteReasonCode::IneligibleInvalidTarget
        );

        let mut spoofed_loopback = classify_docker_port_binding(
            80,
            DockerPortProtocol::Tcp,
            Some("127.0.0.1"),
            Some(8080),
        );
        spoofed_loopback.host_ip = Some("192.168.1.50".to_string());
        let s_spoof =
            build_docker_quick_route_suggestion("spoof", None, "11223344", &spoofed_loopback, &[]);
        assert!(!s_spoof.eligible);
        assert_eq!(
            s_spoof.reason_code,
            DockerQuickRouteReasonCode::IneligibleInvalidTarget
        );

        let v6_loop =
            classify_docker_port_binding(80, DockerPortProtocol::Tcp, Some("[::1]"), Some(8081));
        let s_v6 = build_docker_quick_route_suggestion("v6", None, "11223344", &v6_loop, &[]);
        assert!(s_v6.eligible);
        assert_eq!(s_v6.reason_code, DockerQuickRouteReasonCode::ReadyLoopback);
        assert_eq!(s_v6.suggested_host.as_deref(), Some("::1"));
        assert_eq!(
            crate::domain::models::UpstreamTarget::new(
                s_v6.suggested_host.as_deref().unwrap(),
                s_v6.suggested_port.unwrap(),
            )
            .unwrap()
            .address(),
            "[::1]:8081"
        );

        let localhost_loop = classify_docker_port_binding(
            80,
            DockerPortProtocol::Tcp,
            Some("localhost"),
            Some(8082),
        );
        let s_lh =
            build_docker_quick_route_suggestion("lh", None, "11223344", &localhost_loop, &[]);
        assert!(s_lh.eligible);
        assert_eq!(s_lh.suggested_host.as_deref(), Some("127.0.0.1"));

        let mut forced_unpublished = classify_docker_port_binding(
            8080,
            DockerPortProtocol::Tcp,
            Some("127.0.0.1"),
            Some(8080),
        );
        forced_unpublished.reachability = DockerPortReachability::UnpublishedContainerPort;
        let s_forced_unpub = build_docker_quick_route_suggestion(
            "unpub",
            None,
            "11223344",
            &forced_unpublished,
            &[],
        );
        assert!(!s_forced_unpub.eligible);
        assert_eq!(
            s_forced_unpub.reason_code,
            DockerQuickRouteReasonCode::IneligibleUnpublished
        );
    }
}
