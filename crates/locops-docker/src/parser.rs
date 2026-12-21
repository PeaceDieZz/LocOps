//! Strict read-only parsers for Docker Engine `/containers/json` and fixed-format `docker ps` output (LOC-0061).

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Deserialize;

use locops_core::domain::app_error::AppError;
use locops_core::domain::docker::{
    classify_docker_port_binding, DockerContainerSummary, DockerPortBinding, DockerPortProtocol,
    DockerPortReachability,
};

const MAX_PORT_RANGE_EXPANSION: u16 = 32;

/// Strict allowlist of non-sensitive Docker labels surfaced for display/grouping.
pub const SAFE_DOCKER_LABELS: &[&str] = &[
    "com.docker.compose.project",
    "com.docker.compose.service",
    "com.docker.compose.container-number",
    "org.opencontainers.image.title",
    "org.opencontainers.image.version",
    "org.opencontainers.image.description",
    "org.opencontainers.image.vendor",
];

fn filter_safe_labels(raw: &HashMap<String, String>) -> BTreeMap<String, String> {
    let mut safe = BTreeMap::new();
    for key in SAFE_DOCKER_LABELS {
        if let Some(val) = raw.get(*key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed.len() <= 256 {
                safe.insert((*key).to_string(), trimmed.to_string());
            }
        }
    }
    safe
}

fn parse_cli_labels_csv(raw_csv: &str) -> BTreeMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw_csv.split(',') {
        if let Some((k, v)) = pair.split_once('=') {
            let clean_k = k.trim();
            if SAFE_DOCKER_LABELS.contains(&clean_k) {
                map.insert(clean_k.to_string(), v.to_string());
            }
        }
    }
    filter_safe_labels(&map)
}

fn short_container_id(id: &str) -> String {
    id.trim().chars().take(12).collect()
}

fn normalize_container_name(names: &[String], fallback_id: &str) -> String {
    names
        .first()
        .map(|n| n.trim().trim_start_matches('/').to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| short_container_id(fallback_id))
}

fn parse_protocol(raw: &str) -> DockerPortProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "udp" => DockerPortProtocol::Udp,
        "sctp" => DockerPortProtocol::Sctp,
        _ => DockerPortProtocol::Tcp,
    }
}

/// Deduplicates IPv4 (`0.0.0.0`) + IPv6 (`::`) wildcard pairs targeting the same
/// host port, container port, and protocol so UI tables stay clean.
fn deduplicate_port_bindings(raw_ports: Vec<DockerPortBinding>) -> Vec<DockerPortBinding> {
    let mut seen: HashSet<(u16, DockerPortProtocol, Option<u16>, Option<String>)> =
        HashSet::with_capacity(raw_ports.len());
    let mut result: Vec<DockerPortBinding> = Vec::with_capacity(raw_ports.len());

    for binding in raw_ports {
        let host_key = if binding.reachability == DockerPortReachability::AllInterfacesReachable {
            Some("*".to_string())
        } else {
            binding.host_ip.clone()
        };
        let key = (
            binding.container_port,
            binding.protocol,
            binding.host_port,
            host_key,
        );
        if seen.insert(key) {
            result.push(binding);
        }
    }

    result.sort_by_key(|p| (p.host_port.unwrap_or(u16::MAX), p.container_port));
    result
}

#[derive(Debug, Deserialize)]
struct EngineVersionPayload {
    #[serde(rename = "Version")]
    version: Option<String>,
}

/// Extracts Docker Engine version string from `GET /version` JSON.
#[must_use]
pub fn parse_engine_version_json(raw: &str) -> Option<String> {
    serde_json::from_str::<EngineVersionPayload>(raw)
        .ok()
        .and_then(|v| v.version)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Deserialize)]
struct EngineContainerPort {
    #[serde(rename = "IP")]
    ip: Option<String>,
    #[serde(rename = "PrivatePort")]
    private_port: u16,
    #[serde(rename = "PublicPort")]
    public_port: Option<u16>,
    #[serde(rename = "Type")]
    port_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EngineContainerItem {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Names", default)]
    names: Vec<String>,
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "State", default)]
    state: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "Created")]
    created: Option<i64>,
    #[serde(rename = "Ports", default)]
    ports: Vec<EngineContainerPort>,
    #[serde(rename = "Labels", default)]
    labels: HashMap<String, String>,
}

/// Parses Docker Engine `GET /containers/json?all=0` payload into normalized running summaries.
pub fn parse_engine_api_containers_json(
    raw: &str,
) -> Result<Vec<DockerContainerSummary>, AppError> {
    let items: Vec<EngineContainerItem> = serde_json::from_str(raw).map_err(|e| {
        AppError::platform(format!(
            "Failed parsing Docker Engine containers JSON response: {e}"
        ))
    })?;

    let mut containers = Vec::new();
    for item in items {
        if !item.state.eq_ignore_ascii_case("running") {
            continue;
        }
        let safe_labels = filter_safe_labels(&item.labels);
        let compose_project = safe_labels.get("com.docker.compose.project").cloned();
        let compose_service = safe_labels.get("com.docker.compose.service").cloned();

        let mapped_ports: Vec<DockerPortBinding> = item
            .ports
            .into_iter()
            .filter(|p| p.private_port > 0)
            .map(|p| {
                let proto = parse_protocol(p.port_type.as_deref().unwrap_or("tcp"));
                classify_docker_port_binding(
                    p.private_port,
                    proto,
                    p.ip.as_deref(),
                    p.public_port.filter(|&hp| hp > 0),
                )
            })
            .collect();

        let short_id = short_container_id(&item.id);
        let name = normalize_container_name(&item.names, &item.id);

        containers.push(DockerContainerSummary {
            id: item.id,
            short_id,
            name,
            image: item.image,
            state: item.state.to_ascii_lowercase(),
            status: item.status,
            created_at: item.created.map(|c| c.to_string()),
            compose_project,
            compose_service,
            safe_labels,
            ports: deduplicate_port_bindings(mapped_ports),
        });
    }

    containers.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(containers)
}

#[derive(Debug, Deserialize)]
struct CliPsRow {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "Names", default)]
    names: String,
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "State", default)]
    state: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "CreatedAt", default)]
    created_at: String,
    #[serde(rename = "Ports", default)]
    ports: String,
    #[serde(rename = "Labels", default)]
    labels: String,
}

fn parse_port_range_bounds(spec: &str) -> Option<(u16, u16)> {
    let trimmed = spec.trim();
    if let Some((start_s, end_s)) = trimmed.split_once('-') {
        let start = start_s.trim().parse::<u16>().ok()?;
        let end = end_s.trim().parse::<u16>().ok()?;
        if start == 0 || end < start || end.saturating_sub(start) >= MAX_PORT_RANGE_EXPANSION {
            return None;
        }
        Some((start, end))
    } else {
        let p = trimmed.parse::<u16>().ok()?;
        (p > 0).then_some((p, p))
    }
}

fn split_host_ip_and_port(host_part: &str) -> Option<(Option<&str>, &str)> {
    let trimmed = host_part.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_part, tail) = rest.split_once(']')?;
        let port_part = tail.strip_prefix(':')?;
        return Some((Some(ip_part), port_part));
    }
    if let Some((ip_part, port_part)) = trimmed.rsplit_once(':') {
        return Some((Some(ip_part), port_part));
    }
    Some((None, trimmed))
}

/// Parses the comma-separated `Ports` column formatted by `docker ps`.
#[must_use]
pub fn parse_cli_ports_field(raw_ports: &str) -> Vec<DockerPortBinding> {
    let mut parsed = Vec::new();
    for token in raw_ports.split(',') {
        let item = token.trim();
        if item.is_empty() {
            continue;
        }

        let (port_spec, proto_raw) = match item.rsplit_once('/') {
            Some((left, proto)) => (left.trim(), proto.trim()),
            None => (item, "tcp"),
        };
        let protocol = parse_protocol(proto_raw);

        if let Some((host_side, container_side)) = port_spec.split_once("->") {
            let Some((host_ip, host_port_range)) = split_host_ip_and_port(host_side) else {
                continue;
            };
            let Some((h_start, h_end)) = parse_port_range_bounds(host_port_range) else {
                continue;
            };
            let Some((c_start, c_end)) = parse_port_range_bounds(container_side) else {
                continue;
            };
            let count = (h_end - h_start).min(c_end - c_start);
            for offset in 0..=count {
                parsed.push(classify_docker_port_binding(
                    c_start + offset,
                    protocol,
                    host_ip,
                    Some(h_start + offset),
                ));
            }
        } else if let Some((c_start, c_end)) = parse_port_range_bounds(port_spec) {
            for cp in c_start..=c_end {
                parsed.push(classify_docker_port_binding(cp, protocol, None, None));
            }
        }
    }

    deduplicate_port_bindings(parsed)
}

/// Parses newline-delimited JSON produced by `docker ps --no-trunc --format "{{json .}}"`.
pub fn parse_cli_ps_ndjson(raw: &str) -> Result<Vec<DockerContainerSummary>, AppError> {
    let mut containers = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: CliPsRow = serde_json::from_str(trimmed)
            .map_err(|e| AppError::platform(format!("Failed parsing Docker CLI JSON row: {e}")))?;

        let running = row.state.eq_ignore_ascii_case("running")
            || (row.state.is_empty() && row.status.to_ascii_lowercase().starts_with("up "));
        if !running {
            continue;
        }

        let safe_labels = parse_cli_labels_csv(&row.labels);
        let compose_project = safe_labels.get("com.docker.compose.project").cloned();
        let compose_service = safe_labels.get("com.docker.compose.service").cloned();
        let names_vec: Vec<String> = row
            .names
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        containers.push(DockerContainerSummary {
            short_id: short_container_id(&row.id),
            id: row.id.clone(),
            name: normalize_container_name(&names_vec, &row.id),
            image: row.image,
            state: if row.state.is_empty() {
                "running".to_string()
            } else {
                row.state.to_ascii_lowercase()
            },
            status: row.status,
            created_at: (!row.created_at.trim().is_empty())
                .then(|| row.created_at.trim().to_string()),
            compose_project,
            compose_service,
            safe_labels,
            ports: parse_cli_ports_field(&row.ports),
        });
    }

    containers.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(containers)
}
