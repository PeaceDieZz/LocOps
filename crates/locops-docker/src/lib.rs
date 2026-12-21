//! LocOps narrow read-only Docker container and host port discovery crate (LOC-0061, ADR-0030).
//!
//! Strictly enforces read-only discovery with zero container lifecycle operations,
//! zero shell interpolation, and an allowlist of safe display metadata labels.

pub mod adapter;
pub mod in_memory;
pub mod parser;

#[cfg(target_os = "linux")]
pub use adapter::query_unix_socket_readonly;
pub use adapter::{
    decode_chunked_http_body, is_ip_assigned_to_local_host, validate_readonly_engine_path,
    NativeDockerDiscoveryAdapter,
};
pub use in_memory::InMemoryDockerDiscoveryAdapter;
pub use parser::{
    parse_cli_ports_field, parse_cli_ps_ndjson, parse_engine_api_containers_json,
    parse_engine_version_json, SAFE_DOCKER_LABELS,
};
