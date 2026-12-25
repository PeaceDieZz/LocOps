//! Caddy configuration management, inspection, lossless import, dry-run validation, and rollback (ADR-0022).
//!
//! Enforces:
//! - Pure domain representation (`Route`, `DomainName`, `UpstreamTarget`, `TlsMode`).
//! - Lossless preservation of unmanaged/custom directives on external import.
//! - Pre-flight dry-run validation (structural + bounded process execution of `caddy validate`).
//! - Snapshot history with instant automated rollback on apply or verification failure.

mod generator;
mod parser;
mod policy;
mod service;
#[cfg(test)]
mod tests;
mod validator;

pub use locops_core::domain::config_history::redact_preserved_directive;

pub use generator::{
    compute_raw_payload_hash, compute_routes_hash, compute_routes_state_hash, generate_caddy_json,
    generate_caddy_json_with_pem, CaddyConfigGenerator,
};
pub use parser::{CaddyConfigParser, MAX_CONFIG_IMPORT_BYTES};
#[cfg(test)]
use policy::PrivateTempConfigFile;
pub use policy::{
    is_safe_loopback_admin_listen, redact_caddy_json_secrets, validate_caddy_admin_listen_policy,
    CustomTlsPemPair,
};
pub use service::{
    ensure_caddyfile_preserves_admin_listen, ensure_json_preserves_admin_listen,
    CaddyConfigService, ConfigConversionResult,
};
pub use validator::CaddyConfigValidator;
