//! Structured bidirectional Caddyfile <-> Caddy v2 JSON converter.
//!
//! Used natively for JSON -> Caddyfile formatting (since Caddy has no `/unadapt` endpoint)
//! and as a structured offline fallback for Caddyfile -> JSON when live `/adapt` or the Caddy
//! CLI binary is unavailable.

mod caddyfile_to_json;
mod json_to_caddyfile;

#[cfg(test)]
mod tests;

pub use caddyfile_to_json::convert_caddyfile_to_json_offline;
pub use json_to_caddyfile::{convert_json_to_caddyfile, convert_json_to_caddyfile_with_cert_hints};
