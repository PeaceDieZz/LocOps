//! Domain entities and strongly-typed value objects.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use uuid::Uuid;

use crate::domain::errors::DomainError;

/// Strongly-typed identifier for a Project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProjectId(pub Uuid);

impl ProjectId {
    /// Generates a new random ProjectId (UUIDv4).
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Parses a ProjectId from a string representation.
    pub fn parse(s: &str) -> Result<Self, DomainError> {
        s.parse()
    }
}

impl Default for ProjectId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for ProjectId {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|e| DomainError::Validation(format!("invalid project id uuid: {e}")))
    }
}

/// Strongly-typed identifier for a Route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteId(pub Uuid);

impl RouteId {
    /// Generates a new random RouteId (UUIDv4).
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    /// Parses a RouteId from a string representation.
    pub fn parse(s: &str) -> Result<Self, DomainError> {
        s.parse()
    }
}

impl Default for RouteId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for RouteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for RouteId {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|e| DomainError::Validation(format!("invalid route id uuid: {e}")))
    }
}

/// Strongly-typed RFC 1123 compliant DomainName value object.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DomainName(String);

impl DomainName {
    /// Parses and validates a domain name string.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidDomainName` if the hostname violates RFC 1123 rules.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let trimmed = input.trim().to_ascii_lowercase();

        if trimmed.is_empty() {
            return Err(DomainError::InvalidDomainName(
                "domain name cannot be empty".to_string(),
            ));
        }

        if trimmed.len() > 253 {
            return Err(DomainError::InvalidDomainName(
                "domain name exceeds maximum length of 253 characters".to_string(),
            ));
        }

        // Prevent path traversal, wildcards, spaces or protocol prefixes
        if trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains('*')
            || trimmed.contains(' ')
            || trimmed.contains(':')
        {
            return Err(DomainError::InvalidDomainName(
                "domain name cannot contain protocols, ports, slashes, spaces or wildcards"
                    .to_string(),
            ));
        }

        let labels: Vec<&str> = trimmed.split('.').collect();
        for label in &labels {
            if label.is_empty() {
                return Err(DomainError::InvalidDomainName(
                    "domain name cannot have empty labels or leading/trailing dots".to_string(),
                ));
            }

            if label.len() > 63 {
                return Err(DomainError::InvalidDomainName(
                    "domain label exceeds 63 characters".to_string(),
                ));
            }

            if label.starts_with('-') || label.ends_with('-') {
                return Err(DomainError::InvalidDomainName(
                    "domain label cannot start or end with a hyphen".to_string(),
                ));
            }

            for ch in label.chars() {
                if !ch.is_ascii_alphanumeric() && ch != '-' {
                    return Err(DomainError::InvalidDomainName(format!(
                        "invalid character '{ch}' in domain label '{label}'"
                    )));
                }
            }
        }

        Ok(Self(trimmed))
    }

    /// Returns the normalized domain name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for DomainName {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Validates that an upstream target host cannot inject Caddyfile syntax or shell/control chars.
#[must_use]
pub fn is_valid_safe_target_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '{' | '}' | '"' | '\'' | ';' | '\\' | '/' | '#')
        })
    {
        return false;
    }
    let ip_candidate = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if ip_candidate.parse::<IpAddr>().is_ok() {
        return true;
    }
    if !trimmed.contains('.')
        && trimmed.len() <= 63
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !trimmed.starts_with('-')
        && !trimmed.ends_with('-')
    {
        return true;
    }
    DomainName::parse(trimmed).is_ok()
}

/// Validates an HTTP header rule name (RFC 9110 token with optional Caddy `+`/`-` prefix).
#[must_use]
pub fn is_valid_http_header_name(name: &str) -> bool {
    if name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let core = name
        .strip_prefix('+')
        .or_else(|| name.strip_prefix('-'))
        .unwrap_or(name);
    !core.is_empty()
        && name.len() <= 128
        && core.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '!' | '#'
                        | '$'
                        | '%'
                        | '&'
                        | '\''
                        | '*'
                        | '+'
                        | '-'
                        | '.'
                        | '^'
                        | '_'
                        | '`'
                        | '|'
                        | '~'
                )
        })
}

/// Validates that an HTTP header value contains no control characters, quotes, backslashes, or braces.
#[must_use]
pub fn is_valid_safe_header_value(value: &str) -> bool {
    value.len() <= 8192
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | '{' | '}'))
}

/// Upstream backend service target (host and port).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamTarget {
    host: String,
    port: u16,
}

impl UpstreamTarget {
    /// Creates and validates a new UpstreamTarget.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidUpstreamTarget` if host is empty, unsafe, or port is 0.
    pub fn new(host: &str, port: u16) -> Result<Self, DomainError> {
        if host.chars().any(char::is_control) {
            return Err(DomainError::InvalidUpstreamTarget(
                "upstream host cannot contain control characters".to_string(),
            ));
        }

        let trimmed_host = host.trim().to_ascii_lowercase();

        if trimmed_host.is_empty() {
            return Err(DomainError::InvalidUpstreamTarget(
                "upstream host cannot be empty".to_string(),
            ));
        }

        if !is_valid_safe_target_host(&trimmed_host) {
            return Err(DomainError::InvalidUpstreamTarget(format!(
                "unsafe or malformed upstream host '{trimmed_host}'"
            )));
        }

        if port == 0 {
            return Err(DomainError::InvalidUpstreamTarget(
                "upstream port must be greater than 0".to_string(),
            ));
        }

        // Canonical normalization: convert 0.0.0.0 or localhost to 127.0.0.1 for loopback consistency
        let normalized_host = if trimmed_host == "0.0.0.0" || trimmed_host == "localhost" {
            "127.0.0.1".to_string()
        } else {
            trimmed_host
        };

        Ok(Self {
            host: normalized_host,
            port,
        })
    }

    /// Returns the default local loopback upstream (`127.0.0.1:80`).
    #[must_use]
    pub fn loopback_default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 80,
        }
    }

    /// Returns the upstream host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the upstream port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the formatted address string (e.g., "127.0.0.1:3000" or "[::1]:3000").
    #[must_use]
    pub fn address(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') && !self.host.ends_with(']') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Parses an address string formatted as "host:port" into an UpstreamTarget.
    ///
    /// # Errors
    /// Returns `DomainError::InvalidUpstreamTarget` if the format is malformed or port is 0.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let trimmed = input.trim();
        let (host, port_str) = trimmed.rsplit_once(':').ok_or_else(|| {
            DomainError::InvalidUpstreamTarget(format!(
                "invalid upstream target '{input}': expected host:port"
            ))
        })?;

        let port: u16 = port_str.parse().map_err(|_| {
            DomainError::InvalidUpstreamTarget(format!(
                "invalid port '{port_str}' in upstream target '{input}'"
            ))
        })?;

        Self::new(host, port)
    }
}

impl FromStr for UpstreamTarget {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for UpstreamTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.address())
    }
}

/// TLS management mode for a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TlsMode {
    /// Automatic ACME (Let's Encrypt / ZeroSSL) for public domains or internal CA for local domains.
    #[default]
    Auto,
    /// Local self-signed or internal CA certificate (forces `tls internal`).
    InternalCa,
    /// Custom user-provided TLS certificate and key.
    CustomCert,
    /// Plain HTTP without TLS termination.
    Disabled,
}

/// Operational status of a reverse-proxy route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RouteStatus {
    /// Route is active and successfully applied in the gateway.
    Active,
    /// Route is defined in LocOps but disabled or pending gateway apply.
    #[default]
    Inactive,
    /// Route is active but backend health check is failing.
    Degraded,
    /// Route failed validation or apply error.
    Error,
}

/// Default icon identifier for a new Project.
pub const DEFAULT_PROJECT_ICON: &str = "folder";

/// Default icon color preset for a new Project.
pub const DEFAULT_PROJECT_ICON_COLOR: &str = "accent";

/// Curated list of allowed Lucide icon identifiers for Projects (28 curated options).
pub const ALLOWED_PROJECT_ICONS: &[&str] = &[
    "folder",
    "globe",
    "server",
    "database",
    "terminal",
    "file-code",
    "git-merge",
    "shield",
    "key-round",
    "activity",
    "network",
    "settings",
    "box",
    "cpu",
    "cloud",
    "layers",
    "package",
    "rocket",
    "braces",
    "webhook",
    "container",
    "hard-drive",
    "smartphone",
    "layout-grid",
    "flame",
    "zap",
    "bot",
    "mail",
];

/// Curated named color presets for Project cards and watermarks.
pub const ALLOWED_PROJECT_ICON_COLORS: &[&str] = &[
    "accent", "blue", "emerald", "amber", "rose", "violet", "cyan", "orange", "pink", "slate",
];

fn default_project_icon() -> String {
    DEFAULT_PROJECT_ICON.to_string()
}

fn default_project_icon_color() -> String {
    DEFAULT_PROJECT_ICON_COLOR.to_string()
}

/// Validates and normalizes an optional project icon identifier against `ALLOWED_PROJECT_ICONS`.
///
/// # Errors
/// Returns `DomainError::Validation` if a non-empty icon identifier is not in `ALLOWED_PROJECT_ICONS`.
pub fn normalize_project_icon(icon: Option<&str>) -> Result<String, DomainError> {
    match icon.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(default_project_icon()),
        Some(raw) => {
            let normalized = raw.to_ascii_lowercase();
            if ALLOWED_PROJECT_ICONS.contains(&normalized.as_str()) {
                Ok(normalized)
            } else {
                Err(DomainError::Validation(format!(
                    "unsupported project icon: '{raw}'"
                )))
            }
        }
    }
}

/// Validates and normalizes a project icon color (either a named preset or `#RRGGBB` hex).
///
/// # Errors
/// Returns `DomainError::Validation` if a non-empty color value is neither a supported preset nor `#RRGGBB`.
pub fn normalize_project_icon_color(color: Option<&str>) -> Result<String, DomainError> {
    match color.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(default_project_icon_color()),
        Some(raw) => {
            let normalized = raw.to_ascii_lowercase();
            if ALLOWED_PROJECT_ICON_COLORS.contains(&normalized.as_str()) {
                return Ok(normalized);
            }
            if normalized.len() == 7
                && normalized.starts_with('#')
                && normalized[1..].bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Ok(normalized);
            }
            Err(DomainError::Validation(format!(
                "unsupported project icon color: '{raw}'"
            )))
        }
    }
}

/// Represents a Project / Workspace grouping one or more routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub id: ProjectId,
    pub name: String,
    pub root_path: Option<String>,
    #[serde(default = "default_project_icon")]
    pub icon: String,
    #[serde(default = "default_project_icon_color")]
    pub icon_color: String,
    #[serde(default)]
    pub sort_order: i64,
    pub created_at_epoch_s: u64,
}

impl Project {
    /// Creates a new Project entity with validation and default icon (`folder`) and color (`accent`).
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if the project name is empty.
    pub fn new(
        name: &str,
        root_path: Option<String>,
        created_at_epoch_s: u64,
    ) -> Result<Self, DomainError> {
        Self::new_with_appearance(name, root_path, None, None, created_at_epoch_s)
    }

    /// Creates a new Project entity with validation and an optional curated icon.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if the project name is empty or icon is unsupported.
    pub fn new_with_icon(
        name: &str,
        root_path: Option<String>,
        icon: Option<&str>,
        created_at_epoch_s: u64,
    ) -> Result<Self, DomainError> {
        Self::new_with_appearance(name, root_path, icon, None, created_at_epoch_s)
    }

    /// Creates a new Project entity with validation and optional curated icon and color.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if name, icon, or icon color is invalid.
    pub fn new_with_appearance(
        name: &str,
        root_path: Option<String>,
        icon: Option<&str>,
        icon_color: Option<&str>,
        created_at_epoch_s: u64,
    ) -> Result<Self, DomainError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(DomainError::Validation(
                "project name cannot be empty".to_string(),
            ));
        }
        let validated_icon = normalize_project_icon(icon)?;
        let validated_color = normalize_project_icon_color(icon_color)?;

        Ok(Self {
            id: ProjectId::new(),
            name: trimmed_name.to_string(),
            root_path,
            icon: validated_icon,
            icon_color: validated_color,
            sort_order: 0,
            created_at_epoch_s,
        })
    }
}

fn default_true() -> bool {
    true
}

/// Target direction for custom header rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HeaderDirection {
    /// Upstream request header sent to the backend (Caddy `header_up`).
    #[serde(rename = "request")]
    Request,
    /// Downstream response header returned to client (Caddy `header_down`).
    #[serde(rename = "response")]
    Response,
}

impl fmt::Display for HeaderDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request => write!(f, "request"),
            Self::Response => write!(f, "response"),
        }
    }
}

/// Custom header rule for reverse-proxy requests or responses.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HeaderRule {
    pub name: String,
    pub value: String,
    pub direction: HeaderDirection,
}

impl fmt::Debug for HeaderRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let display_value =
            if crate::application::diagnostics_service::is_sensitive_header_name(&self.name) {
                "[REDACTED]"
            } else {
                self.value.as_str()
            };
        f.debug_struct("HeaderRule")
            .field("name", &self.name)
            .field("value", &display_value)
            .field("direction", &self.direction)
            .finish()
    }
}

impl HeaderRule {
    /// Creates a new HeaderRule.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        value: impl Into<String>,
        direction: HeaderDirection,
    ) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            direction,
        }
    }

    /// Validates that the header rule name and value are safe for Caddyfile/JSON emission.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if name or value violates HTTP/Caddyfile safety bounds.
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_valid_http_header_name(&self.name) {
            return Err(DomainError::Validation(format!(
                "Invalid HTTP header name '{}'",
                self.name
            )));
        }
        if !is_valid_safe_header_value(&self.value) {
            return Err(DomainError::Validation(format!(
                "Invalid or unsafe HTTP header value for '{}'",
                self.name
            )));
        }
        Ok(())
    }
}

/// Upstream backend service reachability probe result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendProbeResult {
    pub target: UpstreamTarget,
    pub is_reachable: bool,
    pub latency_ms: Option<u64>,
    pub message: String,
}

/// Candidate gateway configuration preview result for reverse-proxy routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutePreviewResult {
    pub active_routes_count: usize,
    pub caddyfile_preview: String,
    pub is_valid: bool,
    pub diagnostics: Vec<String>,
    pub config_hash: String,
}

/// Represents a configured reverse-proxy Route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub id: RouteId,
    pub project_id: ProjectId,
    pub domain: DomainName,
    pub target: UpstreamTarget,
    pub tls_mode: TlsMode,
    pub status: RouteStatus,
    pub created_at_epoch_s: u64,
    #[serde(default = "default_true")]
    pub websocket_support: bool,
    #[serde(default)]
    pub custom_headers: Vec<HeaderRule>,
}

impl Route {
    /// Creates a new Route entity with defaults.
    #[must_use]
    pub fn new(
        project_id: ProjectId,
        domain: DomainName,
        target: UpstreamTarget,
        tls_mode: TlsMode,
        created_at_epoch_s: u64,
    ) -> Self {
        Self {
            id: RouteId::new(),
            project_id,
            domain,
            target,
            tls_mode,
            status: RouteStatus::Inactive,
            created_at_epoch_s,
            websocket_support: true,
            custom_headers: Vec::new(),
        }
    }

    /// Sets optional WebSocket support and custom header rules.
    #[must_use]
    pub fn with_options(
        mut self,
        websocket_support: bool,
        custom_headers: Vec<HeaderRule>,
    ) -> Self {
        self.websocket_support = websocket_support;
        self.custom_headers = custom_headers;
        self
    }
}

/// Mutating change operation type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeOperation {
    Create,
    Update,
    Delete,
}

/// Record tracking the operational mutation lifecycle for auditing and rollbacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub operation: ChangeOperation,
    pub route_id: RouteId,
    pub baseline_route: Option<Route>,
    pub candidate_route: Option<Route>,
    pub timestamp_epoch_s: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_rule_debug_redacts_sensitive_values() {
        let auth = HeaderRule::new(
            "Authorization",
            "Bearer top-secret-xyz",
            HeaderDirection::Request,
        );
        let debug_auth = format!("{auth:?}");
        assert!(!debug_auth.contains("top-secret-xyz"));
        assert!(debug_auth.contains("[REDACTED]"));

        let safe = HeaderRule::new("X-Custom-Id", "node-42", HeaderDirection::Response);
        let debug_safe = format!("{safe:?}");
        assert!(debug_safe.contains("node-42"));
        assert!(!debug_safe.contains("[REDACTED]"));
    }
}
