//! Independent, fail-closed request validator for the privileged helper boundary.

use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use locops_core::domain::{
    HelperError, HelperErrorCode, PrivilegedOperation, PrivilegedRequest, HELPER_PROTOCOL_VERSION,
};

/// Allowlisted service names permitted for administrative control.
pub const ALLOWED_SERVICES: &[&str] = &[
    "caddy",
    "locops-caddy",
    "locopsgateway",
    "locops-gateway",
    "caddysvc",
    "caddy-server",
];

/// Independent validator that checks every `PrivilegedRequest` before execution.
#[derive(Debug, Clone, Default)]
pub struct RequestValidator {
    expected_session_token: Option<String>,
}

impl RequestValidator {
    /// Creates an unconfigured validator without a session token (fails closed on `validate`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            expected_session_token: None,
        }
    }

    /// Creates a validator bound to a specific non-empty authorized session token.
    #[must_use]
    pub fn with_session_token(token: impl Into<String>) -> Self {
        let token = token.into();
        Self {
            expected_session_token: if token.trim().is_empty() {
                None
            } else {
                Some(token)
            },
        }
    }

    /// Performs complete fail-closed validation of a request.
    pub fn validate(&self, request: &PrivilegedRequest) -> Result<(), HelperError> {
        // 1. Protocol version validation
        if request.version != HELPER_PROTOCOL_VERSION {
            return Err(HelperError::new(
                HelperErrorCode::InvalidVersion,
                format!(
                    "Unsupported protocol version {}: expected {HELPER_PROTOCOL_VERSION}",
                    request.version
                ),
            ));
        }

        // 2. Caller context validation (fail closed if no session token is configured)
        let Some(ref expected) = self.expected_session_token else {
            return Err(HelperError::new(
                HelperErrorCode::UnauthorizedCaller,
                "RequestValidator has no configured session token",
            ));
        };

        if request.caller.client_pid == 0 {
            return Err(HelperError::new(
                HelperErrorCode::UnauthorizedCaller,
                "Invalid client PID (cannot be 0)",
            ));
        }

        if request.caller.session_token.is_empty() {
            return Err(HelperError::new(
                HelperErrorCode::UnauthorizedCaller,
                "Missing session token",
            ));
        }

        if !crate::helper::authorization::verify_session_token(
            expected,
            &request.caller.session_token,
        ) {
            return Err(HelperError::new(
                HelperErrorCode::UnauthorizedCaller,
                "Session token verification mismatch",
            ));
        }

        // 3. Operation-specific allowlist and parameter validation
        self.validate_operation(&request.operation)
    }

    fn validate_operation(&self, operation: &PrivilegedOperation) -> Result<(), HelperError> {
        match operation {
            PrivilegedOperation::ServiceControl {
                service_name,
                action: _,
            } => {
                self.validate_service_name(service_name)?;
                Ok(())
            }

            PrivilegedOperation::ServiceInstall {
                service_name,
                display_name,
                binary_path,
                arguments,
                auto_start: _,
            } => {
                self.validate_service_name(service_name)?;

                if display_name.trim().is_empty()
                    || display_name.len() > 128
                    || display_name.chars().any(char::is_control)
                {
                    return Err(HelperError::new(
                        HelperErrorCode::InvalidArguments,
                        "Display name must be between 1 and 128 non-control characters",
                    ));
                }

                self.validate_executable_path(binary_path)?;
                self.validate_arguments(arguments)?;

                Ok(())
            }

            PrivilegedOperation::ServiceUninstall { service_name } => {
                self.validate_service_name(service_name)?;
                Ok(())
            }

            PrivilegedOperation::ProvisionBundledCaddy { auto_start: _ }
            | PrivilegedOperation::RemoveManagedCaddyFiles => Ok(()),

            PrivilegedOperation::FirewallApply {
                rule_id,
                display_name,
                direction: _,
                action: _,
                protocol: _,
                port,
                profile: _,
                profiles,
                remote_ips,
            } => {
                if profiles.len() > 4 {
                    return Err(HelperError::new(
                        HelperErrorCode::InvalidArguments,
                        "Firewall rule cannot specify more than 4 profile entries",
                    ));
                }
                self.validate_firewall_rule_params(rule_id, display_name, *port, remote_ips)
            }

            PrivilegedOperation::FirewallApplyBatch { rules } => {
                if rules.is_empty() || rules.len() > 16 {
                    return Err(HelperError::new(
                        HelperErrorCode::InvalidArguments,
                        "Firewall batch must contain between 1 and 16 rules",
                    ));
                }
                for spec in rules {
                    if spec.profiles.len() > 4 {
                        return Err(HelperError::new(
                            HelperErrorCode::InvalidArguments,
                            "Firewall rule cannot specify more than 4 profile entries",
                        ));
                    }
                    self.validate_firewall_rule_params(
                        &spec.rule_id,
                        &spec.display_name,
                        spec.port,
                        &spec.remote_ips,
                    )?;
                }
                Ok(())
            }

            PrivilegedOperation::FirewallRemove { rule_id } => {
                self.validate_identifier("Rule ID", rule_id)?;
                Ok(())
            }

            PrivilegedOperation::ServiceSecretDeliver {
                service_name,
                secret_id,
                env_var_name,
                payload,
            } => {
                self.validate_service_name(service_name)?;
                self.validate_identifier("Secret ID", secret_id)?;

                if payload.is_empty() || payload.len() > 65536 {
                    return Err(HelperError::new(
                        HelperErrorCode::InvalidArguments,
                        "Secret payload size must be between 1 and 65536 bytes",
                    ));
                }

                if let Some(env_var) = env_var_name {
                    self.validate_env_var_name(env_var)?;
                    let payload_str = std::str::from_utf8(payload).map_err(|_| {
                        HelperError::new(
                            HelperErrorCode::InvalidArguments,
                            "Secret payload mapped to env_var_name must be valid UTF-8",
                        )
                    })?;
                    if payload_str.contains('\n')
                        || payload_str.contains('\r')
                        || payload_str.contains('\0')
                    {
                        return Err(HelperError::new(
                            HelperErrorCode::InvalidArguments,
                            "Secret payload mapped to env_var_name cannot contain newlines or NUL bytes",
                        ));
                    }
                }

                Ok(())
            }

            PrivilegedOperation::ServiceSecretRevoke {
                service_name,
                secret_id,
            } => {
                self.validate_service_name(service_name)?;
                self.validate_identifier("Secret ID", secret_id)?;
                Ok(())
            }

            PrivilegedOperation::ServiceSecretQuery {
                service_name,
                secret_id,
            } => {
                self.validate_service_name(service_name)?;
                self.validate_identifier("Secret ID", secret_id)?;
                Ok(())
            }
        }
    }

    fn validate_firewall_rule_params(
        &self,
        rule_id: &str,
        display_name: &str,
        port: u16,
        remote_ips: &[String],
    ) -> Result<(), HelperError> {
        self.validate_identifier("Rule ID", rule_id)?;

        if display_name.trim().is_empty()
            || display_name.len() > 128
            || display_name.chars().any(char::is_control)
        {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Rule display name must be between 1 and 128 non-control characters",
            ));
        }

        if port == 0 {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Port 0 is invalid for firewall rules",
            ));
        }

        for ip_str in remote_ips {
            self.validate_ip_or_cidr(ip_str)?;
        }

        Ok(())
    }

    fn validate_service_name(&self, name: &str) -> Result<(), HelperError> {
        if name != name.trim() {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Service name cannot contain leading or trailing whitespace",
            ));
        }
        let is_allowed = ALLOWED_SERVICES
            .iter()
            .any(|s| s.eq_ignore_ascii_case(name));
        if !is_allowed {
            return Err(HelperError::new(
                HelperErrorCode::DisallowedOperation,
                format!(
                    "Service '{name}' is not in the privileged allowlist ({ALLOWED_SERVICES:?})"
                ),
            ));
        }
        Ok(())
    }

    fn validate_identifier(&self, label: &str, id: &str) -> Result<(), HelperError> {
        if id != id.trim() {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("{label} cannot contain leading or trailing whitespace"),
            ));
        }
        if id.is_empty() || id.len() > 64 {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("{label} must be between 1 and 64 characters"),
            ));
        }

        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("{label} '{id}' contains disallowed characters (only alphanumeric, '-' and '_' allowed)"),
            ));
        }

        Ok(())
    }

    fn validate_executable_path(&self, path: &Path) -> Result<(), HelperError> {
        if !path.is_absolute() {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("Binary path must be absolute: '{}'", path.display()),
            ));
        }

        let raw_display = path.to_string_lossy();
        if raw_display.chars().any(char::is_control) || raw_display.contains('"') {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Binary path cannot contain control characters or quotes",
            ));
        }

        let path_str = raw_display.to_lowercase();

        // Reject path traversal components
        if path_str.contains("..") {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Binary path cannot contain '..' components",
            ));
        }

        // Defend against running binaries from temporary or user-owned directories
        if path_str.contains("/tmp/")
            || path_str.contains("\\tmp\\")
            || path_str.contains("/var/tmp/")
            || path_str.contains("\\temp\\")
            || path_str.contains("\\appdata\\")
            || path_str.contains("\\users\\")
            || path_str.contains("/home/")
            || path_str.starts_with("/tmp")
        {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Binary execution from temporary or user-owned directories is forbidden",
            ));
        }

        let file_name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
            HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Binary path must end with an executable filename",
            )
        })?;

        #[cfg(target_os = "windows")]
        {
            if !file_name.eq_ignore_ascii_case("caddy.exe") {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!("Windows service binary must be 'caddy.exe', got '{file_name}'"),
                ));
            }
            let normalized = path_str.replace('/', "\\");
            let mut allowed_prefixes = vec![
                "c:\\program files\\".to_string(),
                "c:\\program files (x86)\\".to_string(),
                "c:\\programdata\\chocolatey\\".to_string(),
                "c:\\windows\\system32\\".to_string(),
            ];
            for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
                if let Ok(val) = std::env::var(env_key) {
                    let mut p = val.trim_end_matches(['\\', '/']).to_lowercase();
                    p.push('\\');
                    allowed_prefixes.push(p);
                }
            }
            if !allowed_prefixes
                .iter()
                .any(|prefix| normalized.starts_with(prefix))
            {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!(
                        "Windows service binary '{}' must reside in an allowlisted system directory",
                        path.display()
                    ),
                ));
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            if file_name != "caddy" {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!("Service binary must be 'caddy', got '{file_name}'"),
                ));
            }
            const UNIX_ALLOWED_PREFIXES: &[&str] = &[
                "/usr/bin/",
                "/usr/sbin/",
                "/usr/local/bin/",
                "/usr/local/sbin/",
                "/opt/",
                "/snap/",
            ];
            if !UNIX_ALLOWED_PREFIXES
                .iter()
                .any(|prefix| path_str.starts_with(prefix))
            {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!(
                        "Service binary '{}' must reside in an allowlisted system directory",
                        path.display()
                    ),
                ));
            }
        }

        // Reject symlinks across all existing path ancestors as well as the binary itself
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(ancestor) {
                if meta.file_type().is_symlink() {
                    return Err(HelperError::new(
                        HelperErrorCode::InvalidArguments,
                        format!(
                            "Symlink path components are forbidden for service binaries ('{}')",
                            ancestor.display()
                        ),
                    ));
                }
            }
        }

        Ok(())
    }

    fn validate_arguments(&self, args: &[String]) -> Result<(), HelperError> {
        #[cfg(target_os = "windows")]
        const FORBIDDEN_CHARS: &[char] = &[
            '|', '&', ';', '$', '>', '<', '`', '\n', '\r', '\0', '"', '\'', '%',
        ];
        #[cfg(not(target_os = "windows"))]
        const FORBIDDEN_CHARS: &[char] = &[
            '|', '&', ';', '$', '>', '<', '`', '\n', '\r', '\0', '"', '\'', '\\', '%',
        ];

        if args.len() > 32 {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Too many service arguments (maximum 32)",
            ));
        }

        for arg in args {
            if arg.is_empty() || arg.len() > 512 {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    "Service argument must be between 1 and 512 characters",
                ));
            }
            if arg == "--" {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    "Standalone '--' argument separator is forbidden",
                ));
            }
            if arg
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || FORBIDDEN_CHARS.contains(&c))
            {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!("Command argument '{arg}' contains dangerous characters"),
                ));
            }
        }
        Ok(())
    }

    fn validate_ip_or_cidr(&self, s: &str) -> Result<(), HelperError> {
        let clean = s.trim();

        // Check plain IP
        if IpAddr::from_str(clean).is_ok() {
            return Ok(());
        }

        // Check CIDR: <ip>/<prefix> or dotted IPv4 netmask from Windows Firewall COM
        if let Some((ip_part, prefix_part)) = clean.split_once('/') {
            let ip_clean = ip_part.trim();
            let mask_clean = prefix_part.trim();
            if let Ok(ip) = IpAddr::from_str(ip_clean) {
                if let (IpAddr::V4(_), Ok(mask_v4)) = (ip, std::net::Ipv4Addr::from_str(mask_clean))
                {
                    let bits = u32::from(mask_v4);
                    if bits.leading_ones() + bits.trailing_zeros() == 32 {
                        return Ok(());
                    }
                }
                if let Ok(prefix) = mask_clean.parse::<u8>() {
                    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
                    if prefix <= max_prefix {
                        return Ok(());
                    }
                }
            }
        }

        Err(HelperError::new(
            HelperErrorCode::InvalidArguments,
            format!("Invalid IP or CIDR specification: '{s}'"),
        ))
    }

    fn validate_env_var_name(&self, name: &str) -> Result<(), HelperError> {
        let clean = name.trim();
        if clean.is_empty() || clean.len() > 64 {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                "Environment variable name must be between 1 and 64 characters",
            ));
        }

        if !clean
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("Environment variable name '{name}' must contain only uppercase alphanumeric characters and '_'"),
            ));
        }

        if clean.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(HelperError::new(
                HelperErrorCode::InvalidArguments,
                format!("Environment variable name '{name}' cannot start with a digit"),
            ));
        }

        Ok(())
    }
}
