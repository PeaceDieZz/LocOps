use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

use locops_core::domain::config_history::redact_route_sensitive_headers;
use locops_core::domain::{AppError, ConfigDiagnostic, DiagnosticSeverity, Route};
use locops_core::ports::ValidationOutcome;

use crate::caddy::{run_command_with_timeout, DEFAULT_CADDY_CLI_TIMEOUT};

use super::generator::CaddyConfigGenerator;
use super::policy::PrivateTempConfigFile;

/// Pre-flight validator for candidate configurations.
#[derive(Debug, Default)]
pub struct CaddyConfigValidator;

impl CaddyConfigValidator {
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Validates candidate routes through structural checks and optional `caddy validate` invocation.
    pub fn validate(
        &self,
        routes: &[Route],
        caddy_binary: Option<&Path>,
    ) -> Result<ValidationOutcome, AppError> {
        let mut seen_domains = HashSet::new();
        let mut diagnostics = Vec::new();
        let mut structured = Vec::new();

        let mut sorted_routes: Vec<&Route> = routes.iter().collect();
        sorted_routes.sort_by(|a, b| {
            a.domain
                .as_str()
                .cmp(b.domain.as_str())
                .then_with(|| a.id.0.cmp(&b.id.0))
        });

        for route in sorted_routes {
            let domain_str = route.domain.to_string();

            if domain_str.is_empty() {
                let msg = "Domain name must not be empty".to_string();
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: None,
                });
            }

            if !seen_domains.insert(domain_str.clone()) {
                let msg = format!(
                    "Duplicate domain collision detected in candidate routes: '{domain_str}'"
                );
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: Some(domain_str.clone()),
                });
            }

            if route.target.port() == 0 {
                let msg = format!("Invalid upstream target port 0 for route '{domain_str}'");
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: Some(route.target.address()),
                });
            }

            if !locops_core::domain::is_valid_safe_target_host(route.target.host()) {
                let msg = format!(
                    "Unsafe or malformed upstream target host '{}' for route '{domain_str}'",
                    route.target.host()
                );
                diagnostics.push(msg.clone());
                structured.push(ConfigDiagnostic {
                    severity: DiagnosticSeverity::Error,
                    message: msg,
                    line: None,
                    directive: Some(route.target.host().to_string()),
                });
            }

            for header in &route.custom_headers {
                if let Err(err) = header.validate() {
                    let msg = format!("Unsafe header rule on route '{domain_str}': {err}");
                    diagnostics.push(msg.clone());
                    structured.push(ConfigDiagnostic {
                        severity: DiagnosticSeverity::Error,
                        message: msg,
                        line: None,
                        directive: Some(header.name.clone()),
                    });
                }
            }
        }

        // If structural errors exist, return immediately before running external processes
        if !diagnostics.is_empty() {
            return Ok(ValidationOutcome {
                is_valid: false,
                diagnostics,
                structured_diagnostics: structured,
            });
        }

        // Optional process execution probe: run `caddy validate` if binary exists.
        // Always redact sensitive route headers before writing temporary validation input.
        if let Some(bin_path) = caddy_binary {
            if bin_path.exists() {
                let generator = CaddyConfigGenerator::new();
                let redacted_routes: Vec<Route> =
                    routes.iter().map(redact_route_sensitive_headers).collect();
                let caddyfile_content = generator.generate_caddyfile(&redacted_routes, &[]);

                if let Ok(temp_file) = PrivateTempConfigFile::create(
                    "locops-val",
                    "caddyfile",
                    caddyfile_content.as_bytes(),
                ) {
                    let mut cmd = Command::new(bin_path);
                    #[cfg(target_os = "windows")]
                    {
                        use std::os::windows::process::CommandExt;
                        cmd.creation_flags(0x0800_0000);
                    }
                    cmd.arg("validate")
                        .arg("--adapter")
                        .arg("caddyfile")
                        .arg("--config")
                        .arg(temp_file.path());
                    let child_res = run_command_with_timeout(&mut cmd, DEFAULT_CADDY_CLI_TIMEOUT);
                    drop(temp_file);

                    match child_res {
                        Ok(output) if !output.status.success() => {
                            let stderr_text = String::from_utf8_lossy(&output.stderr);
                            let clean_err = stderr_text.trim();
                            let msg = format!("Caddy validate CLI rejected candidate: {clean_err}");
                            diagnostics.push(msg.clone());
                            structured.push(ConfigDiagnostic {
                                severity: DiagnosticSeverity::Error,
                                message: msg,
                                line: None,
                                directive: None,
                            });
                            return Ok(ValidationOutcome {
                                is_valid: false,
                                diagnostics,
                                structured_diagnostics: structured,
                            });
                        }
                        Err(e) => {
                            let msg = format!("Caddy validate execution failed: {e}");
                            diagnostics.push(msg.clone());
                            structured.push(ConfigDiagnostic {
                                severity: DiagnosticSeverity::Warning,
                                message: msg,
                                line: None,
                                directive: None,
                            });
                        }
                        Ok(_) => {}
                    }
                }
            }
        }

        Ok(ValidationOutcome::success())
    }
}
