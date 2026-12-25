use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use locops_core::current_epoch_s;
use locops_core::domain::config_history::{
    redact_caddyfile_sensitive_headers, redact_preserved_directive,
};
use locops_core::domain::{
    AppError, CaddyConfigImportPreview, CaddyConfigInspection, CaddyConfigSourceFormat,
    ConfigDiagnostic, DiagnosticSeverity, GatewayConfigSnapshot, GatewayManagementMode,
    RollbackOutcome, Route, TlsMode,
};
use locops_core::ports::{ApplyOutcome, ValidationOutcome};

use crate::caddy::admin_client::{CaddyAdminClientPort, DEFAULT_ADMIN_ENDPOINT};
use crate::caddy::{run_command_with_timeout, DEFAULT_CADDY_CLI_TIMEOUT};

use super::generator::{
    collect_unique_load_pem_entries, compute_routes_hash, generate_caddy_json_with_pem,
    CaddyConfigGenerator,
};
use super::parser::{CaddyConfigParser, MAX_CONFIG_IMPORT_BYTES};
use super::policy::{
    redact_caddy_json_secrets, validate_caddy_admin_listen_policy, CustomTlsPemPair,
    PrivateTempConfigFile,
};
use super::validator::CaddyConfigValidator;

/// Orchestration service for Caddy configuration inspection, import, validation, apply, and rollback.
#[derive(Debug)]
pub struct CaddyConfigService {
    parser: CaddyConfigParser,
    generator: CaddyConfigGenerator,
    validator: CaddyConfigValidator,
    admin_client: Arc<dyn CaddyAdminClientPort>,
}

impl CaddyConfigService {
    #[must_use]
    pub fn new(admin_client: Arc<dyn CaddyAdminClientPort>) -> Self {
        Self {
            parser: CaddyConfigParser::new(),
            generator: CaddyConfigGenerator::new(),
            validator: CaddyConfigValidator::new(),
            admin_client,
        }
    }

    /// Inspects the active Caddy configuration.
    pub fn inspect(
        &self,
        endpoint: Option<&str>,
        raw_caddyfile: Option<&str>,
    ) -> Result<CaddyConfigInspection, AppError> {
        let ep = endpoint.unwrap_or(DEFAULT_ADMIN_ENDPOINT);

        // If raw Caddyfile is provided directly, inspect it
        if let Some(caddyfile) = raw_caddyfile {
            let (routes, unmanaged, diagnostics) = self.parser.parse_caddyfile(caddyfile);
            let is_valid = !diagnostics
                .iter()
                .any(|d| d.severity == DiagnosticSeverity::Error);
            let redacted_raw = redact_caddyfile_sensitive_headers(caddyfile);
            let redacted_unmanaged: Vec<String> = unmanaged
                .into_iter()
                .map(|d| redact_preserved_directive(&d))
                .collect();

            return Ok(CaddyConfigInspection {
                mode: if redacted_unmanaged.is_empty() {
                    GatewayManagementMode::LocOpsManaged
                } else {
                    GatewayManagementMode::Hybrid
                },
                raw_content: Some(redacted_raw),
                format: CaddyConfigSourceFormat::Caddyfile,
                discovered_routes: routes,
                unmanaged_directives: redacted_unmanaged,
                is_valid,
                diagnostics,
            });
        }

        // Otherwise query Admin API JSON configuration
        match self.admin_client.get_active_config_json(ep, 2000) {
            Ok(Some(json_str)) => {
                let safe_json = redact_caddy_json_secrets(&json_str);
                let (routes, unmanaged, diagnostics) = self.parser.parse_caddy_json(&safe_json);
                let is_valid = !diagnostics
                    .iter()
                    .any(|d| d.severity == DiagnosticSeverity::Error);

                Ok(CaddyConfigInspection {
                    mode: if unmanaged.is_empty() {
                        GatewayManagementMode::LocOpsManaged
                    } else {
                        GatewayManagementMode::ExternallyManaged
                    },
                    raw_content: Some(safe_json),
                    format: CaddyConfigSourceFormat::Json,
                    discovered_routes: routes,
                    unmanaged_directives: unmanaged,
                    is_valid,
                    diagnostics,
                })
            }
            Ok(None) => Ok(CaddyConfigInspection {
                mode: GatewayManagementMode::LocOpsManaged,
                raw_content: None,
                format: CaddyConfigSourceFormat::Caddyfile,
                discovered_routes: Vec::new(),
                unmanaged_directives: Vec::new(),
                is_valid: true,
                diagnostics: Vec::new(),
            }),
            Err(e) => Ok(CaddyConfigInspection {
                mode: GatewayManagementMode::LocOpsManaged,
                raw_content: None,
                format: CaddyConfigSourceFormat::Caddyfile,
                discovered_routes: Vec::new(),
                unmanaged_directives: Vec::new(),
                is_valid: false,
                diagnostics: vec![ConfigDiagnostic {
                    severity: DiagnosticSeverity::Warning,
                    message: format!("Could not inspect active Caddy configuration: {e}"),
                    line: None,
                    directive: None,
                }],
            }),
        }
    }

    /// Previews an external configuration import before committing changes.
    pub fn preview_import(
        &self,
        content: &str,
        format: CaddyConfigSourceFormat,
    ) -> Result<CaddyConfigImportPreview, AppError> {
        let (routes, preserved, parse_diagnostics) = match format {
            CaddyConfigSourceFormat::Caddyfile => self.parser.parse_caddyfile(content),
            CaddyConfigSourceFormat::Json => self.parser.parse_caddy_json(content),
        };

        let validation = self.validator.validate(&routes, None)?;
        let mut all_diagnostics = validation.diagnostics;
        let mut structured = validation.structured_diagnostics;

        if let Err(policy_err) = validate_caddy_admin_listen_policy(content, format) {
            all_diagnostics.push(policy_err.message.clone());
            structured.push(ConfigDiagnostic {
                severity: DiagnosticSeverity::Error,
                message: policy_err.message,
                line: None,
                directive: Some("admin".to_string()),
            });
        }

        for d in parse_diagnostics {
            all_diagnostics.push(d.message.clone());
            structured.push(d);
        }

        let is_valid = !structured
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error);

        let candidate_hash = compute_routes_hash(&routes);

        Ok(CaddyConfigImportPreview {
            source_format: format,
            total_routes_found: routes.len(),
            imported_routes: routes,
            preserved_directives: preserved,
            unsupported_directives: Vec::new(),
            validation: ValidationOutcome {
                is_valid,
                diagnostics: all_diagnostics,
                structured_diagnostics: structured,
            },
            candidate_hash,
        })
    }

    /// Generates valid Caddyfile from routes and preserved directives.
    #[must_use]
    pub fn generate_caddyfile(&self, routes: &[Route], preserved_directives: &[String]) -> String {
        self.generator
            .generate_caddyfile(routes, preserved_directives)
    }

    /// Generates valid Caddyfile with explicit custom certificate paths.
    #[must_use]
    pub fn generate_caddyfile_with_custom_certs(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_certs: &HashMap<String, (String, String)>,
    ) -> String {
        self.generator.generate_caddyfile_with_custom_certs(
            routes,
            preserved_directives,
            custom_certs,
        )
    }

    /// Dry-run validates a candidate route set.
    pub fn validate_candidate(
        &self,
        routes: &[Route],
        binary_path: Option<&Path>,
    ) -> Result<ValidationOutcome, AppError> {
        self.validator.validate(routes, binary_path)
    }

    /// Atomically applies candidate routes with pre-snapshot history and automated rollback on failure.
    pub fn apply(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        endpoint: &str,
        binary_path: Option<&Path>,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<ApplyOutcome, AppError> {
        self.apply_with_custom_certs(
            routes,
            preserved_directives,
            &HashMap::new(),
            endpoint,
            binary_path,
            history,
            active_snapshot,
        )
    }

    fn render_payload_with_pems(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_cert_pems: &HashMap<String, CustomTlsPemPair>,
        endpoint: &str,
    ) -> (String, &'static str, bool) {
        let uses_custom_pems = routes.iter().any(|r| {
            r.tls_mode == TlsMode::CustomCert && custom_cert_pems.contains_key(r.domain.as_str())
        });
        if !uses_custom_pems {
            return (
                self.generate_caddyfile(routes, preserved_directives),
                "text/caddyfile",
                false,
            );
        }

        if !preserved_directives.is_empty() {
            // Adapt hybrid Caddyfile without file paths, then inject in-memory load_pem certs.
            let adapt_caddyfile = self.generate_caddyfile(routes, preserved_directives);
            if let Ok(adapted_json) =
                self.admin_client
                    .adapt_caddyfile(endpoint, &adapt_caddyfile, 2500)
            {
                if let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&adapted_json) {
                    let pem_entries = collect_unique_load_pem_entries(routes, custom_cert_pems);
                    if !pem_entries.is_empty() {
                        if let Some(root_obj) = root.as_object_mut() {
                            let apps_val = root_obj
                                .entry("apps")
                                .or_insert_with(|| serde_json::json!({}));
                            if let Some(apps_obj) = apps_val.as_object_mut() {
                                let tls_val = apps_obj
                                    .entry("tls")
                                    .or_insert_with(|| serde_json::json!({}));
                                if let Some(tls_obj) = tls_val.as_object_mut() {
                                    let certs_val = tls_obj
                                        .entry("certificates")
                                        .or_insert_with(|| serde_json::json!({}));
                                    if let Some(certs_obj) = certs_val.as_object_mut() {
                                        certs_obj.insert(
                                            "load_pem".to_string(),
                                            serde_json::Value::Array(pem_entries),
                                        );
                                    }
                                }
                            }
                        }
                        if let Ok(serialized) = serde_json::to_string(&root) {
                            return (serialized, "application/json", true);
                        }
                    }
                }
            }
        }

        (
            generate_caddy_json_with_pem(routes, custom_cert_pems),
            "application/json",
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_or_rollback_load(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        endpoint: &str,
        start_time: SystemTime,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
        previous_snapshot: GatewayConfigSnapshot,
        load_result: Result<(), AppError>,
        mut rollback_payload: String,
        rollback_content_type: &'static str,
        zeroize_rollback: bool,
    ) -> Result<ApplyOutcome, AppError> {
        match load_result {
            Ok(()) => {
                let snapshot_id = format!("snap-{}", Uuid::new_v4());
                let now = current_epoch_s();
                *active_snapshot = GatewayConfigSnapshot {
                    id: snapshot_id.clone(),
                    timestamp_epoch_s: now,
                    routes: routes.to_vec(),
                    config_hash: compute_routes_hash(routes),
                    mode: if preserved_directives.is_empty() {
                        GatewayManagementMode::LocOpsManaged
                    } else {
                        GatewayManagementMode::Hybrid
                    },
                };

                let elapsed = SystemTime::now()
                    .duration_since(start_time)
                    .unwrap_or_default()
                    .as_millis() as u64;

                Ok(ApplyOutcome::success_with_snapshot(
                    routes.len(),
                    snapshot_id,
                    elapsed,
                ))
            }
            Err(load_err) => {
                tracing::warn!(
                    "Caddy configuration apply failed: {load_err}; executing automatic rollback to snapshot '{}'",
                    previous_snapshot.id
                );

                let rb_result = self.admin_client.load_config(
                    endpoint,
                    &rollback_payload,
                    rollback_content_type,
                    3500,
                );
                if zeroize_rollback {
                    rollback_payload.zeroize();
                }

                history.pop();

                match rb_result {
                    Ok(()) => Ok(ApplyOutcome::failure(format!(
                        "Failed to load candidate into Caddy: {load_err}. Automatically rolled back to previous snapshot '{}'",
                        previous_snapshot.id
                    ))),
                    Err(rb_err) => Err(AppError::gateway(format!(
                        "Failed to load candidate into Caddy ({load_err}) AND automatic rollback to snapshot '{}' failed ({rb_err})",
                        previous_snapshot.id
                    ))),
                }
            }
        }
    }

    /// Atomically applies candidate routes (with custom cert paths) and automated rollback on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_with_custom_certs(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_certs: &HashMap<String, (String, String)>,
        endpoint: &str,
        binary_path: Option<&Path>,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<ApplyOutcome, AppError> {
        let start_time = SystemTime::now();

        let val = self.validate_candidate(routes, binary_path)?;
        if !val.is_valid {
            return Ok(ApplyOutcome::failure(format!(
                "Candidate configuration validation failed: {}",
                val.diagnostics.join("; ")
            )));
        }

        let previous_snapshot = active_snapshot.clone();
        history.push(previous_snapshot.clone());

        let active_listen = self.detect_active_non_default_admin_listen(endpoint);
        let caddyfile = ensure_caddyfile_preserves_admin_listen(
            &self.generate_caddyfile_with_custom_certs(routes, preserved_directives, custom_certs),
            active_listen.as_deref(),
        );
        let load_res = self
            .admin_client
            .load_config(endpoint, &caddyfile, "text/caddyfile", 3500);
        let rollback_caddyfile = ensure_caddyfile_preserves_admin_listen(
            &self.generate_caddyfile_with_custom_certs(
                &previous_snapshot.routes,
                preserved_directives,
                custom_certs,
            ),
            active_listen.as_deref(),
        );

        self.commit_or_rollback_load(
            routes,
            preserved_directives,
            endpoint,
            start_time,
            history,
            active_snapshot,
            previous_snapshot,
            load_res,
            rollback_caddyfile,
            "text/caddyfile",
            false,
        )
    }

    /// Atomically applies candidate routes using in-memory `tls.certificates.load_pem` JSON delivery
    /// whenever custom TLS certificates are bound (avoiding service-account filesystem ACL issues).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_with_custom_cert_pems(
        &self,
        routes: &[Route],
        preserved_directives: &[String],
        custom_cert_pems: &HashMap<String, CustomTlsPemPair>,
        endpoint: &str,
        binary_path: Option<&Path>,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<ApplyOutcome, AppError> {
        let start_time = SystemTime::now();

        let val = self.validate_candidate(routes, binary_path)?;
        if !val.is_valid {
            return Ok(ApplyOutcome::failure(format!(
                "Candidate configuration validation failed: {}",
                val.diagnostics.join("; ")
            )));
        }

        let previous_snapshot = active_snapshot.clone();
        history.push(previous_snapshot.clone());

        let active_listen = self.detect_active_non_default_admin_listen(endpoint);
        let (mut payload, content_type, zeroize_payload) =
            self.render_payload_with_pems(routes, preserved_directives, custom_cert_pems, endpoint);
        let adjusted_payload =
            ensure_payload_preserves_admin_listen(&payload, content_type, active_listen.as_deref());
        if zeroize_payload {
            payload.zeroize();
        }
        let mut adjusted_payload = adjusted_payload;
        let load_res =
            self.admin_client
                .load_config(endpoint, &adjusted_payload, content_type, 3500);
        if zeroize_payload {
            adjusted_payload.zeroize();
        }

        let (mut rb_raw, rb_content_type, rb_zeroize) = self.render_payload_with_pems(
            &previous_snapshot.routes,
            preserved_directives,
            custom_cert_pems,
            endpoint,
        );
        let rb_payload = ensure_payload_preserves_admin_listen(
            &rb_raw,
            rb_content_type,
            active_listen.as_deref(),
        );
        if rb_zeroize {
            rb_raw.zeroize();
        }

        self.commit_or_rollback_load(
            routes,
            preserved_directives,
            endpoint,
            start_time,
            history,
            active_snapshot,
            previous_snapshot,
            load_res,
            rb_payload,
            rb_content_type,
            rb_zeroize,
        )
    }

    /// Rolls back configuration to a previous snapshot by ID or last-known-good.
    pub fn rollback(
        &self,
        endpoint: &str,
        snapshot_id: Option<&str>,
        preserved_directives: &[String],
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<RollbackOutcome, AppError> {
        self.rollback_with_custom_certs(
            endpoint,
            snapshot_id,
            preserved_directives,
            &HashMap::new(),
            history,
            active_snapshot,
        )
    }

    /// Rolls back configuration with custom certificate path mappings preserved.
    pub fn rollback_with_custom_certs(
        &self,
        endpoint: &str,
        snapshot_id: Option<&str>,
        preserved_directives: &[String],
        custom_certs: &HashMap<String, (String, String)>,
        history: &mut Vec<GatewayConfigSnapshot>,
        active_snapshot: &mut GatewayConfigSnapshot,
    ) -> Result<RollbackOutcome, AppError> {
        let target_snapshot = if let Some(id) = snapshot_id {
            history
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .ok_or_else(|| {
                    AppError::not_found(format!(
                        "snapshot '{id}' not found in Caddy provider history"
                    ))
                })?
        } else {
            history.pop().ok_or_else(|| {
                AppError::not_found(
                    "no previous snapshot available for rollback in Caddy provider".to_string(),
                )
            })?
        };

        let active_listen = self.detect_active_non_default_admin_listen(endpoint);
        // Render restored Caddyfile (preserving custom certs and active non-default admin listen)
        let restored_caddyfile = ensure_caddyfile_preserves_admin_listen(
            &self.generate_caddyfile_with_custom_certs(
                &target_snapshot.routes,
                preserved_directives,
                custom_certs,
            ),
            active_listen.as_deref(),
        );
        self.admin_client
            .load_config(endpoint, &restored_caddyfile, "text/caddyfile", 3500)
            .map_err(|e| {
                AppError::gateway(format!(
                    "failed to push restored configuration to Caddy Admin API: {e}"
                ))
            })?;

        let restored_id = target_snapshot.id.clone();
        let restored_count = target_snapshot.routes.len();
        *active_snapshot = target_snapshot;

        Ok(RollbackOutcome::success(restored_id, restored_count))
    }

    /// Converts a configuration string between `Caddyfile` and `JSON` formats safely.
    pub fn convert_config_format(
        &self,
        content: &str,
        from_format: CaddyConfigSourceFormat,
        to_format: CaddyConfigSourceFormat,
        endpoint: &str,
        binary_path: Option<&Path>,
    ) -> Result<ConfigConversionResult, AppError> {
        self.convert_config_format_with_cert_hints(
            content,
            from_format,
            to_format,
            endpoint,
            binary_path,
            &HashMap::new(),
        )
    }

    /// Converts a configuration string between `Caddyfile` and `JSON` formats safely,
    /// using optional domain-to-(cert, key) hints for reconstructing `CustomCert` directives.
    pub fn convert_config_format_with_cert_hints(
        &self,
        content: &str,
        from_format: CaddyConfigSourceFormat,
        to_format: CaddyConfigSourceFormat,
        endpoint: &str,
        binary_path: Option<&Path>,
        domain_cert_hints: &HashMap<String, (String, String)>,
    ) -> Result<ConfigConversionResult, AppError> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(AppError::validation(
                "Configuration content cannot be empty",
            ));
        }
        if content.len() > MAX_CONFIG_IMPORT_BYTES {
            return Err(AppError::validation(format!(
                "Configuration exceeds maximum allowed size of {} bytes",
                MAX_CONFIG_IMPORT_BYTES
            )));
        }

        if from_format == to_format {
            if to_format == CaddyConfigSourceFormat::Json {
                let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
                    AppError::validation(format!("Malformed Caddy JSON configuration: {e}"))
                })?;
                let formatted = serde_json::to_string_pretty(&val)
                    .map_err(|e| AppError::internal(format!("Failed formatting JSON: {e}")))?;
                return Ok(ConfigConversionResult {
                    converted_content: formatted,
                    target_format: to_format,
                    warnings: Vec::new(),
                    has_lossy_blocks: false,
                    used_offline_fallback: false,
                });
            }
            return Ok(ConfigConversionResult {
                converted_content: content.to_string(),
                target_format: to_format,
                warnings: Vec::new(),
                has_lossy_blocks: false,
                used_offline_fallback: false,
            });
        }

        validate_caddy_admin_listen_policy(trimmed, from_format)?;

        match (from_format, to_format) {
            (CaddyConfigSourceFormat::Caddyfile, CaddyConfigSourceFormat::Json) => {
                // 1. Prefer live Caddy Admin API `/adapt` (lossless official adapter)
                match self.admin_client.adapt_caddyfile(endpoint, content, 2500) {
                    Ok(adapted_json) => {
                        return Ok(ConfigConversionResult {
                            converted_content: adapted_json,
                            target_format: CaddyConfigSourceFormat::Json,
                            warnings: Vec::new(),
                            has_lossy_blocks: false,
                            used_offline_fallback: false,
                        });
                    }
                    Err(err)
                        if matches!(
                            err.category,
                            locops_core::domain::app_error::ErrorCategory::Validation
                        ) =>
                    {
                        return Err(err);
                    }
                    Err(_) => {
                        // Admin API unreachable or returned non-validation error; try CLI binary next
                    }
                }

                // 2. Fallback to `caddy adapt --adapter caddyfile` when binary is available
                if let Some(bin_path) = binary_path {
                    if bin_path.exists() {
                        if let Ok(temp_file) = PrivateTempConfigFile::create(
                            "locops-adapt",
                            "caddyfile",
                            content.as_bytes(),
                        ) {
                            let mut cmd = Command::new(bin_path);
                            #[cfg(target_os = "windows")]
                            {
                                use std::os::windows::process::CommandExt;
                                cmd.creation_flags(0x0800_0000);
                            }
                            cmd.arg("adapt")
                                .arg("--adapter")
                                .arg("caddyfile")
                                .arg("--config")
                                .arg(temp_file.path());
                            let out_res =
                                run_command_with_timeout(&mut cmd, DEFAULT_CADDY_CLI_TIMEOUT);
                            drop(temp_file);

                            if let Ok(output) = out_res {
                                if output.status.success() {
                                    let stdout =
                                        String::from_utf8_lossy(&output.stdout).to_string();
                                    let formatted =
                                        serde_json::from_str::<serde_json::Value>(&stdout)
                                            .ok()
                                            .and_then(|v| serde_json::to_string_pretty(&v).ok())
                                            .unwrap_or(stdout);
                                    return Ok(ConfigConversionResult {
                                        converted_content: formatted,
                                        target_format: CaddyConfigSourceFormat::Json,
                                        warnings: Vec::new(),
                                        has_lossy_blocks: false,
                                        used_offline_fallback: false,
                                    });
                                } else {
                                    let stderr_text =
                                        String::from_utf8_lossy(&output.stderr).trim().to_string();
                                    return Err(AppError::validation(format!(
                                        "Caddy adapt syntax error: {stderr_text}"
                                    )));
                                }
                            }
                        }
                    }
                }

                // 3. Deterministic structured offline parser fallback
                let (converted_json, mut extra_warnings, has_lossy) =
                    crate::caddy::converter::convert_caddyfile_to_json_offline(content)?;
                let mut warnings = vec![
                    "Converted offline without a running Caddy process; review any lossy warnings before applying."
                        .to_string(),
                ];
                warnings.append(&mut extra_warnings);

                Ok(ConfigConversionResult {
                    converted_content: converted_json,
                    target_format: CaddyConfigSourceFormat::Json,
                    warnings,
                    has_lossy_blocks: has_lossy,
                    used_offline_fallback: true,
                })
            }
            (CaddyConfigSourceFormat::Json, CaddyConfigSourceFormat::Caddyfile) => {
                let root: serde_json::Value = serde_json::from_str(trimmed)
                    .map_err(|e| AppError::validation(format!("Invalid Caddy JSON syntax: {e}")))?;
                let (rendered, warnings) =
                    crate::caddy::converter::convert_json_to_caddyfile_with_cert_hints(
                        &root,
                        domain_cert_hints,
                    );
                let has_lossy = !warnings.is_empty();
                Ok(ConfigConversionResult {
                    converted_content: rendered,
                    target_format: CaddyConfigSourceFormat::Caddyfile,
                    warnings,
                    has_lossy_blocks: has_lossy,
                    used_offline_fallback: false,
                })
            }
            _ => unreachable!(),
        }
    }

    /// Validates and applies a raw configuration string directly to Caddy (`text/caddyfile` or `application/json`).
    pub fn apply_raw_config_payload(
        &self,
        raw_content: &str,
        format: CaddyConfigSourceFormat,
        binary_path: Option<&Path>,
        endpoint: &str,
    ) -> Result<(), AppError> {
        let content_type = match format {
            CaddyConfigSourceFormat::Json => {
                serde_json::from_str::<serde_json::Value>(raw_content.trim())
                    .map_err(|e| AppError::validation(format!("Invalid Caddy JSON syntax: {e}")))?;
                "application/json"
            }
            CaddyConfigSourceFormat::Caddyfile => {
                let (_, _, diags) = self.parser.parse_caddyfile(raw_content);
                if let Some(err) = diags
                    .iter()
                    .find(|d| d.severity == DiagnosticSeverity::Error)
                {
                    return Err(AppError::validation(format!(
                        "Invalid Caddyfile syntax: {}",
                        err.message
                    )));
                }
                "text/caddyfile"
            }
        };

        validate_caddy_admin_listen_policy(raw_content, format)?;

        if let Some(bin_path) = binary_path {
            if bin_path.exists() {
                let ext = if format == CaddyConfigSourceFormat::Json {
                    "json"
                } else {
                    "caddyfile"
                };
                if let Ok(temp_file) =
                    PrivateTempConfigFile::create("locops-raw-val", ext, raw_content.as_bytes())
                {
                    let mut cmd = Command::new(bin_path);
                    #[cfg(target_os = "windows")]
                    {
                        use std::os::windows::process::CommandExt;
                        cmd.creation_flags(0x0800_0000);
                    }
                    cmd.arg("validate");
                    if format == CaddyConfigSourceFormat::Caddyfile {
                        cmd.arg("--adapter").arg("caddyfile");
                    }
                    cmd.arg("--config").arg(temp_file.path());
                    let res = run_command_with_timeout(&mut cmd, DEFAULT_CADDY_CLI_TIMEOUT);
                    drop(temp_file);
                    if let Ok(output) = res {
                        if !output.status.success() {
                            let stderr_text =
                                String::from_utf8_lossy(&output.stderr).trim().to_string();
                            return Err(AppError::validation(format!(
                                "Caddy validate rejected configuration: {stderr_text}"
                            )));
                        }
                    }
                }
            }
        }

        let active_listen = self.detect_active_non_default_admin_listen(endpoint);
        let effective_payload = ensure_payload_preserves_admin_listen(
            raw_content,
            content_type,
            active_listen.as_deref(),
        );
        self.admin_client
            .load_config(endpoint, &effective_payload, content_type, 3500)
            .map_err(|e| AppError::gateway(format!("Failed applying configuration to Caddy: {e}")))
    }

    /// Reads the live `/config/admin/listen` address if Caddy is reachable and bound to a
    /// non-default loopback endpoint (e.g. `127.0.0.1:2019` instead of `localhost:2019`),
    /// preventing `WSAEADDRINUSE` socket rebind failures on Windows during `POST /load`.
    fn detect_active_non_default_admin_listen(&self, endpoint: &str) -> Option<String> {
        let raw = self
            .admin_client
            .get_active_config_json(endpoint, 1500)
            .ok()??;
        let parsed: serde_json::Value = serde_json::from_str(&raw).ok()?;
        let listen = parsed
            .get("admin")
            .and_then(|a| a.get("listen"))
            .and_then(|l| l.as_str())?
            .trim();
        if listen.is_empty()
            || listen.eq_ignore_ascii_case("localhost:2019")
            || listen.contains('\n')
            || listen.contains('\r')
            || listen.contains('{')
            || listen.contains('}')
        {
            return None;
        }
        let is_loopback = listen.starts_with("127.0.0.1:")
            || listen.starts_with("[::1]:")
            || listen.starts_with("localhost:");
        is_loopback.then(|| listen.to_string())
    }
}

/// Ensures a Caddyfile preserves `admin <listen>` when the live Caddy process uses a custom
/// loopback admin endpoint instead of `localhost:2019`.
#[must_use]
pub fn ensure_caddyfile_preserves_admin_listen(
    caddyfile: &str,
    active_listen: Option<&str>,
) -> String {
    let Some(listen) = active_listen.map(str::trim).filter(|s| !s.is_empty()) else {
        return caddyfile.to_string();
    };

    let lines: Vec<&str> = caddyfile.lines().collect();
    let mut first_code_idx: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        first_code_idx = Some(idx);
        break;
    }

    if let Some(start_idx) = first_code_idx {
        if lines[start_idx].trim() == "{" {
            let mut end_idx: Option<usize> = None;
            let mut has_admin = false;
            for (idx, line) in lines.iter().enumerate().skip(start_idx + 1) {
                let trimmed = line.trim();
                if trimmed == "}" {
                    end_idx = Some(idx);
                    break;
                }
                if trimmed == "admin"
                    || trimmed.starts_with("admin ")
                    || trimmed.starts_with("admin\t")
                {
                    has_admin = true;
                }
            }
            if end_idx.is_some() {
                if has_admin {
                    return caddyfile.to_string();
                }
                let mut out = String::with_capacity(caddyfile.len() + listen.len() + 24);
                for (idx, line) in lines.iter().enumerate() {
                    out.push_str(line);
                    out.push('\n');
                    if idx == start_idx {
                        out.push_str(&format!("    admin {listen}\n"));
                    }
                }
                return out;
            }
        }
    }

    format!("{{\n    admin {listen}\n}}\n\n{caddyfile}")
}

/// Ensures a Caddy JSON payload preserves `"admin": {"listen": ...}` when absent.
#[must_use]
pub fn ensure_json_preserves_admin_listen(json_str: &str, active_listen: Option<&str>) -> String {
    let Some(listen) = active_listen.map(str::trim).filter(|s| !s.is_empty()) else {
        return json_str.to_string();
    };
    let Ok(mut root) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return json_str.to_string();
    };
    let Some(obj) = root.as_object_mut() else {
        return json_str.to_string();
    };
    if obj.contains_key("admin") {
        return json_str.to_string();
    }
    obj.insert("admin".to_string(), serde_json::json!({ "listen": listen }));
    serde_json::to_string(&root).unwrap_or_else(|_| json_str.to_string())
}

fn ensure_payload_preserves_admin_listen(
    payload: &str,
    content_type: &str,
    active_listen: Option<&str>,
) -> String {
    if content_type.contains("json") {
        ensure_json_preserves_admin_listen(payload, active_listen)
    } else {
        ensure_caddyfile_preserves_admin_listen(payload, active_listen)
    }
}

/// Result of converting a Gateway configuration between Caddyfile and JSON formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigConversionResult {
    pub converted_content: String,
    pub target_format: CaddyConfigSourceFormat,
    pub warnings: Vec<String>,
    pub has_lossy_blocks: bool,
    pub used_offline_fallback: bool,
}
