//! Transactional SQLite restore coordinator for Backup & Restore (LOC-0071).
//!
//! Guarantees that restoring projects, routes, domains, saved gateway configs, and custom
//! certificate metadata executes inside a single immediate SQLite transaction with automatic
//! rollback on any constraint or I/O error.

use rusqlite::{params, TransactionBehavior};

use locops_core::domain::app_error::AppError;
use locops_core::domain::backup::BackupRestoreMode;
use locops_core::domain::certificates::{CertificateMetadata, CertificateSource};
use locops_core::domain::config_history::{
    redact_preserved_directive, redact_route_sensitive_headers,
};
use locops_core::domain::dns::{DomainKind, DomainRegistryEntry};
use locops_core::domain::models::{Project, Route, RouteStatus, TlsMode};

use crate::repositories::route_repo::externalize_route_headers_for_db;
use crate::repositories::GatewaySavedConfigEntry;
use crate::SqliteStorage;

/// Input specification for an atomic multi-table backup restore transaction.
pub struct BackupRestoreTxSpec<'a> {
    pub mode: BackupRestoreMode,
    pub restore_managed_config: bool,
    pub projects: &'a [Project],
    pub routes: &'a [Route],
    pub domains: &'a [DomainRegistryEntry],
    pub restore_saved_configs: bool,
    pub saved_configs: &'a [GatewaySavedConfigEntry],
    pub restore_certificates: bool,
    pub certificates: &'a [CertificateMetadata],
}

/// Counts of entities written during `apply_backup_restore_tx`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupRestoreTxCounts {
    pub projects_written: usize,
    pub routes_written: usize,
    pub domains_written: usize,
    pub saved_configs_written: usize,
    pub certificates_written: usize,
}

fn tls_mode_to_str(mode: TlsMode) -> &'static str {
    match mode {
        TlsMode::Auto => "auto",
        TlsMode::InternalCa => "internal_ca",
        TlsMode::CustomCert => "custom_cert",
        TlsMode::Disabled => "disabled",
    }
}

fn route_status_to_str(status: RouteStatus) -> &'static str {
    match status {
        RouteStatus::Active => "active",
        RouteStatus::Inactive => "inactive",
        RouteStatus::Degraded => "degraded",
        RouteStatus::Error => "error",
    }
}

fn domain_kind_to_str(kind: DomainKind) -> &'static str {
    match kind {
        DomainKind::Localhost => "localhost",
        DomainKind::LocalTld => "local_tld",
        DomainKind::PublicFqdn => "public_fqdn",
    }
}

fn cert_source_to_str(source: CertificateSource) -> &'static str {
    match source {
        CertificateSource::CaddyInternalCa => "caddy_internal_ca",
        CertificateSource::CaddyAcme => "caddy_acme",
        CertificateSource::CustomImported => "custom_imported",
        CertificateSource::SelfSigned => "self_signed",
    }
}

impl SqliteStorage {
    /// Atomically applies selected backup sections inside a single `IMMEDIATE` SQLite transaction.
    ///
    /// On any error, the transaction rolls back cleanly without partial mutations.
    pub fn apply_backup_restore_tx(
        &self,
        spec: &BackupRestoreTxSpec<'_>,
    ) -> Result<BackupRestoreTxCounts, AppError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|e| AppError::database(format!("Database lock poisoned: {e}")))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| AppError::database(format!("Failed starting restore transaction: {e}")))?;

        let mut counts = BackupRestoreTxCounts::default();

        if spec.restore_managed_config {
            if spec.mode == BackupRestoreMode::Replace {
                tx.execute("DELETE FROM domains;", [])
                    .map_err(|e| AppError::database(format!("Failed clearing domains: {e}")))?;
                tx.execute("DELETE FROM routes;", [])
                    .map_err(|e| AppError::database(format!("Failed clearing routes: {e}")))?;
                tx.execute("DELETE FROM projects;", [])
                    .map_err(|e| AppError::database(format!("Failed clearing projects: {e}")))?;
            }

            for project in spec.projects {
                tx.execute(
                    r#"
                    INSERT INTO projects (
                        id, name, root_path, icon, icon_color, created_at_epoch_s, sort_order
                    )
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                    ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        root_path = excluded.root_path,
                        icon = excluded.icon,
                        icon_color = excluded.icon_color,
                        sort_order = excluded.sort_order;
                    "#,
                    params![
                        project.id.to_string(),
                        project.name,
                        project.root_path,
                        project.icon,
                        project.icon_color,
                        project.created_at_epoch_s as i64,
                        project.sort_order,
                    ],
                )
                .map_err(|e| {
                    AppError::database(format!("Failed restoring project '{}': {e}", project.name))
                })?;
                counts.projects_written += 1;
            }

            for route in spec.routes {
                // Clear any conflicting route sharing the same domain under a different ID in Merge mode.
                if spec.mode == BackupRestoreMode::Merge {
                    tx.execute(
                        "DELETE FROM routes WHERE domain = ?1 AND id <> ?2;",
                        params![route.domain.as_str(), route.id.to_string()],
                    )
                    .map_err(|e| {
                        AppError::database(format!(
                            "Failed resolving domain conflict for '{}': {e}",
                            route.domain.as_str()
                        ))
                    })?;
                }

                let externalized_headers =
                    externalize_route_headers_for_db(route, self.secret_store.as_deref())?;
                let headers_json = serde_json::to_string(&externalized_headers)
                    .map_err(|e| AppError::internal(format!("Failed serializing headers: {e}")))?;
                let ws_int: i64 = if route.websocket_support { 1 } else { 0 };

                tx.execute(
                    r#"
                    INSERT INTO routes (
                        id, project_id, domain, target_host, target_port,
                        tls_mode, status, created_at_epoch_s, websocket_support, custom_headers
                    )
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                    ON CONFLICT(id) DO UPDATE SET
                        project_id = excluded.project_id,
                        domain = excluded.domain,
                        target_host = excluded.target_host,
                        target_port = excluded.target_port,
                        tls_mode = excluded.tls_mode,
                        status = excluded.status,
                        websocket_support = excluded.websocket_support,
                        custom_headers = excluded.custom_headers;
                    "#,
                    params![
                        route.id.to_string(),
                        route.project_id.to_string(),
                        route.domain.as_str(),
                        route.target.host(),
                        route.target.port() as i64,
                        tls_mode_to_str(route.tls_mode),
                        route_status_to_str(route.status),
                        route.created_at_epoch_s as i64,
                        ws_int,
                        headers_json,
                    ],
                )
                .map_err(|e| {
                    AppError::database(format!(
                        "Failed restoring route '{}': {e}",
                        route.domain.as_str()
                    ))
                })?;
                counts.routes_written += 1;
            }

            for domain in spec.domains {
                let expected_ip_str = domain.expected_ip.map(|ip| ip.to_string());
                let assigned_route_id_str = domain.assigned_route_id.map(|id| id.to_string());
                let assigned_project_id_str = domain.assigned_project_id.map(|id| id.to_string());
                let last_diag_json = domain
                    .last_diagnostic
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()
                    .map_err(|e| {
                        AppError::internal(format!("Failed serializing diagnostic JSON: {e}"))
                    })?;

                tx.execute(
                    r#"
                    INSERT INTO domains (
                        domain, kind, expected_ip, assigned_route_id, assigned_project_id,
                        notes, created_at_epoch_s, last_diagnostic_json
                    )
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                    ON CONFLICT(domain) DO UPDATE SET
                        kind = excluded.kind,
                        expected_ip = excluded.expected_ip,
                        assigned_route_id = excluded.assigned_route_id,
                        assigned_project_id = excluded.assigned_project_id,
                        notes = excluded.notes,
                        last_diagnostic_json = COALESCE(excluded.last_diagnostic_json, domains.last_diagnostic_json);
                    "#,
                    params![
                        domain.domain.as_str(),
                        domain_kind_to_str(domain.kind),
                        expected_ip_str,
                        assigned_route_id_str,
                        assigned_project_id_str,
                        domain.notes,
                        domain.created_at_epoch_s as i64,
                        last_diag_json,
                    ],
                )
                .map_err(|e| {
                    AppError::database(format!(
                        "Failed restoring domain '{}': {e}",
                        domain.domain.as_str()
                    ))
                })?;
                counts.domains_written += 1;
            }
        }

        if spec.restore_saved_configs {
            if spec.mode == BackupRestoreMode::Replace {
                tx.execute("DELETE FROM gateway_saved_configs;", [])
                    .map_err(|e| {
                        AppError::database(format!("Failed clearing saved gateway configs: {e}"))
                    })?;
            }

            for cfg in spec.saved_configs {
                if spec.mode == BackupRestoreMode::Merge {
                    tx.execute(
                        "DELETE FROM gateway_saved_configs WHERE LOWER(name) = LOWER(?1) AND id <> ?2;",
                        params![cfg.name, cfg.id],
                    )
                    .map_err(|e| {
                        AppError::database(format!(
                            "Failed resolving saved config name conflict '{}': {e}",
                            cfg.name
                        ))
                    })?;
                }

                let redacted_routes: Vec<Route> = cfg
                    .routes
                    .iter()
                    .map(redact_route_sensitive_headers)
                    .collect();
                let redacted_preserved: Vec<String> = cfg
                    .preserved_directives
                    .iter()
                    .map(|d| redact_preserved_directive(d))
                    .collect();
                let routes_json = serde_json::to_string(&redacted_routes).map_err(|e| {
                    AppError::internal(format!("Failed serializing saved config routes: {e}"))
                })?;
                let preserved_json = serde_json::to_string(&redacted_preserved).map_err(|e| {
                    AppError::internal(format!("Failed serializing preserved directives: {e}"))
                })?;

                tx.execute(
                    r#"
                    INSERT INTO gateway_saved_configs (
                        id, name, description, source_format, raw_content, routes_json,
                        preserved_directives_json, config_hash, created_at_epoch_s, updated_at_epoch_s
                    )
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                    ON CONFLICT(id) DO UPDATE SET
                        name = excluded.name,
                        description = excluded.description,
                        source_format = excluded.source_format,
                        raw_content = excluded.raw_content,
                        routes_json = excluded.routes_json,
                        preserved_directives_json = excluded.preserved_directives_json,
                        config_hash = excluded.config_hash,
                        updated_at_epoch_s = excluded.updated_at_epoch_s;
                    "#,
                    params![
                        cfg.id,
                        cfg.name,
                        cfg.description,
                        cfg.source_format,
                        cfg.raw_content,
                        routes_json,
                        preserved_json,
                        cfg.config_hash,
                        cfg.created_at_epoch_s as i64,
                        cfg.updated_at_epoch_s as i64,
                    ],
                )
                .map_err(|e| {
                    AppError::database(format!(
                        "Failed restoring saved config '{}': {e}",
                        cfg.name
                    ))
                })?;
                counts.saved_configs_written += 1;
            }
        }

        if spec.restore_certificates {
            if spec.mode == BackupRestoreMode::Replace {
                tx.execute(
                    "DELETE FROM certificates WHERE source = 'custom_imported';",
                    [],
                )
                .map_err(|e| {
                    AppError::database(format!("Failed clearing custom certificates: {e}"))
                })?;
            }

            for cert in spec.certificates {
                let sans_json = serde_json::to_string(&cert.sans)
                    .map_err(|e| AppError::internal(format!("Failed serializing SANs: {e}")))?;
                let source_str = cert_source_to_str(cert.source);
                let is_root_ca_int = if cert.is_root_ca { 1 } else { 0 };

                tx.execute(
                    r#"
                    INSERT OR REPLACE INTO certificates (
                        id, source, subject_cn, sans, issuer,
                        not_before_epoch_s, not_after_epoch_s, serial_number,
                        fingerprint_sha256, key_algorithm, is_root_ca,
                        cert_path, key_ref, created_at_epoch_s
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14);
                    "#,
                    params![
                        cert.id,
                        source_str,
                        cert.subject_cn,
                        sans_json,
                        cert.issuer,
                        cert.not_before_epoch_s,
                        cert.not_after_epoch_s,
                        cert.serial_number,
                        cert.fingerprint_sha256,
                        cert.key_algorithm,
                        is_root_ca_int,
                        cert.cert_path,
                        cert.key_ref,
                        cert.created_at_epoch_s,
                    ],
                )
                .map_err(|e| {
                    AppError::database(format!(
                        "Failed restoring certificate '{}': {e}",
                        cert.subject_cn
                    ))
                })?;
                counts.certificates_written += 1;
            }
        }

        tx.commit().map_err(|e| {
            AppError::database(format!("Failed committing backup restore transaction: {e}"))
        })?;

        Ok(counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::domain::models::{DomainName, ProjectId, RouteId, UpstreamTarget};
    use locops_core::ports::{ProjectRepositoryPort, RouteRepositoryPort};

    #[test]
    fn restore_transaction_commits_and_rolls_back_on_error() {
        let storage = SqliteStorage::open_in_memory().unwrap();
        let existing_proj = Project::new("Existing", None, 100).unwrap();
        storage
            .project_repository()
            .save_project(&existing_proj)
            .unwrap();

        // Attempt Replace with a route referencing a non-existent project_id -> FK failure must rollback deletion of Existing!
        let bad_route = Route {
            id: RouteId::new(),
            project_id: ProjectId::new(),
            domain: DomainName::parse("broken.localhost").unwrap(),
            target: UpstreamTarget::new("127.0.0.1", 8080).unwrap(),
            tls_mode: TlsMode::Disabled,
            status: RouteStatus::Inactive,
            created_at_epoch_s: 200,
            websocket_support: true,
            custom_headers: Vec::new(),
        };

        let res = storage.apply_backup_restore_tx(&BackupRestoreTxSpec {
            mode: BackupRestoreMode::Replace,
            restore_managed_config: true,
            projects: &[],
            routes: &[bad_route],
            domains: &[],
            restore_saved_configs: false,
            saved_configs: &[],
            restore_certificates: false,
            certificates: &[],
        });
        assert!(res.is_err());

        // Existing project MUST still be intact thanks to atomic transaction rollback!
        let projects = storage.project_repository().list_projects().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "Existing");
        assert!(storage
            .route_repository()
            .list_all_routes()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn restore_transaction_merge_and_replace_succeed() {
        let storage = SqliteStorage::open_in_memory().unwrap();
        let proj1 = Project::new("LocalOnly", None, 100).unwrap();
        storage.project_repository().save_project(&proj1).unwrap();

        let proj2 = Project::new("Imported", None, 200).unwrap();
        let route2 = Route::new(
            proj2.id,
            DomainName::parse("app.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            TlsMode::InternalCa,
            200,
        );

        let counts = storage
            .apply_backup_restore_tx(&BackupRestoreTxSpec {
                mode: BackupRestoreMode::Merge,
                restore_managed_config: true,
                projects: std::slice::from_ref(&proj2),
                routes: std::slice::from_ref(&route2),
                domains: &[],
                restore_saved_configs: false,
                saved_configs: &[],
                restore_certificates: false,
                certificates: &[],
            })
            .unwrap();
        assert_eq!(counts.projects_written, 1);
        assert_eq!(counts.routes_written, 1);
        assert_eq!(
            storage.project_repository().list_projects().unwrap().len(),
            2
        );

        // Now Replace removes LocalOnly
        storage
            .apply_backup_restore_tx(&BackupRestoreTxSpec {
                mode: BackupRestoreMode::Replace,
                restore_managed_config: true,
                projects: std::slice::from_ref(&proj2),
                routes: std::slice::from_ref(&route2),
                domains: &[],
                restore_saved_configs: false,
                saved_configs: &[],
                restore_certificates: false,
                certificates: &[],
            })
            .unwrap();
        let remaining = storage.project_repository().list_projects().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].name, "Imported");
    }

    #[test]
    fn merge_resolves_domain_and_saved_config_name_conflicts_and_replace_preserves_caddy_certs() {
        use locops_core::domain::certificates::CertificateStatus;
        use locops_core::ports::CertificateRepositoryPort;

        let storage = SqliteStorage::open_in_memory().unwrap();
        let proj = Project::new("Core", None, 100).unwrap();
        storage.project_repository().save_project(&proj).unwrap();

        let old_route = Route::new(
            proj.id,
            DomainName::parse("api.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            TlsMode::Disabled,
            100,
        );
        storage.route_repository().save_route(&old_route).unwrap();

        storage
            .gateway_saved_config_repository()
            .save_config(
                None,
                "ProductionProfile",
                None,
                "caddyfile",
                "api.localhost {\n  reverse_proxy 127.0.0.1:3000\n}\n",
                std::slice::from_ref(&old_route),
                &[],
                "hash-old",
            )
            .unwrap();

        // Seed both a Caddy-managed cert (MUST survive Replace!) and a custom_imported cert
        let caddy_ca = CertificateMetadata {
            id: "caddy-ca-1".to_string(),
            source: CertificateSource::CaddyInternalCa,
            subject_cn: "Caddy Local CA".to_string(),
            sans: Vec::new(),
            issuer: "Caddy Local CA".to_string(),
            not_before_epoch_s: 100,
            not_after_epoch_s: 2_000_000_000,
            serial_number: "01".to_string(),
            fingerprint_sha256: "AA:11".to_string(),
            key_algorithm: "ECDSA P-256".to_string(),
            is_root_ca: true,
            status: CertificateStatus::Valid,
            days_until_expiry: 365,
            in_use_by_routes: Vec::new(),
            cert_path: None,
            key_ref: None,
            created_at_epoch_s: 100,
        };
        let old_custom = CertificateMetadata {
            id: "old-custom-1".to_string(),
            source: CertificateSource::CustomImported,
            subject_cn: "old.local".to_string(),
            sans: vec!["old.local".to_string()],
            issuer: "Custom".to_string(),
            not_before_epoch_s: 100,
            not_after_epoch_s: 2_000_000_000,
            serial_number: "02".to_string(),
            fingerprint_sha256: "BB:22".to_string(),
            key_algorithm: "RSA 2048".to_string(),
            is_root_ca: false,
            status: CertificateStatus::Valid,
            days_until_expiry: 365,
            in_use_by_routes: Vec::new(),
            cert_path: None,
            key_ref: None,
            created_at_epoch_s: 100,
        };
        storage.certificate_repository().save(&caddy_ca).unwrap();
        storage.certificate_repository().save(&old_custom).unwrap();

        // Merge incoming route with SAME domain `api.localhost` under DIFFERENT RouteId,
        // and saved config with SAME name (different casing `productionprofile`) under different ID.
        let replacement_route = Route::new(
            proj.id,
            DomainName::parse("api.localhost").unwrap(),
            UpstreamTarget::new("127.0.0.1", 4500).unwrap(),
            TlsMode::InternalCa,
            200,
        );
        let replacement_saved = GatewaySavedConfigEntry {
            id: "cfg-imported-new".to_string(),
            name: "productionprofile".to_string(),
            description: Some("Updated".to_string()),
            source_format: "caddyfile".to_string(),
            raw_content: "api.localhost {\n  reverse_proxy 127.0.0.1:4500\n}\n".to_string(),
            routes: std::slice::from_ref(&replacement_route).to_vec(),
            preserved_directives: Vec::new(),
            config_hash: "hash-new".to_string(),
            created_at_epoch_s: 200,
            updated_at_epoch_s: 200,
        };

        storage
            .apply_backup_restore_tx(&BackupRestoreTxSpec {
                mode: BackupRestoreMode::Merge,
                restore_managed_config: true,
                projects: std::slice::from_ref(&proj),
                routes: std::slice::from_ref(&replacement_route),
                domains: &[],
                restore_saved_configs: true,
                saved_configs: &[replacement_saved],
                restore_certificates: false,
                certificates: &[],
            })
            .unwrap();

        let routes = storage.route_repository().list_all_routes().unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].id, replacement_route.id);
        assert_eq!(routes[0].target.port(), 4500);

        let saved_list = storage
            .gateway_saved_config_repository()
            .list_configs()
            .unwrap();
        assert_eq!(saved_list.len(), 1);
        assert_eq!(saved_list[0].id, "cfg-imported-new");

        // Now Replace custom certificates with empty list -> removes `old-custom-1`, keeps `caddy-ca-1`
        storage
            .apply_backup_restore_tx(&BackupRestoreTxSpec {
                mode: BackupRestoreMode::Replace,
                restore_managed_config: false,
                projects: &[],
                routes: &[],
                domains: &[],
                restore_saved_configs: false,
                saved_configs: &[],
                restore_certificates: true,
                certificates: &[],
            })
            .unwrap();

        let certs = storage.certificate_repository().list_all().unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].id, "caddy-ca-1");
        assert_eq!(certs[0].source, CertificateSource::CaddyInternalCa);
    }
}
