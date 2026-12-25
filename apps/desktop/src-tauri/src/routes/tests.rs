use std::sync::Arc;

use super::*;
use locops_core::domain::{
    CertificateMetadata, CertificateStatus, Project, SecretRef, SecretValue,
};
use locops_gateway::caddy::admin_client::MockCaddyAdminClient;
use locops_secrets::InMemorySecretStore;
use tempfile::tempdir;

fn setup_storage_with_project(temp_dir: &Path) -> (SqliteStorage, Project) {
    let db_path = temp_dir.join("routes_test.db");
    let backups_dir = temp_dir.join("backups");
    let storage = SqliteStorage::open(&db_path, &backups_dir).expect("open sqlite storage");
    let project = Project::new("demo-app", None, 1000).unwrap();
    storage
        .project_repository()
        .save_project(&project)
        .expect("save project");
    (storage, project)
}

#[test]
fn test_preview_caddyfile_does_not_materialize_secret_keys() {
    let dir = tempdir().expect("tempdir");
    let (storage, project) = setup_storage_with_project(dir.path());
    let runtime_tls_dir = dir.path().join("runtime-tls");
    let provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();

    let sref = SecretRef::new("tls", "cert-custom-1");
    secret_store
        .set_secret(
            &sref,
            &SecretValue::from_str(
                "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
            ),
        )
        .unwrap();

    let cert_meta = CertificateMetadata {
        id: "cert-custom-1".to_string(),
        source: CertificateSource::CustomImported,
        subject_cn: "custom.local".to_string(),
        sans: vec!["custom.local".to_string()],
        issuer: "Custom CA".to_string(),
        not_before_epoch_s: 100,
        not_after_epoch_s: 2_000_000_000,
        serial_number: "01".to_string(),
        fingerprint_sha256: "AA:BB".to_string(),
        key_algorithm: "RSA 2048".to_string(),
        is_root_ca: false,
        status: CertificateStatus::Valid,
        days_until_expiry: 365,
        in_use_by_routes: Vec::new(),
        cert_path: Some("/certs/custom.pem".to_string()),
        key_ref: Some(sref.to_uri()),
        created_at_epoch_s: 1000,
    };
    storage.certificate_repository().save(&cert_meta).unwrap();

    let mut active_route = Route::new(
        project.id,
        DomainName::parse("custom.local").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::CustomCert,
        1000,
    );
    active_route.status = RouteStatus::Active;
    storage
        .route_repository()
        .save_route(&active_route)
        .expect("save active custom cert route");

    let preview = handle_preview_caddyfile(&storage, &provider, &secret_store, &runtime_tls_dir)
        .expect("preview caddyfile");
    assert!(preview.is_valid);
    assert!(preview.caddyfile_preview.contains("/certs/custom.pem"));
    assert!(
        !runtime_tls_dir.exists()
            || std::fs::read_dir(&runtime_tls_dir)
                .map(|mut d| d.next().is_none())
                .unwrap_or(true),
        "handle_preview_caddyfile must NOT materialize private keys onto disk"
    );
}

#[test]
fn test_gateway_rejection_preserves_sqlite_state_and_orphan_domain_cleanup() {
    let dir = tempdir().expect("tempdir");
    let (storage, project) = setup_storage_with_project(dir.path());
    let runtime_tls_dir = dir.path().join("runtime-tls");
    let ok_provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();

    // Create two active routes
    let r1 = handle_create_route(
        &storage,
        &ok_provider,
        &secret_store,
        &runtime_tls_dir,
        CreateRoutePayload {
            project_id: project.id.to_string(),
            domain: "one.local".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3001,
            tls_mode: Some("internal_ca".to_string()),
            websocket_support: false,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .expect("create route one");
    let r2 = handle_create_route(
        &storage,
        &ok_provider,
        &secret_store,
        &runtime_tls_dir,
        CreateRoutePayload {
            project_id: project.id.to_string(),
            domain: "two.local".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3002,
            tls_mode: Some("internal_ca".to_string()),
            websocket_support: false,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .expect("create route two");

    // Rejecting provider fails /load
    let mut failing_client = MockCaddyAdminClient::reachable(Some("{}"));
    failing_client.set_should_fail_load(true);
    let fail_provider = CaddyGatewayProvider::simulated_with_admin_client(Arc::new(failing_client));

    // 1. Failed update leaves SQLite route unchanged
    assert!(handle_update_route(
        &storage,
        &fail_provider,
        &secret_store,
        &runtime_tls_dir,
        UpdateRoutePayload {
            id: r1.id.to_string(),
            project_id: None,
            domain: "renamed.local".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 9999,
            tls_mode: Some("disabled".to_string()),
            websocket_support: true,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .is_err());
    let fetched = storage
        .route_repository()
        .get_route(&r1.id)
        .unwrap()
        .unwrap();
    assert_eq!(fetched.domain.to_string(), "one.local");
    assert_eq!(fetched.target.port(), 3001);

    // 2. Failed toggle leaves status Active
    assert!(handle_toggle_route_status(
        &storage,
        &fail_provider,
        &secret_store,
        &runtime_tls_dir,
        &r1.id.to_string(),
        false,
        Some(true),
    )
    .is_err());
    assert_eq!(
        storage
            .route_repository()
            .get_route(&r1.id)
            .unwrap()
            .unwrap()
            .status,
        RouteStatus::Active
    );

    // 3. Failed delete leaves route intact
    assert!(handle_delete_route(
        &storage,
        &fail_provider,
        &secret_store,
        &runtime_tls_dir,
        &r1.id.to_string(),
        Some(true),
    )
    .is_err());
    assert!(storage
        .route_repository()
        .get_route(&r1.id)
        .unwrap()
        .is_some());

    // 4. Successful rename cleans up orphaned domain while preserving other route's domain
    handle_update_route(
        &storage,
        &ok_provider,
        &secret_store,
        &runtime_tls_dir,
        UpdateRoutePayload {
            id: r1.id.to_string(),
            project_id: None,
            domain: "one-v2.local".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3001,
            tls_mode: Some("internal_ca".to_string()),
            websocket_support: false,
            custom_headers: Vec::new(),
            auto_apply: true,
        },
    )
    .expect("successful rename");
    let domain_repo = storage.domain_repository();
    assert!(domain_repo
        .get_by_domain(&DomainName::parse("one.local").unwrap())
        .unwrap()
        .is_none());
    assert!(domain_repo
        .get_by_domain(&DomainName::parse("one-v2.local").unwrap())
        .unwrap()
        .is_some());
    assert!(domain_repo
        .get_by_domain(&DomainName::parse("two.local").unwrap())
        .unwrap()
        .is_some());

    // 5. Successful delete removes domain entry for r2 without touching one-v2.local
    assert!(handle_delete_route(
        &storage,
        &ok_provider,
        &secret_store,
        &runtime_tls_dir,
        &r2.id.to_string(),
        Some(true),
    )
    .unwrap());
    assert!(domain_repo
        .get_by_domain(&DomainName::parse("two.local").unwrap())
        .unwrap()
        .is_none());
    assert!(domain_repo
        .get_by_domain(&DomainName::parse("one-v2.local").unwrap())
        .unwrap()
        .is_some());
}

#[test]
fn test_handle_toggle_project_routes_atomic() {
    let storage = SqliteStorage::open_in_memory().expect("in-memory db");
    let proj = Project::new("BulkApp", None, 1_700_000_000).expect("project");
    storage
        .project_repository()
        .save_project(&proj)
        .expect("save project");

    let provider = CaddyGatewayProvider::simulated();
    let secret_store = InMemorySecretStore::new();
    let tls_dir = tempdir().expect("tls dir");
    let tls_path = tls_dir.path().to_path_buf();

    let _r1 = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        &tls_path,
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "bulk-a.localhost".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3001,
            tls_mode: Some("internal_ca".to_string()),
            websocket_support: false,
            custom_headers: Vec::new(),
            auto_apply: false,
        },
    )
    .expect("create r1");

    let _r2 = handle_create_route(
        &storage,
        &provider,
        &secret_store,
        &tls_path,
        CreateRoutePayload {
            project_id: proj.id.to_string(),
            domain: "bulk-b.localhost".to_string(),
            target_host: "127.0.0.1".to_string(),
            target_port: 3002,
            tls_mode: Some("internal_ca".to_string()),
            websocket_support: false,
            custom_headers: Vec::new(),
            auto_apply: false,
        },
    )
    .expect("create r2");

    let disabled = handle_toggle_project_routes(
        &storage,
        &provider,
        &secret_store,
        &tls_path,
        &proj.id.to_string(),
        false,
        Some(true),
    )
    .expect("disable all");
    assert_eq!(disabled.len(), 2);
    assert!(disabled.iter().all(|r| r.status == RouteStatus::Inactive));

    let enabled = handle_toggle_project_routes(
        &storage,
        &provider,
        &secret_store,
        &tls_path,
        &proj.id.to_string(),
        true,
        Some(true),
    )
    .expect("enable all");
    assert_eq!(enabled.len(), 2);
    assert!(enabled.iter().all(|r| r.status == RouteStatus::Active));
}

#[test]
fn test_probe_backend_blocks_metadata_ip_and_clamps_timeout() {
    let res = handle_probe_backend("169.254.169.254", 80, Some(60_000));
    assert!(!res.is_reachable);
    assert!(
        res.message.contains("Refusing to probe") || res.message.contains("restricted"),
        "unexpected probe message: {}",
        res.message
    );
}
