use super::*;
use locops_core::domain::models::{
    DomainName, HeaderDirection, HeaderRule, Project, Route, TlsMode, UpstreamTarget,
};
use locops_secrets::InMemorySecretStore;
use tempfile::tempdir;

fn test_paths(root: &Path) -> AppPaths {
    AppPaths {
        data_dir: root.join("data"),
        config_dir: root.join("config"),
        log_dir: root.join("logs"),
        cache_dir: root.join("cache"),
        resource_dir: root.join("resources"),
    }
}

const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDKzCCAhOgAwIBAgIQS0Vi5GnxTYFBj1cMYKy0jzANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQD\nDAp0ZXN0LmxvY2FsMB4XDTI2MTExNTAzMDMzOVoXDTI3MTExNTAzMjMzOVowFTETMBEGA1UEAwwK\ndGVzdC5sb2NhbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKk8DtCpbCfpARiVCWf5\nVx5xYyHS7TIgd7m36ARHuwve4P951hNzaoZPcIVGUPhsxpdCyiHAv8m2AXD+XNRQzXXMnJdk+Fkm\nYSWBNtjzFu6WvxVA5SDPC5Lu8xhV9XH97fhHKFDvy0LGWv/vF6EnYWOlF1TA/sVnVj2AKAzBcWXO\nYl5MUCCLOPxNc3xKmOAJEfyfBWB0atE9DFCZw8q4Jpny3eQM35iCgp3+I1VD28aNgVJwLrem8QSw\nIGimqtzAH1iTRn9tacUgXaELmSxOijyapwqeBWX3+iOroFgDjjZM4ByOLPb5FO45QPJevaqESPuJ\nBQBMzHG4vaav2mlJjSUCAwEAAaN3MHUwDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUF\nBwMCBggrBgEFBQcDATAlBgNVHREEHjAcggp0ZXN0LmxvY2Fsgg5hcGkudGVzdC5sb2NhbDAdBgNV\nHQ4EFgQUarxATnRAfHS0ozK4wGrem5rdE7wwDQYJKoZIhvcNAQELBQADggEBAIaZLdmAfm09HMfr\nUWd1ZWwYrPHI6urmVAkNSkhVxHO6k0DzQjOtAy6Dh2VqbfAd6YWpRVTBLn318LqQF4FnZc6Rf7E4\niSKImNYgX4c6DFsMf6Nbj1yMWyUhvRLA6LSjPfZKdn9ti+RMyldUUkUBzGfAbS63RG/hdl28jF2N\nwY/TYRKrDe9hyqh5FqGtG9VRhSl010gtHQ5hnNQhxfkVhOO122znSwmun7cJLXadsUZTN2TjtbO0\nrhpjRtkLttHCztnU3t1dOLWSfLf32ZTretksSP+XGnKTD/pmdNm2TAmv341fjQF5zn8sWGN+6UHA\ntvY2zD5GD2/JeLmx87azdx4=\n-----END CERTIFICATE-----";
const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgExampleKeyDataNotReal\n-----END PRIVATE KEY-----";

struct SpyFailingGatewayApplier {
    fail_validation: bool,
    fail_apply: bool,
    rollback_calls: std::sync::atomic::AtomicUsize,
}
impl SpyFailingGatewayApplier {
    fn failing_validation() -> Self {
        Self {
            fail_validation: true,
            fail_apply: false,
            rollback_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn failing_apply() -> Self {
        Self {
            fail_validation: false,
            fail_apply: true,
            rollback_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    fn rollbacks(&self) -> usize {
        self.rollback_calls
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}
impl BackupGatewayApplier for SpyFailingGatewayApplier {
    fn is_gateway_reachable(&self) -> bool {
        true
    }
    fn render_caddyfile(
        &self,
        _active_routes: &[Route],
        _custom_certs: &HashMap<String, (String, String)>,
    ) -> String {
        "mock".to_string()
    }
    fn validate_candidate_routes(
        &self,
        _active_routes: &[Route],
    ) -> Result<ValidationOutcome, AppError> {
        if self.fail_validation {
            Ok(ValidationOutcome::failure(vec![
                "Simulated dry-run validation failure".to_string(),
            ]))
        } else {
            Ok(ValidationOutcome::success())
        }
    }
    fn apply_candidate_routes(
        &self,
        _active_routes: &[Route],
        _custom_certs: &HashMap<String, (String, String)>,
    ) -> Result<ApplyOutcome, AppError> {
        if self.fail_apply {
            Err(AppError::gateway("Simulated Caddy Admin API failure"))
        } else {
            Ok(ApplyOutcome {
                applied: true,
                snapshot_id: Some("mock-snap".to_string()),
                active_routes_count: 1,
                verification_elapsed_ms: 0,
                message: "ok".to_string(),
            })
        }
    }
    fn rollback_gateway(&self) -> Result<(), AppError> {
        self.rollback_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn plaintext_export_never_contains_sensitive_headers_or_private_keys() {
    use crate::certificates::{handle_import_certificate, ImportCertificatePayload};

    let dir = tempdir().unwrap();
    let paths = test_paths(dir.path());
    let storage = SqliteStorage::open_in_memory().unwrap();
    let secret_store = InMemorySecretStore::new();
    let provider = CaddyGatewayProvider::simulated();

    let proj = Project::new("App", None, 100).unwrap();
    storage.project_repository().save_project(&proj).unwrap();

    let mut route = Route::new(
        proj.id,
        DomainName::parse("app.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        100,
    );
    route.status = RouteStatus::Active;
    route.custom_headers = vec![
        HeaderRule::new(
            "Authorization",
            "Bearer top-secret-val",
            HeaderDirection::Request,
        ),
        HeaderRule::new("X-Public", "public-val", HeaderDirection::Response),
    ];
    storage.route_repository().save_route(&route).unwrap();

    // Seed an actual custom certificate + private key in SecretStore
    let imported_cert = handle_import_certificate(
        &storage,
        &paths,
        &secret_store,
        ImportCertificatePayload {
            certificate_pem: TEST_CERT_PEM.to_string(),
            private_key_pem: TEST_KEY_PEM.to_string(),
            description: Some("Plaintext Export Guard Cert".to_string()),
        },
    )
    .unwrap();

    let export_path = dir.path().join("plain.locops-backup.json");
    let outcome = handle_export_backup_to_path(
        &storage,
        &paths,
        &secret_store,
        &BackupExportRequest {
            sections: BackupExportSections::default(),
            include_encrypted_secrets: false,
            passphrase: None,
        },
        &export_path,
    )
    .unwrap();

    assert!(!outcome.includes_encrypted_secrets);
    assert_eq!(outcome.certificates_count, 1);
    assert_eq!(outcome.encrypted_tls_keys_count, 0);
    let raw = fs::read_to_string(&export_path).unwrap();
    assert!(!raw.contains("top-secret-val"));
    assert!(!raw.contains("ExampleKeyDataNotReal"));
    assert!(!raw.contains("BEGIN PRIVATE KEY"));
    assert!(raw.contains("public-val"));
    assert!(raw.contains(&imported_cert.subject_cn));

    // Verify preview detects redacted header warning & checksum validity
    let bytes = read_bounded_backup_file(&export_path).unwrap();
    let preview = handle_preview_backup_bytes(
        &storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        None,
    )
    .unwrap();
    assert!(preview.integrity_valid);
    assert!(preview.can_apply);
    assert!(preview
        .warnings
        .iter()
        .any(|w| w.code == BackupWarningCode::RedactedHeadersSkipped));
}

#[test]
fn encrypted_export_and_replace_restore_roundtrip_and_tamper_detection() {
    let dir = tempdir().unwrap();
    let paths = test_paths(dir.path());
    let db_path = paths.database_path();
    let storage = SqliteStorage::open(&db_path, paths.backups_dir()).unwrap();
    let secret_store = InMemorySecretStore::new();
    let provider = CaddyGatewayProvider::simulated();

    let proj = Project::new("SecureApp", None, 100).unwrap();
    storage.project_repository().save_project(&proj).unwrap();

    let mut route = Route::new(
        proj.id,
        DomainName::parse("sec.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 4000).unwrap(),
        TlsMode::InternalCa,
        100,
    );
    route.custom_headers = vec![HeaderRule::new(
        "X-Api-Key",
        "sk_live_secret_123",
        HeaderDirection::Request,
    )];
    storage.route_repository().save_route(&route).unwrap();

    let export_path = dir.path().join("encrypted.locops-backup.json");
    let passphrase = "long-passphrase-for-backup-2026";
    let outcome = handle_export_backup_to_path(
        &storage,
        &paths,
        &secret_store,
        &BackupExportRequest {
            sections: BackupExportSections::default(),
            include_encrypted_secrets: true,
            passphrase: Some(passphrase.to_string()),
        },
        &export_path,
    )
    .unwrap();
    assert!(outcome.includes_encrypted_secrets);
    assert_eq!(outcome.encrypted_headers_count, 1);

    let raw = fs::read_to_string(&export_path).unwrap();
    assert!(!raw.contains("sk_live_secret_123"));

    // Wipe local DB and restore from encrypted backup
    let empty_storage = SqliteStorage::open_in_memory().unwrap();
    let bytes = read_bounded_backup_file(&export_path).unwrap();

    let locked_preview = handle_preview_backup_bytes(
        &empty_storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        None,
    )
    .unwrap();
    assert!(locked_preview.secrets_locked);

    let unlocked_preview = handle_preview_backup_bytes(
        &empty_storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        Some(passphrase),
    )
    .unwrap();
    assert!(unlocked_preview.secrets_unlocked);
    assert_eq!(unlocked_preview.unlocked_sensitive_headers_count, 1);

    let applied = handle_apply_backup_bytes(
        &empty_storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        Some(passphrase),
    )
    .unwrap();
    assert!(applied.restored);
    assert_eq!(applied.projects_restored, 1);
    assert_eq!(applied.routes_restored, 1);

    let restored_routes = empty_storage.route_repository().list_all_routes().unwrap();
    assert_eq!(
        restored_routes[0].custom_headers[0].value,
        "sk_live_secret_123"
    );

    // Tamper payload SHA mismatch check
    let mut tampered_bundle: LocOpsBackupBundle = serde_json::from_slice(&bytes).unwrap();
    tampered_bundle.payload.projects[0].name = "EvilName".to_string();
    let tampered_bytes = serde_json::to_vec(&tampered_bundle).unwrap();
    let tampered_preview = handle_preview_backup_bytes(
        &empty_storage,
        &paths,
        &secret_store,
        &provider,
        &tampered_bytes,
        BackupRestoreMode::Merge,
        BackupRestoreSections::default(),
        None,
    )
    .unwrap();
    assert!(!tampered_preview.integrity_valid);
    assert!(!tampered_preview.can_apply);

    // Direct apply MUST also reject wrong passphrase & tampered payload SHA-256 cleanly
    assert!(handle_apply_backup_bytes(
        &empty_storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        Some("wrong-passphrase-value"),
    )
    .is_err());

    assert!(handle_apply_backup_bytes(
        &empty_storage,
        &paths,
        &secret_store,
        &provider,
        &tampered_bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        None,
    )
    .is_err());
    assert_eq!(
        empty_storage.project_repository().list_projects().unwrap()[0].name,
        "SecureApp"
    );
}

#[test]
fn failed_gateway_apply_rolls_back_sqlite_settings_certs_and_secrets_atomically() {
    use crate::certificates::{handle_import_certificate, ImportCertificatePayload};

    let dir = tempdir().unwrap();
    let paths = test_paths(dir.path());
    let storage = SqliteStorage::open(paths.database_path(), paths.backups_dir()).unwrap();
    let secret_store = InMemorySecretStore::new();
    let provider = CaddyGatewayProvider::simulated();

    // Seed rich initial state before restore (settings, project, route, saved config, custom cert + key)
    let initial_settings = AppSettings {
        theme_id: "emerald-console".to_string(),
        ..Default::default()
    };
    handle_settings_update(&paths, initial_settings).unwrap();

    let existing_proj = Project::new("KeepMe", None, 50).unwrap();
    storage
        .project_repository()
        .save_project(&existing_proj)
        .unwrap();
    let existing_route = Route::new(
        existing_proj.id,
        DomainName::parse("keep.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3001).unwrap(),
        TlsMode::Disabled,
        50,
    );
    storage
        .route_repository()
        .save_route(&existing_route)
        .unwrap();

    // Build an alternate backup containing a new project, active route, and a NEW custom certificate + encrypted key
    let other_storage = SqliteStorage::open_in_memory().unwrap();
    let mut other_settings_paths = test_paths(&dir.path().join("other"));
    other_settings_paths.config_dir = dir.path().join("other-cfg");
    let new_settings = AppSettings {
        theme_id: "solar-amber".to_string(),
        ..Default::default()
    };
    handle_settings_update(&other_settings_paths, new_settings).unwrap();
    let new_proj = Project::new("ShouldRollback", None, 200).unwrap();
    other_storage
        .project_repository()
        .save_project(&new_proj)
        .unwrap();
    let mut new_route = Route::new(
        new_proj.id,
        DomainName::parse("fail.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3999).unwrap(),
        TlsMode::Disabled,
        200,
    );
    new_route.status = RouteStatus::Active;
    other_storage
        .route_repository()
        .save_route(&new_route)
        .unwrap();

    let other_only_secrets = InMemorySecretStore::new();
    let imported_other_cert = handle_import_certificate(
        &other_storage,
        &other_settings_paths,
        &other_only_secrets,
        ImportCertificatePayload {
            certificate_pem: TEST_CERT_PEM.to_string(),
            private_key_pem: TEST_KEY_PEM.to_string(),
            description: None,
        },
    )
    .unwrap();

    let passphrase = "rollback-test-passphrase-123";
    let bundle = handle_build_backup_bundle(
        &other_storage,
        &other_settings_paths,
        &other_only_secrets,
        &BackupExportRequest {
            sections: BackupExportSections::default(),
            include_encrypted_secrets: true,
            passphrase: Some(passphrase.to_string()),
        },
    )
    .unwrap();
    let backup_bytes = serde_json::to_vec(&bundle).unwrap();

    // Case 1: Pre-apply dry-run validation fails -> MUST roll back local state WITHOUT calling rollback_gateway()
    let val_spy = SpyFailingGatewayApplier::failing_validation();
    let val_err = handle_apply_backup_bytes(
        &storage,
        &paths,
        &secret_store,
        &val_spy,
        &backup_bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        Some(passphrase),
    )
    .unwrap_err();
    assert!(val_err.message.contains("rollback"));
    assert_eq!(val_spy.rollbacks(), 0);
    assert_eq!(
        storage.project_repository().list_projects().unwrap()[0].name,
        "KeepMe"
    );
    assert!(!paths
        .certificates_dir()
        .join(format!("{}.crt", imported_other_cert.id))
        .exists());
    assert!(secret_store
        .get_secret(&SecretRef::new("tls", &imported_other_cert.id))
        .unwrap()
        .is_none());

    // Case 2: Gateway apply rejects candidate -> CaddyConfigService handles its own pre-commit rollback,
    // local storage/settings/certs roll back cleanly, and original GatewayError is preserved (not INTERNAL_ERROR).
    let _ = &provider;
    let apply_spy = SpyFailingGatewayApplier::failing_apply();
    let apply_err = handle_apply_backup_bytes(
        &storage,
        &paths,
        &secret_store,
        &apply_spy,
        &backup_bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        Some(passphrase),
    )
    .unwrap_err();
    assert_eq!(
        apply_err.code,
        locops_core::domain::app_error::ErrorCode::GatewayError
    );
    assert!(apply_err.message.contains("rollback") || apply_err.message.contains("rejected"));
    assert_eq!(apply_spy.rollbacks(), 0);

    let projs_after = storage.project_repository().list_projects().unwrap();
    assert_eq!(projs_after.len(), 1);
    assert_eq!(projs_after[0].name, "KeepMe");
    assert_eq!(
        storage.route_repository().list_all_routes().unwrap()[0]
            .domain
            .as_str(),
        "keep.localhost"
    );
    assert_eq!(
        handle_settings_get(&paths).unwrap().theme_id,
        "emerald-console"
    );
    assert!(!paths
        .certificates_dir()
        .join(format!("{}.crt", imported_other_cert.id))
        .exists());
    assert!(secret_store
        .get_secret(&SecretRef::new("tls", &imported_other_cert.id))
        .unwrap()
        .is_none());
    assert!(!fs::read_dir(paths.backups_dir())
        .unwrap()
        .filter_map(Result::ok)
        .collect::<Vec<_>>()
        .is_empty());
}

#[test]
fn rejects_orphan_tls_private_keys_in_encrypted_secrets() {
    let dir = tempdir().unwrap();
    let paths = test_paths(dir.path());
    let storage = SqliteStorage::open_in_memory().unwrap();
    let secret_store = InMemorySecretStore::new();
    let provider = CaddyGatewayProvider::simulated();

    let payload = BackupPayload::default();
    let payload_sha256 = compute_canonical_payload_sha256(&payload).unwrap();
    let created_at_epoch_s = 1_700_000_000u64;
    let passphrase = "orphan-key-test-passphrase-12";
    let envelope = encrypt_backup_secrets(
        &BackupSecretsPayload {
            tls_private_keys: vec![BackupTlsKeySecret {
                cert_id: "orphan-cert".to_string(),
                fingerprint_sha256: "AA:BB:CC".to_string(),
                private_key_pem: TEST_KEY_PEM.to_string(),
            }],
            sensitive_route_headers: Vec::new(),
        },
        passphrase,
        BACKUP_SCHEMA_VERSION,
        created_at_epoch_s,
    )
    .unwrap();

    let bundle = LocOpsBackupBundle {
        schema_version: BACKUP_SCHEMA_VERSION,
        app_version: "0.1.0".to_string(),
        created_at_epoch_s,
        source_platform: current_platform_name().to_string(),
        includes_encrypted_secrets: true,
        payload_sha256,
        payload,
        encrypted_secrets: Some(envelope),
    };
    let bytes = serde_json::to_vec(&bundle).unwrap();

    assert!(handle_apply_backup_bytes(
        &storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Merge,
        BackupRestoreSections::default(),
        Some(passphrase),
    )
    .is_err());
    assert!(secret_store
        .get_secret(&SecretRef::new("tls", "orphan-cert"))
        .unwrap()
        .is_none());
}

#[test]
fn rejects_oversized_files() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("huge.json");
    let big = vec![b'a'; MAX_BACKUP_FILE_BYTES + 10];
    fs::write(&file, big).unwrap();
    assert!(read_bounded_backup_file(&file).is_err());
}

#[test]
fn custom_certificate_and_encrypted_tls_key_roundtrip() {
    use crate::certificates::{handle_import_certificate, ImportCertificatePayload};

    let dir = tempdir().unwrap();
    let src_paths = test_paths(&dir.path().join("src"));
    let src_storage = SqliteStorage::open_in_memory().unwrap();
    let src_secrets = InMemorySecretStore::new();
    let provider = CaddyGatewayProvider::simulated();

    let imported = handle_import_certificate(
        &src_storage,
        &src_paths,
        &src_secrets,
        ImportCertificatePayload {
            certificate_pem: TEST_CERT_PEM.to_string(),
            private_key_pem: TEST_KEY_PEM.to_string(),
            description: Some("Local Test".to_string()),
        },
    )
    .unwrap();

    let passphrase = "tls-cert-backup-passphrase-123";
    let bundle = handle_build_backup_bundle(
        &src_storage,
        &src_paths,
        &src_secrets,
        &BackupExportRequest {
            sections: BackupExportSections::default(),
            include_encrypted_secrets: true,
            passphrase: Some(passphrase.to_string()),
        },
    )
    .unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let raw_text = std::str::from_utf8(&bytes).unwrap();
    assert!(!raw_text.contains("ExampleKeyDataNotReal"));
    assert!(!raw_text.contains("BEGIN PRIVATE KEY"));

    // Restore onto clean destination paths/storage/secrets
    let dst_paths = test_paths(&dir.path().join("dst"));
    let dst_storage = SqliteStorage::open_in_memory().unwrap();
    let dst_secrets = InMemorySecretStore::new();

    let outcome = handle_apply_backup_bytes(
        &dst_storage,
        &dst_paths,
        &dst_secrets,
        &provider,
        &bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        Some(passphrase),
    )
    .unwrap();
    assert_eq!(outcome.certificates_restored, 1);
    assert_eq!(outcome.secrets_restored, 1);

    let restored_cert = dst_storage
        .certificate_repository()
        .get_by_id(&imported.id)
        .unwrap()
        .expect("restored cert metadata");
    let restored_cert_file = PathBuf::from(restored_cert.cert_path.unwrap());
    assert!(restored_cert_file.exists());
    assert_eq!(
        fs::read_to_string(&restored_cert_file).unwrap().trim(),
        TEST_CERT_PEM.trim()
    );

    let restored_key_ref = restored_cert.key_ref.expect("key_ref restored");
    let restored_key = dst_secrets
        .get_secret(&SecretRef::from_uri(&restored_key_ref).unwrap())
        .unwrap()
        .expect("private key stored in SecretStore");
    assert_eq!(restored_key.expose_str().unwrap(), TEST_KEY_PEM);
}

#[test]
fn imports_legacy_v1_settings_backup_into_v2() {
    let dir = tempdir().unwrap();
    let src_paths = test_paths(&dir.path().join("src"));
    let src_storage = SqliteStorage::open_in_memory().unwrap();
    let src_secrets = InMemorySecretStore::new();
    let provider = CaddyGatewayProvider::simulated();

    let mut bundle = handle_build_backup_bundle(
        &src_storage,
        &src_paths,
        &src_secrets,
        &BackupExportRequest {
            sections: BackupExportSections {
                include_settings: true,
                include_managed_config: false,
                include_saved_configs: false,
                include_certificates: false,
            },
            include_encrypted_secrets: false,
            passphrase: None,
        },
    )
    .unwrap();

    // Downgrade exported settings snapshot to legacy v1 shape without backup_retention_count
    let mut legacy_snap = bundle.payload.settings.take().expect("settings payload");
    legacy_snap.schema_version = 1;
    legacy_snap.locale = "ru-RU".to_string();
    legacy_snap.backup_retention_count = None;
    bundle.payload.settings = Some(legacy_snap);
    bundle.payload_sha256 =
        compute_canonical_payload_sha256(&bundle.payload).expect("canonical sha");

    let bytes = serde_json::to_vec(&bundle).unwrap();
    let dst_paths = test_paths(&dir.path().join("dst"));
    let dst_storage = SqliteStorage::open_in_memory().unwrap();
    let dst_secrets = InMemorySecretStore::new();

    let preview = handle_preview_backup_bytes(
        &dst_storage,
        &dst_paths,
        &dst_secrets,
        &provider,
        &bytes,
        BackupRestoreMode::Merge,
        BackupRestoreSections::default(),
        None,
    )
    .unwrap();
    assert!(preview.integrity_valid);
    assert!(preview.can_apply);

    let outcome = handle_apply_backup_bytes(
        &dst_storage,
        &dst_paths,
        &dst_secrets,
        &provider,
        &bytes,
        BackupRestoreMode::Merge,
        BackupRestoreSections::default(),
        None,
    )
    .unwrap();
    assert!(outcome.settings_restored);

    let restored = handle_settings_get(&dst_paths).unwrap();
    assert_eq!(restored.schema_version, 2);
    assert_eq!(restored.locale, "ru-RU");
    assert_eq!(
        restored.backup_retention_count,
        DEFAULT_BACKUP_RETENTION_COUNT
    );
}

#[test]
fn merge_reimport_of_freshly_exported_bundle_reports_zero_caddyfile_diff() {
    use crate::certificates::{handle_import_certificate, ImportCertificatePayload};
    use locops_core::domain::models::{DomainName, Project, Route, TlsMode, UpstreamTarget};

    let dir = tempdir().unwrap();
    let paths = test_paths(dir.path());
    let storage = SqliteStorage::open(paths.database_path(), paths.backups_dir()).unwrap();
    let secret_store = InMemorySecretStore::new();
    let provider = CaddyGatewayProvider::simulated();

    let p1 = Project::new("Zeta", None, 100).unwrap();
    let p2 = Project::new("Alpha", None, 101).unwrap();
    storage.project_repository().save_project(&p1).unwrap();
    storage.project_repository().save_project(&p2).unwrap();

    let _cert = handle_import_certificate(
        &storage,
        &paths,
        &secret_store,
        ImportCertificatePayload {
            certificate_pem: TEST_CERT_PEM.to_string(),
            private_key_pem: TEST_KEY_PEM.to_string(),
            description: Some("Merge Diff Test Cert".to_string()),
        },
    )
    .unwrap();

    // Insert routes deliberately in reverse alphabetical domain order
    let r_z = Route::new(
        p1.id,
        DomainName::parse("z-app.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 4001).unwrap(),
        TlsMode::InternalCa,
        100,
    );
    let r_m = Route::new(
        p2.id,
        DomainName::parse("m-app.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 4002).unwrap(),
        TlsMode::CustomCert,
        101,
    );
    let r_a = Route::new(
        p1.id,
        DomainName::parse("a-app.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 4003).unwrap(),
        TlsMode::Auto,
        102,
    );
    storage.route_repository().save_route(&r_z).unwrap();
    storage.route_repository().save_route(&r_m).unwrap();
    storage.route_repository().save_route(&r_a).unwrap();

    let bundle = handle_build_backup_bundle(
        &storage,
        &paths,
        &secret_store,
        &BackupExportRequest {
            sections: BackupExportSections::default(),
            include_encrypted_secrets: false,
            passphrase: None,
        },
    )
    .unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();

    let preview = handle_preview_backup_bytes(
        &storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Merge,
        BackupRestoreSections::default(),
        None,
    )
    .unwrap();

    let diff = preview.config_diff.expect("config diff present");
    assert!(
        !diff.has_changes,
        "re-importing same backup in Merge mode must report zero diff, got caddyfile: {}",
        diff.unified_caddyfile_diff
    );
    assert!(diff.unified_caddyfile_diff.is_empty());
    assert_eq!(diff.caddyfile_lines_added, 0);
    assert_eq!(diff.caddyfile_lines_removed, 0);
}

#[test]
fn backup_export_preview_and_restore_restores_route_firewall_rules() {
    use crate::firewall::{
        collect_all_route_firewall_snapshots_for_storage, handle_apply_firewall_rule,
        remove_route_bound_firewall_rules, CreateFirewallRulePayload,
    };
    use locops_core::application::firewall_service::FirewallService;
    use locops_core::application::in_memory::{InMemoryFirewallDiscovery, InMemoryFirewallManager};
    use locops_core::domain::models::{DomainName, Project, Route, TlsMode, UpstreamTarget};

    let dir = tempdir().unwrap();
    let paths = test_paths(dir.path());
    let storage = SqliteStorage::open(paths.database_path(), paths.backups_dir()).unwrap();
    let secret_store = InMemorySecretStore::new();
    let provider = CaddyGatewayProvider::simulated();
    let fw_manager = std::sync::Arc::new(InMemoryFirewallManager::new());
    let fw_discovery = std::sync::Arc::new(InMemoryFirewallDiscovery::new());
    let fw_service = FirewallService::new(fw_manager, fw_discovery);

    let proj = Project::new("FW Backup Proj", None, 100).unwrap();
    storage.project_repository().save_project(&proj).unwrap();

    let route = Route::new(
        proj.id,
        DomainName::parse("fw-backup.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 8099).unwrap(),
        TlsMode::Disabled,
        100,
    );
    storage.route_repository().save_route(&route).unwrap();

    let rule_id = format!("route-{}-9443", route.id);
    handle_apply_firewall_rule(
        &fw_service,
        CreateFirewallRulePayload {
            rule_id: rule_id.clone(),
            display_name: "LocOps Route fw-backup.localhost:9443".to_string(),
            direction: Some("Inbound".to_string()),
            action: Some("Allow".to_string()),
            protocol: Some("TCP".to_string()),
            port: 9443,
            profile: Some("Private".to_string()),
            profiles: Vec::new(),
            remote_ips: Vec::new(),
            route_id: Some(route.id.to_string()),
        },
    )
    .unwrap();

    let fw_snaps = collect_all_route_firewall_snapshots_for_storage(&fw_service, &storage);
    let bundle = handle_build_backup_bundle_with_firewall(
        &storage,
        &paths,
        &secret_store,
        &BackupExportRequest {
            sections: BackupExportSections::default(),
            include_encrypted_secrets: false,
            passphrase: None,
        },
        &fw_snaps,
    )
    .unwrap();
    assert_eq!(bundle.payload.route_firewall_rules.len(), 1);
    let bytes = serde_json::to_vec(&bundle).unwrap();

    // Simulate clean host where project/route/firewall rule were removed
    storage
        .project_repository()
        .delete_project(&proj.id)
        .unwrap();
    remove_route_bound_firewall_rules(&fw_service, &[route.id.to_string()]);
    assert!(fw_service.query_scoped_rule(&rule_id).unwrap().is_none());

    let preview = handle_preview_backup_bytes_with_firewall(
        &storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        None,
        &BTreeSet::new(),
    )
    .unwrap();
    assert_eq!(preview.firewall_rules_count, 1);
    assert_eq!(preview.missing_firewall_rules_count, 1);

    let (outcome, sync_opt) = handle_apply_backup_bytes_with_firewall(
        &storage,
        &paths,
        &secret_store,
        &provider,
        &bytes,
        BackupRestoreMode::Replace,
        BackupRestoreSections::default(),
        None,
        Some(&fw_service),
    )
    .unwrap();
    assert!(outcome.restored);
    assert_eq!(outcome.firewall_restored_ports, vec![9443]);
    assert!(outcome.firewall_warning.is_none());
    assert!(sync_opt.is_some());
    assert_eq!(
        fw_service
            .query_scoped_rule(&rule_id)
            .unwrap()
            .expect("restored rule")
            .port,
        9443
    );
}

#[test]
fn test_managed_backup_sessions_isolation_and_symlink_rejection() {
    let sessions = ManagedBackupSessions::new();
    assert!(sessions.resolve_path("").is_err());
    assert!(sessions.resolve_path("   ").is_err());
    assert!(sessions.resolve_path("unknown-session-id").is_err());

    // FIFO eviction at capacity (MAX_ACTIVE_IMPORT_SESSIONS = 5)
    let mut ids = Vec::new();
    for idx in 0..=MAX_ACTIVE_IMPORT_SESSIONS {
        let sid = sessions
            .register_path(PathBuf::from(format!(
                "/tmp/backup-{idx}.locops-backup.json"
            )))
            .expect("register path");
        ids.push(sid);
    }
    assert!(
        sessions.resolve_path(&ids[0]).is_err(),
        "oldest session should be evicted when capacity exceeds {MAX_ACTIVE_IMPORT_SESSIONS}"
    );
    assert!(sessions
        .resolve_path(&ids[MAX_ACTIVE_IMPORT_SESSIONS])
        .is_ok());

    sessions.remove(&ids[MAX_ACTIVE_IMPORT_SESSIONS]);
    assert!(sessions
        .resolve_path(&ids[MAX_ACTIVE_IMPORT_SESSIONS])
        .is_err());

    #[cfg(unix)]
    {
        let dir = tempdir().unwrap();
        let real_file = dir.path().join("real.locops-backup.json");
        fs::write(&real_file, b"{}").unwrap();
        let link_file = dir.path().join("link.locops-backup.json");
        std::os::unix::fs::symlink(&real_file, &link_file).unwrap();
        assert!(
            read_bounded_backup_file(&link_file).is_err(),
            "symlinks must be rejected by read_bounded_backup_file"
        );
    }
}
