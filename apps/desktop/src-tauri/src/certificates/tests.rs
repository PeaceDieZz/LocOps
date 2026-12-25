use super::*;
use tempfile::tempdir;

const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIDKzCCAhOgAwIBAgIQS0Vi5GnxTYFBj1cMYKy0jzANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQD\nDAp0ZXN0LmxvY2FsMB4XDTI2MTExNTAzMDMzOVoXDTI3MTExNTAzMjMzOVowFTETMBEGA1UEAwwK\ndGVzdC5sb2NhbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKk8DtCpbCfpARiVCWf5\nVx5xYyHS7TIgd7m36ARHuwve4P951hNzaoZPcIVGUPhsxpdCyiHAv8m2AXD+XNRQzXXMnJdk+Fkm\nYSWBNtjzFu6WvxVA5SDPC5Lu8xhV9XH97fhHKFDvy0LGWv/vF6EnYWOlF1TA/sVnVj2AKAzBcWXO\nYl5MUCCLOPxNc3xKmOAJEfyfBWB0atE9DFCZw8q4Jpny3eQM35iCgp3+I1VD28aNgVJwLrem8QSw\nIGimqtzAH1iTRn9tacUgXaELmSxOijyapwqeBWX3+iOroFgDjjZM4ByOLPb5FO45QPJevaqESPuJ\nBQBMzHG4vaav2mlJjSUCAwEAAaN3MHUwDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUF\nBwMCBggrBgEFBQcDATAlBgNVHREEHjAcggp0ZXN0LmxvY2Fsgg5hcGkudGVzdC5sb2NhbDAdBgNV\nHQ4EFgQUarxATnRAfHS0ozK4wGrem5rdE7wwDQYJKoZIhvcNAQELBQADggEBAIaZLdmAfm09HMfr\nUWd1ZWwYrPHI6urmVAkNSkhVxHO6k0DzQjOtAy6Dh2VqbfAd6YWpRVTBLn318LqQF4FnZc6Rf7E4\niSKImNYgX4c6DFsMf6Nbj1yMWyUhvRLA6LSjPfZKdn9ti+RMyldUUkUBzGfAbS63RG/hdl28jF2N\nwY/TYRKrDe9hyqh5FqGtG9VRhSl010gtHQ5hnNQhxfkVhOO122znSwmun7cJLXadsUZTN2TjtbO0\nrhpjRtkLttHCztnU3t1dOLWSfLf32ZTretksSP+XGnKTD/pmdNm2TAmv341fjQF5zn8sWGN+6UHA\ntvY2zD5GD2/JeLmx87azdx4=\n-----END CERTIFICATE-----";

const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgExampleKeyDataNotReal\n-----END PRIVATE KEY-----";

#[test]
fn test_import_and_delete_certificate() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths {
        data_dir: dir.path().join("data"),
        config_dir: dir.path().join("config"),
        log_dir: dir.path().join("logs"),
        cache_dir: dir.path().join("cache"),
        resource_dir: dir.path().join("bundle"),
    };

    let storage = SqliteStorage::open_in_memory().expect("storage");
    let provider = CaddyGatewayProvider::simulated();
    let ca_trust = NativeCaTrustAdapter::new();
    let secret_store = locops_secrets::InMemorySecretStore::new();

    let payload = ImportCertificatePayload {
        certificate_pem: TEST_CERT_PEM.to_string(),
        private_key_pem: TEST_KEY_PEM.to_string(),
        description: Some("Test Custom Cert".to_string()),
    };

    // 1. Import certificate stores key in SecretStore instead of plaintext .key file
    let imported =
        handle_import_certificate(&storage, &paths, &secret_store, payload).expect("import cert");
    assert_eq!(imported.subject_cn, "test.local");
    assert_eq!(imported.source, CertificateSource::CustomImported);
    assert!(imported.cert_path.is_some());
    let key_ref = imported.key_ref.as_ref().expect("key_ref required");
    assert!(
        key_ref.starts_with(SECRET_URI_SCHEME),
        "key_ref must use locops-secret:// URI, got {key_ref}"
    );
    assert!(!paths.private_keys_dir().exists());

    // Verify public cert exists on disk & private key materializes cleanly when needed
    let cert_file = PathBuf::from(imported.cert_path.as_ref().unwrap());
    assert!(cert_file.exists());
    let materialized = materialize_private_key(
        &imported.id,
        key_ref,
        &secret_store,
        &paths.runtime_tls_dir(),
    )
    .expect("materialize key");
    assert!(materialized.exists());
    assert_eq!(
        std::fs::read_to_string(&materialized).unwrap(),
        TEST_KEY_PEM
    );

    // 2. List certificates includes the imported cert
    let list =
        handle_list_certificates(&storage, &provider, &paths, &ca_trust).expect("list certs");
    assert!(list.iter().any(|c| c.id == imported.id));

    // 3. Get certificate by ID
    let found = handle_get_certificate(&storage, &provider, &paths, &ca_trust, &imported.id)
        .expect("get cert")
        .expect("must find");
    assert_eq!(found.id, imported.id);

    // 4. Delete certificate cleans up SecretStore, materialized runtime key, and public cert
    let deleted = handle_delete_certificate(&storage, &paths, &secret_store, &imported.id)
        .expect("delete cert");
    assert!(deleted);
    assert!(!cert_file.exists());
    assert!(!materialized.exists());
    assert_eq!(
        secret_store
            .get_secret(&SecretRef::from_uri(key_ref).unwrap())
            .unwrap(),
        None
    );

    // 5. Verify gone from list
    let after_delete =
        handle_list_certificates(&storage, &provider, &paths, &ca_trust).expect("list certs");
    assert!(!after_delete.iter().any(|c| c.id == imported.id));
}

#[test]
fn test_migrate_legacy_private_keys_moves_disk_key_to_secret_store() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths {
        data_dir: dir.path().join("data"),
        config_dir: dir.path().join("config"),
        log_dir: dir.path().join("logs"),
        cache_dir: dir.path().join("cache"),
        resource_dir: dir.path().join("bundle"),
    };
    std::fs::create_dir_all(paths.private_keys_dir()).unwrap();

    let in_dir_key = paths.private_keys_dir().join("legacy.key");
    let outside_key = dir.path().join("outside-unrelated.key");
    std::fs::write(&in_dir_key, TEST_KEY_PEM).expect("write legacy key");
    std::fs::write(&outside_key, TEST_KEY_PEM).expect("write outside key");

    let storage = SqliteStorage::open_in_memory().expect("storage");
    let mut meta = parse_pem_certificate(TEST_CERT_PEM, CertificateSource::CustomImported)
        .expect("parse cert");
    meta.key_ref = Some(in_dir_key.display().to_string());
    storage.certificate_repository().save(&meta).expect("save");

    let mut outside_meta = meta.clone();
    outside_meta.id = "outside-cert-id".to_string();
    outside_meta.fingerprint_sha256 = "0".repeat(64);
    outside_meta.key_ref = Some(outside_key.display().to_string());
    storage
        .certificate_repository()
        .save(&outside_meta)
        .expect("save outside");

    let secret_store = locops_secrets::InMemorySecretStore::new();
    let migrated = migrate_legacy_private_keys(&storage, &secret_store, &paths);
    assert_eq!(migrated, 1);
    assert!(
        !in_dir_key.exists(),
        "Legacy plaintext .key file inside private_keys_dir must be removed after migration"
    );
    assert!(
        outside_key.exists(),
        "Paths outside private_keys_dir must NEVER be touched or deleted by migration"
    );

    let updated = storage
        .certificate_repository()
        .get_by_id(&meta.id)
        .unwrap()
        .unwrap();
    let new_uri = updated.key_ref.expect("migrated key_ref");
    assert!(new_uri.starts_with(SECRET_URI_SCHEME));
    let stored = secret_store
        .get_secret(&SecretRef::from_uri(&new_uri).unwrap())
        .unwrap()
        .expect("secret stored");
    assert_eq!(stored.expose_str().unwrap(), TEST_KEY_PEM);
}

#[test]
fn test_validate_ca_export_path_rejects_traversal_wrong_ext_and_protected_dirs() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths {
        data_dir: dir.path().join("data"),
        config_dir: dir.path().join("config"),
        log_dir: dir.path().join("logs"),
        cache_dir: dir.path().join("cache"),
        resource_dir: dir.path().join("bundle"),
    };
    std::fs::create_dir_all(&paths.config_dir).unwrap();
    std::fs::create_dir_all(paths.secrets_dir()).unwrap();

    assert!(validate_ca_export_path(Path::new("relative.crt"), &paths).is_err());
    assert!(validate_ca_export_path(&dir.path().join("../escape.crt"), &paths).is_err());
    assert!(validate_ca_export_path(&dir.path().join("bad.json"), &paths).is_err());
    assert!(validate_ca_export_path(&paths.secrets_dir().join("vault.crt"), &paths).is_err());
    assert!(validate_ca_export_path(&paths.config_dir.join("settings.pem"), &paths).is_err());
    assert!(validate_ca_export_path(&paths.certificates_dir().join("ca.crt"), &paths).is_err());
    assert!(validate_ca_export_path(&paths.log_dir.join("leak.pem"), &paths).is_err());
    assert!(validate_ca_export_path(&paths.runtime_tls_dir().join("tmp.crt"), &paths).is_err());

    let valid = dir.path().join("Desktop").join("caddy-root.crt");
    assert_eq!(validate_ca_export_path(&valid, &paths).unwrap(), valid);
}

#[test]
fn test_correlate_caddy_root_ca_matches_internal_ca_and_local_auto_routes() {
    use locops_core::domain::{
        CertificateStatus, DomainName, ProjectId, Route, RouteStatus, UpstreamTarget,
    };

    let pid = ProjectId::new();
    let make_route = |domain: &str, tls_mode: TlsMode, status: RouteStatus| {
        let mut route = Route::new(
            pid,
            DomainName::parse(domain).unwrap(),
            UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
            tls_mode,
            1000,
        );
        route.status = status;
        route
    };

    let routes = vec![
        make_route("api.localhost", TlsMode::InternalCa, RouteStatus::Active),
        make_route("web.local", TlsMode::Auto, RouteStatus::Active),
        make_route(
            "disabled-ca.local",
            TlsMode::InternalCa,
            RouteStatus::Inactive,
        ),
        make_route(
            "disabled-auto.localhost",
            TlsMode::Auto,
            RouteStatus::Inactive,
        ),
        make_route("public.example.com", TlsMode::Auto, RouteStatus::Active),
        make_route("plain.local", TlsMode::Disabled, RouteStatus::Active),
        make_route("custom.local", TlsMode::CustomCert, RouteStatus::Active),
        make_route(
            "custom-off.local",
            TlsMode::CustomCert,
            RouteStatus::Inactive,
        ),
    ];

    let root_ca = CertificateMetadata {
        id: "root-ca-1".to_string(),
        source: CertificateSource::CaddyInternalCa,
        subject_cn: "Caddy Local Authority - 2026 ECC Root".to_string(),
        sans: Vec::new(),
        issuer: "Caddy Local Authority".to_string(),
        not_before_epoch_s: 100,
        not_after_epoch_s: 2_000_000_000,
        serial_number: "01".to_string(),
        fingerprint_sha256: "AA:BB".to_string(),
        key_algorithm: "ECDSA P-256".to_string(),
        is_root_ca: true,
        status: CertificateStatus::Valid,
        days_until_expiry: 365,
        in_use_by_routes: Vec::new(),
        cert_path: None,
        key_ref: None,
        created_at_epoch_s: 1000,
    };

    let custom_cert = CertificateMetadata {
        id: "custom-1".to_string(),
        source: CertificateSource::CustomImported,
        subject_cn: "*.local".to_string(),
        sans: vec!["*.local".to_string()],
        issuer: "Custom CA".to_string(),
        not_before_epoch_s: 100,
        not_after_epoch_s: 2_000_000_000,
        serial_number: "02".to_string(),
        fingerprint_sha256: "CC:DD".to_string(),
        key_algorithm: "RSA 2048".to_string(),
        is_root_ca: false,
        status: CertificateStatus::Valid,
        days_until_expiry: 365,
        in_use_by_routes: Vec::new(),
        cert_path: None,
        key_ref: None,
        created_at_epoch_s: 1000,
    };

    let mut certs = [root_ca, custom_cert];
    correlate_certificates_with_routes(&mut certs, &routes);
    assert_eq!(
        certs[0].in_use_by_routes,
        vec!["api.localhost".to_string(), "web.local".to_string()]
    );
    assert_eq!(certs[1].in_use_by_routes, vec!["custom.local".to_string()]);
}

#[test]
fn test_get_ca_status_hydrates_cached_root_when_provider_offline() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths {
        data_dir: dir.path().join("data"),
        config_dir: dir.path().join("config"),
        log_dir: dir.path().join("logs"),
        cache_dir: dir.path().join("cache"),
        resource_dir: dir.path().join("bundle"),
    };

    let cache_path = cached_caddy_root_ca_path(&paths);
    std::fs::create_dir_all(cache_path.parent().unwrap()).expect("mkdirs");
    std::fs::write(&cache_path, TEST_CERT_PEM).expect("write cached root ca");

    let provider = CaddyGatewayProvider::simulated();
    let ca_trust = NativeCaTrustAdapter::new();
    let status = handle_get_ca_status(&provider, &paths, &ca_trust).expect("ca status");

    assert_eq!(status.root_common_name, "test.local");
    assert!(status.root_cert_pem.is_some());
    assert!(!status.thumbprint_sha256.is_empty());
    assert!(status.remediation_hint.is_none());
}

#[test]
fn test_validate_ca_export_path_rejects_unc_and_traversal() {
    let dir = tempdir().expect("tempdir");
    let paths = AppPaths {
        data_dir: dir.path().join("data"),
        config_dir: dir.path().join("config"),
        log_dir: dir.path().join("logs"),
        cache_dir: dir.path().join("cache"),
        resource_dir: dir.path().join("bundle"),
    };

    assert!(validate_ca_export_path(Path::new(r"\\attacker\share\ca.crt"), &paths).is_err());
    assert!(validate_ca_export_path(Path::new("//attacker/share/ca.pem"), &paths).is_err());
    assert!(validate_ca_export_path(&dir.path().join("..").join("escape.crt"), &paths).is_err());
    assert!(validate_ca_export_path(&dir.path().join("exported-root.crt"), &paths).is_ok());
}

#[test]
fn test_classify_live_certificate_source_and_stale_disk_filtering() {
    assert_eq!(
        classify_live_certificate_source(
            "Caddy Local Authority - 2026 ECC Root",
            TlsMode::Auto,
            "example.com"
        ),
        CertificateSource::CaddyInternalCa
    );
    assert_eq!(
        classify_live_certificate_source("R10 Let's Encrypt", TlsMode::Auto, "app.webdevs.fun"),
        CertificateSource::CaddyAcme
    );
    assert_eq!(
        classify_live_certificate_source("Unknown Issuer", TlsMode::InternalCa, "app.localhost"),
        CertificateSource::CaddyInternalCa
    );
    assert_eq!(
        classify_live_certificate_source("My Custom Org", TlsMode::CustomCert, "custom.local"),
        CertificateSource::CustomImported
    );

    let mut live_domains = HashSet::new();
    live_domains.insert("app.localhost".to_string());

    let mut expired_disk_leaf =
        parse_pem_certificate(TEST_CERT_PEM, CertificateSource::CaddyInternalCa).expect("parse");
    expired_disk_leaf.is_root_ca = false;
    expired_disk_leaf.subject_cn = "app.localhost".to_string();
    expired_disk_leaf.sans = vec!["app.localhost".to_string()];
    expired_disk_leaf.status = CertificateStatus::Expired;
    assert!(should_skip_stale_disk_cert(
        &expired_disk_leaf,
        CertificateSource::CaddyInternalCa,
        &live_domains
    ));

    let mut valid_disk_leaf = expired_disk_leaf.clone();
    valid_disk_leaf.status = CertificateStatus::Valid;
    assert!(!should_skip_stale_disk_cert(
        &valid_disk_leaf,
        CertificateSource::CaddyInternalCa,
        &live_domains
    ));

    let mut other_domain_leaf = expired_disk_leaf;
    other_domain_leaf.subject_cn = "other.localhost".to_string();
    other_domain_leaf.sans = vec!["other.localhost".to_string()];
    assert!(!should_skip_stale_disk_cert(
        &other_domain_leaf,
        CertificateSource::CaddyInternalCa,
        &live_domains
    ));
}
