//! Unit and contract tests for Certificate domain models and CertificateService (LOC-0042).

use std::sync::Arc;

use locops_core::application::{
    CertificateService, InMemoryCaTrustAdapter, InMemoryCertificateRepository,
    InMemoryRouteRepository,
};
use locops_core::domain::{
    CaTrustStatus, CertificateMetadata, CertificateSource, CertificateStatus, DomainName,
    ProjectId, Route, TlsMode, UpstreamTarget,
};
use locops_core::{CertificateRepositoryPort, RouteRepositoryPort};

#[test]
fn test_certificate_metadata_expiry_evaluation() {
    let now = 1_700_000_000; // Reference current time

    // 1. Valid certificate expiring in 30 days
    let not_before = now - 100_000;
    let not_after = now + (30 * 86400);
    let (status, days) = CertificateMetadata::evaluate_expiry(not_before, not_after, now, true);
    assert_eq!(status, CertificateStatus::Valid);
    assert_eq!(days, 30);

    // 2. Expiring soon certificate expiring in 5 days
    let not_after_soon = now + (5 * 86400);
    let (status_soon, days_soon) =
        CertificateMetadata::evaluate_expiry(not_before, not_after_soon, now, true);
    assert_eq!(status_soon, CertificateStatus::ExpiringSoon);
    assert_eq!(days_soon, 5);

    // 3. Expired certificate expired 2 days ago
    let not_after_expired = now - (2 * 86400);
    let (status_expired, days_expired) =
        CertificateMetadata::evaluate_expiry(not_before, not_after_expired, now, true);
    assert_eq!(status_expired, CertificateStatus::Expired);
    assert_eq!(days_expired, -2);

    // 4. Untrusted root CA
    let (status_untrusted, _) =
        CertificateMetadata::evaluate_expiry(not_before, not_after, now, false);
    assert_eq!(status_untrusted, CertificateStatus::UntrustedRoot);
}

#[test]
fn test_certificate_metadata_short_lived_expiry_evaluation() {
    let now = 1_700_000_000;
    let twelve_hours = 12 * 3600;

    // 1. Fresh 12h Caddy Internal CA leaf cert with 11h remaining -> Valid (not ExpiringSoon)
    let nb_fresh = now - 3600;
    let na_fresh = nb_fresh + twelve_hours;
    let (status_fresh, days_fresh) =
        CertificateMetadata::evaluate_expiry(nb_fresh, na_fresh, now, true);
    assert_eq!(status_fresh, CertificateStatus::Valid);
    assert_eq!(days_fresh, 0);

    // 2. 12h leaf cert with 2h remaining (<= 3h threshold) -> ExpiringSoon
    let nb_renew = now - (10 * 3600);
    let na_renew = nb_renew + twelve_hours;
    let (status_renew, days_renew) =
        CertificateMetadata::evaluate_expiry(nb_renew, na_renew, now, true);
    assert_eq!(status_renew, CertificateStatus::ExpiringSoon);
    assert_eq!(days_renew, 0);

    // 3. Expired 12h leaf cert -> Expired (even when untrusted)
    let nb_exp = now - (13 * 3600);
    let na_exp = nb_exp + twelve_hours;
    let (status_exp, days_exp) = CertificateMetadata::evaluate_expiry(nb_exp, na_exp, now, false);
    assert_eq!(status_exp, CertificateStatus::Expired);
    assert!(days_exp <= 0);
}

#[test]
fn test_certificate_metadata_domain_matching() {
    let cert = CertificateMetadata {
        id: "cert-123".to_string(),
        source: CertificateSource::CaddyInternalCa,
        subject_cn: "api.localhost".to_string(),
        sans: vec![
            "*.locops.internal".to_string(),
            "dashboard.test".to_string(),
            "127.0.0.1".to_string(),
        ],
        issuer: "Caddy Local Authority - 2026 ECC Root".to_string(),
        not_before_epoch_s: 1_700_000_000,
        not_after_epoch_s: 1_710_000_000,
        serial_number: "4a:5b:6c:7d".to_string(),
        fingerprint_sha256: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99".to_string(),
        key_algorithm: "ECDSA P-256".to_string(),
        is_root_ca: false,
        status: CertificateStatus::Valid,
        days_until_expiry: 115,
        in_use_by_routes: Vec::new(),
        cert_path: None,
        key_ref: None,
        created_at_epoch_s: 1_700_000_000,
    };

    // Subject CN match
    assert!(cert.matches_domain("api.localhost"));
    assert!(cert.matches_domain("API.LOCALHOST"));

    // SAN exact match
    assert!(cert.matches_domain("dashboard.test"));

    // SAN wildcard match
    assert!(cert.matches_domain("app.locops.internal"));
    assert!(cert.matches_domain("auth.locops.internal"));

    // Non-matching domains
    assert!(!cert.matches_domain("other.test"));
    assert!(!cert.matches_domain("nested.sub.locops.internal"));
    assert!(!cert.matches_domain("localhost"));
}

#[test]
fn test_certificate_service_aggregation_and_route_correlation() {
    let repo = Arc::new(InMemoryCertificateRepository::new());
    let ca_trust = Arc::new(InMemoryCaTrustAdapter::new());
    let route_repo = Arc::new(InMemoryRouteRepository::new());

    // Register two routes
    let proj_id = ProjectId::new();
    let r1 = Route::new(
        proj_id,
        DomainName::parse("app.localhost").unwrap(),
        UpstreamTarget::new("127.0.0.1", 3000).unwrap(),
        TlsMode::InternalCa,
        1_700_000_000,
    );
    let r2 = Route::new(
        proj_id,
        DomainName::parse("custom.local").unwrap(),
        UpstreamTarget::new("127.0.0.1", 4000).unwrap(),
        TlsMode::CustomCert,
        1_700_000_000,
    );
    route_repo.save_route(&r1).unwrap();
    route_repo.save_route(&r2).unwrap();

    // Create a custom imported cert in repo
    let custom_cert = CertificateMetadata {
        id: "custom-cert-id".to_string(),
        source: CertificateSource::CustomImported,
        subject_cn: "custom.local".to_string(),
        sans: vec!["custom.local".to_string()],
        issuer: "Custom Local Root".to_string(),
        not_before_epoch_s: 1_700_000_000,
        not_after_epoch_s: 1_730_000_000,
        serial_number: "01:02:03".to_string(),
        fingerprint_sha256: "11:22:33:44:55".to_string(),
        key_algorithm: "RSA 2048".to_string(),
        is_root_ca: false,
        status: CertificateStatus::Valid,
        days_until_expiry: 347,
        in_use_by_routes: Vec::new(),
        cert_path: Some("/certs/custom.crt".to_string()),
        key_ref: Some("locops-secret://tls/custom_key".to_string()),
        created_at_epoch_s: 1_700_000_000,
    };
    repo.save(&custom_cert).unwrap();

    // Discovered Caddy cert for *.localhost
    let caddy_cert = CertificateMetadata {
        id: "caddy-cert-id".to_string(),
        source: CertificateSource::CaddyInternalCa,
        subject_cn: "app.localhost".to_string(),
        sans: vec!["app.localhost".to_string(), "*.localhost".to_string()],
        issuer: "Caddy Local Authority - 2026 ECC Root".to_string(),
        not_before_epoch_s: 1_700_000_000,
        not_after_epoch_s: 1_710_000_000,
        serial_number: "ff:ee:dd".to_string(),
        fingerprint_sha256: "AA:BB:CC:DD".to_string(),
        key_algorithm: "ECDSA P-256".to_string(),
        is_root_ca: false,
        status: CertificateStatus::Valid,
        days_until_expiry: 115,
        in_use_by_routes: Vec::new(),
        cert_path: None,
        key_ref: None,
        created_at_epoch_s: 1_700_000_000,
    };

    let service = CertificateService::new(repo.clone(), ca_trust.clone(), route_repo.clone());
    let combined = service.list_certificates(vec![caddy_cert]).unwrap();

    assert_eq!(combined.len(), 2);

    // Caddy cert should correlate with app.localhost
    let found_caddy = combined
        .iter()
        .find(|c| c.source == CertificateSource::CaddyInternalCa)
        .unwrap();
    assert!(found_caddy
        .in_use_by_routes
        .contains(&"app.localhost".to_string()));

    // Custom cert should correlate with custom.local
    let found_custom = combined
        .iter()
        .find(|c| c.source == CertificateSource::CustomImported)
        .unwrap();
    assert!(found_custom
        .in_use_by_routes
        .contains(&"custom.local".to_string()));

    // Verify deletion
    let deleted = service.delete_certificate("custom-cert-id").unwrap();
    assert!(deleted);
    let after_delete = service.list_certificates(vec![]).unwrap();
    assert_eq!(after_delete.len(), 0);
}

#[test]
fn test_certificate_service_ca_trust_assessment() {
    let repo = Arc::new(InMemoryCertificateRepository::new());
    let ca_trust = Arc::new(InMemoryCaTrustAdapter::new());
    let route_repo = Arc::new(InMemoryRouteRepository::new());

    let root_pem = "-----BEGIN CERTIFICATE-----\nMIICMockRootPEM...\n-----END CERTIFICATE-----";
    let status_untrusted = CaTrustStatus {
        ca_id: "local".to_string(),
        ca_name: "Caddy Local Authority".to_string(),
        root_common_name: "Caddy Local Authority - 2026 ECC Root".to_string(),
        is_system_trusted: false,
        root_cert_pem: Some(root_pem.to_string()),
        root_cert_path: None,
        trust_store_name: None,
        thumbprint_sha256: "AA:BB:CC:DD:EE".to_string(),
        remediation_hint: None,
    };

    let service = CertificateService::new(repo, ca_trust.clone(), route_repo);

    // Initially untrusted
    let assessed = service.assess_ca_trust(status_untrusted.clone()).unwrap();
    assert!(!assessed.is_system_trusted);
    assert!(assessed.remediation_hint.is_some());

    // Mark as trusted in mock adapter
    ca_trust.set_trusted(root_pem, true);
    let assessed_trusted = service.assess_ca_trust(status_untrusted).unwrap();
    assert!(assessed_trusted.is_system_trusted);
    assert!(assessed_trusted.remediation_hint.is_none());
}
