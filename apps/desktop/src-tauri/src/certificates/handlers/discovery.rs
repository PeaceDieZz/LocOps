use std::collections::HashSet;
use std::path::{Path, PathBuf};

use locops_core::domain::{
    AppError, CertificateMetadata, CertificateSource, CertificateStatus, Route, RouteStatus,
    TlsMode,
};
use locops_core::ports::{CertificateRepositoryPort, RouteRepositoryPort};
use locops_gateway::CaddyGatewayProvider;
use locops_platform::{
    is_loopback_tcp_listening, parse_der_certificate, parse_pem_certificate,
    probe_loopback_tls_leaf_der, NativeCaTrustAdapter,
};
use locops_storage::SqliteStorage;

use crate::paths::AppPaths;

use super::ca::handle_get_ca_status;
use super::current_epoch_s;

/// Recursively scans a directory for `.crt` or `.pem` certificate files.
fn scan_certificate_files(dir: &Path, results: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                scan_certificate_files(&path, results);
            } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if ext.eq_ignore_ascii_case("crt") || ext.eq_ignore_ascii_case("pem") {
                    results.push(path);
                }
            }
        }
    }
}

pub(super) fn classify_live_certificate_source(
    issuer: &str,
    tls_mode: TlsMode,
    domain: &str,
) -> CertificateSource {
    if tls_mode == TlsMode::CustomCert {
        return CertificateSource::CustomImported;
    }
    let issuer_lower = issuer.to_ascii_lowercase();
    if issuer_lower.contains("caddy local") {
        return CertificateSource::CaddyInternalCa;
    }
    if issuer_lower.contains("let's encrypt")
        || issuer_lower.contains("zerossl")
        || issuer_lower.contains("google trust")
        || issuer_lower.contains("sectigo")
        || issuer_lower.contains("buypass")
        || issuer_lower.contains("(staging)")
        || issuer_lower.contains("r3")
        || issuer_lower.contains("r10")
        || issuer_lower.contains("r11")
        || issuer_lower.contains("e5")
        || issuer_lower.contains("e6")
    {
        return CertificateSource::CaddyAcme;
    }
    if tls_mode == TlsMode::InternalCa || is_local_domain_for_internal_ca(domain) {
        CertificateSource::CaddyInternalCa
    } else if tls_mode == TlsMode::Auto {
        CertificateSource::CaddyAcme
    } else {
        CertificateSource::SelfSigned
    }
}

fn collect_cert_domains_lower(cert: &CertificateMetadata) -> Vec<String> {
    let mut domains = Vec::new();
    let cn = cert.subject_cn.trim().to_ascii_lowercase();
    if !cn.is_empty() {
        domains.push(cn);
    }
    for san in &cert.sans {
        let s = san.trim().to_ascii_lowercase();
        if !s.is_empty() && !domains.contains(&s) {
            domains.push(s);
        }
    }
    domains
}

pub(super) fn should_skip_stale_disk_cert(
    cert: &CertificateMetadata,
    source: CertificateSource,
    live_domains: &HashSet<String>,
) -> bool {
    if cert.is_root_ca || source != CertificateSource::CaddyInternalCa {
        return false;
    }
    if cert.status != CertificateStatus::Expired {
        return false;
    }
    let cert_domains = collect_cert_domains_lower(cert);
    !cert_domains.is_empty() && cert_domains.iter().any(|d| live_domains.contains(d))
}

/// Lists all active TLS certificates across custom imports, live Gateway TLS listeners, and Caddy storage.
pub fn handle_list_certificates(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    paths: &AppPaths,
    ca_trust: &NativeCaTrustAdapter,
) -> Result<Vec<CertificateMetadata>, AppError> {
    const MAX_LIVE_ROUTE_PROBES: usize = 64;
    let now = current_epoch_s();
    let mut certificates = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut live_domains = HashSet::new();

    let routes: Vec<Route> = storage
        .route_repository()
        .list_all_routes()
        .unwrap_or_default();

    // 1. Load custom imported certificates from SQLite
    let repo = storage.certificate_repository();
    if let Ok(custom_certs) = repo.list_all() {
        for mut cert in custom_certs {
            let (status, days) = CertificateMetadata::evaluate_expiry(
                cert.not_before_epoch_s,
                cert.not_after_epoch_s,
                now,
                true,
            );
            cert.status = status;
            cert.days_until_expiry = days;
            seen_ids.insert(cert.id.clone());
            certificates.push(cert);
        }
    }

    // 2. Query Caddy CA status (live Admin API, local public cache, or OS trust store fallback)
    let mut caddy_ca_trusted = true;
    if let Ok(ca_status) = handle_get_ca_status(provider, paths, ca_trust) {
        caddy_ca_trusted = ca_status.is_system_trusted;
        if let Some(ref root_pem) = ca_status.root_cert_pem {
            if let Ok(mut root_meta) =
                parse_pem_certificate(root_pem, CertificateSource::CaddyInternalCa)
            {
                let (status, days) = CertificateMetadata::evaluate_expiry(
                    root_meta.not_before_epoch_s,
                    root_meta.not_after_epoch_s,
                    now,
                    ca_status.is_system_trusted,
                );
                root_meta.status = status;
                root_meta.days_until_expiry = days;
                root_meta.cert_path = ca_status.root_cert_path.clone();

                if seen_ids.insert(root_meta.id.clone()) {
                    certificates.push(root_meta);
                }
            }
        }
    }

    // 3. Probe live loopback HTTPS listener (:443) for active HTTPS route leaf certificates
    let active_https_routes: Vec<(&str, TlsMode)> = {
        let mut seen_domains = HashSet::new();
        let mut selected = Vec::new();
        for route in &routes {
            if route.status != RouteStatus::Active || route.tls_mode == TlsMode::Disabled {
                continue;
            }
            let domain = route.domain.as_str();
            let domain_lower = domain.to_ascii_lowercase();
            if seen_domains.insert(domain_lower) {
                selected.push((domain, route.tls_mode));
                if selected.len() >= MAX_LIVE_ROUTE_PROBES {
                    break;
                }
            }
        }
        selected
    };

    if !active_https_routes.is_empty() && is_loopback_tcp_listening(443, 150) {
        for (domain, tls_mode) in active_https_routes {
            let Some(der_bytes) = probe_loopback_tls_leaf_der(443, domain, 350) else {
                continue;
            };
            let Ok(mut meta) = parse_der_certificate(&der_bytes, CertificateSource::SelfSigned)
            else {
                continue;
            };
            let source = classify_live_certificate_source(&meta.issuer, tls_mode, domain);
            meta.source = source;
            let is_trusted = if source == CertificateSource::CaddyInternalCa {
                caddy_ca_trusted
            } else {
                true
            };
            let (status, days) = CertificateMetadata::evaluate_expiry(
                meta.not_before_epoch_s,
                meta.not_after_epoch_s,
                now,
                is_trusted,
            );
            meta.status = status;
            meta.days_until_expiry = days;

            for covered in collect_cert_domains_lower(&meta) {
                live_domains.insert(covered);
            }
            live_domains.insert(domain.to_ascii_lowercase());

            if seen_ids.insert(meta.id.clone()) {
                certificates.push(meta);
            }
        }
    }

    // 4. Scan Caddy certificates directory on disk as fallback / ACME & stopped-gateway discovery
    let mut cert_dirs: Vec<PathBuf> = Vec::new();
    if let Some(caddy_certs_dir) = CaddyGatewayProvider::default_certificates_dir() {
        cert_dirs.push(caddy_certs_dir);
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(sys_root) = std::env::var("SystemRoot") {
            let service_certs_dir = PathBuf::from(sys_root)
                .join("System32")
                .join("config")
                .join("systemprofile")
                .join("AppData")
                .join("Roaming")
                .join("Caddy")
                .join("certificates");
            if !cert_dirs.contains(&service_certs_dir) {
                cert_dirs.push(service_certs_dir);
            }
        }
    }

    for caddy_certs_dir in cert_dirs {
        if caddy_certs_dir.exists() {
            let mut file_paths = Vec::new();
            scan_certificate_files(&caddy_certs_dir, &mut file_paths);

            for path in file_paths {
                let path_str = path.to_string_lossy();
                // Skip root or intermediate CA files already handled
                if path_str.ends_with("root.crt") || path_str.ends_with("intermediate.crt") {
                    continue;
                }

                if let Ok(content) = std::fs::read_to_string(&path) {
                    let source = if path_str.contains("acme")
                        || path_str.contains("letsencrypt")
                        || path_str.contains("zerossl")
                    {
                        CertificateSource::CaddyAcme
                    } else if path_str.contains("local") {
                        CertificateSource::CaddyInternalCa
                    } else {
                        CertificateSource::SelfSigned
                    };

                    if let Ok(mut meta) = parse_pem_certificate(&content, source) {
                        let is_trusted = if source == CertificateSource::CaddyInternalCa {
                            caddy_ca_trusted
                        } else {
                            true
                        };
                        let (status, days) = CertificateMetadata::evaluate_expiry(
                            meta.not_before_epoch_s,
                            meta.not_after_epoch_s,
                            now,
                            is_trusted,
                        );
                        meta.status = status;
                        meta.days_until_expiry = days;
                        meta.cert_path = Some(path.display().to_string());

                        if should_skip_stale_disk_cert(&meta, source, &live_domains) {
                            continue;
                        }
                        if seen_ids.insert(meta.id.clone()) {
                            certificates.push(meta);
                        }
                    }
                }
            }
        }
    }

    // 5. Correlate with configured routes to populate in_use_by_routes
    correlate_certificates_with_routes(&mut certificates, &routes);

    Ok(certificates)
}

fn is_local_domain_for_internal_ca(domain: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    d == "localhost"
        || d.ends_with(".localhost")
        || d.ends_with(".local")
        || d.ends_with(".internal")
        || d.ends_with(".test")
        || d == "127.0.0.1"
        || d == "::1"
}

pub(super) fn correlate_certificates_with_routes(
    certificates: &mut [CertificateMetadata],
    routes: &[locops_core::domain::Route],
) {
    use locops_core::domain::RouteStatus;

    for cert in certificates {
        let mut matched_routes = Vec::new();
        for route in routes {
            if route.status != RouteStatus::Active || route.tls_mode == TlsMode::Disabled {
                continue;
            }
            let domain_str = route.domain.as_str();
            let matches = if cert.is_root_ca && cert.source == CertificateSource::CaddyInternalCa {
                route.tls_mode == TlsMode::InternalCa
                    || (route.tls_mode == TlsMode::Auto
                        && is_local_domain_for_internal_ca(domain_str))
            } else if cert.source == CertificateSource::CustomImported {
                route.tls_mode == TlsMode::CustomCert && cert.matches_domain(domain_str)
            } else {
                cert.matches_domain(domain_str)
            };

            if matches && !matched_routes.iter().any(|existing| existing == domain_str) {
                matched_routes.push(domain_str.to_string());
            }
        }
        cert.in_use_by_routes = matched_routes;
    }
}

/// Retrieves a specific certificate by its unique ID.
pub fn handle_get_certificate(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    paths: &AppPaths,
    ca_trust: &NativeCaTrustAdapter,
    id: &str,
) -> Result<Option<CertificateMetadata>, AppError> {
    let all = handle_list_certificates(storage, provider, paths, ca_trust)?;
    Ok(all.into_iter().find(|c| c.id == id))
}
