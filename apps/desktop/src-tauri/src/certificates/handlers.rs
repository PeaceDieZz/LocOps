//! TLS Certificate inventory, CA trust lifecycle, and HTTPS workflows (LOC-0042).

use std::collections::HashSet;
use std::fmt;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
#[cfg(not(target_os = "windows"))]
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use locops_core::domain::{
    AppError, CaTrustStatus, CertificateMetadata, CertificateSource, CertificateStatus, Route,
    RouteStatus, SecretRef, SecretValue, TlsMode, SECRET_URI_SCHEME,
};
use locops_core::ports::{
    CaTrustPort, CertificateRepositoryPort, RouteRepositoryPort, SecretStorePort,
};
use locops_gateway::CaddyGatewayProvider;
use locops_platform::{
    is_loopback_tcp_listening, parse_der_certificate, parse_pem_certificate,
    probe_loopback_tls_leaf_der, validate_key_pem, NativeCaTrustAdapter,
};
use locops_storage::SqliteStorage;

use crate::paths::AppPaths;

/// Payload for importing a user-provided custom certificate and private key.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportCertificatePayload {
    pub certificate_pem: String,
    pub private_key_pem: String,
    pub description: Option<String>,
}

impl fmt::Debug for ImportCertificatePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportCertificatePayload")
            .field("certificate_pem_len", &self.certificate_pem.len())
            .field("private_key_pem", &"[REDACTED]")
            .field("description", &self.description)
            .finish()
    }
}

impl Drop for ImportCertificatePayload {
    fn drop(&mut self) {
        self.private_key_pem.zeroize();
    }
}

#[cfg(not(target_os = "windows"))]
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn current_epoch_s() -> i64 {
    locops_core::current_epoch_s_i64()
}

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

fn classify_live_certificate_source(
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

fn should_skip_stale_disk_cert(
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

fn correlate_certificates_with_routes(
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

/// Bounded chunked zero-overwrite and removal of a sensitive file on disk (rejecting symlinks).
fn scrub_and_remove_file(path: &Path) {
    let _ = locops_platform::fs_atomic::scrub_and_remove_file(path);
}

/// Scrubs and removes all materialized `.key` files inside `paths.runtime_tls_dir()`.
pub fn cleanup_runtime_tls_dir(paths: &AppPaths) {
    let dir = paths.runtime_tls_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("key") {
            scrub_and_remove_file(&p);
        }
    }
}

fn write_restricted_key_file(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let parent = path
        .parent()
        .ok_or_else(|| AppError::platform("Runtime TLS key path missing parent directory"))?;
    std::fs::create_dir_all(parent).map_err(|e| {
        AppError::platform(format!(
            "Failed to create runtime TLS directory '{}': {e}",
            parent.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            AppError::platform(format!(
                "Failed setting 0700 permissions on runtime TLS directory '{}': {e}",
                parent.display()
            ))
        })?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("runtime");
        let tmp_path = parent.join(format!(".{stem}.{}.{seq}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true).mode(0o600);
        #[cfg(target_os = "linux")]
        opts.custom_flags(libc::O_NOFOLLOW);

        let mut file = opts.open(&tmp_path).map_err(|e| {
            AppError::platform(format!(
                "Failed creating temporary runtime key file '{}': {e}",
                tmp_path.display()
            ))
        })?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            scrub_and_remove_file(&tmp_path);
            return Err(AppError::platform(format!(
                "Failed writing temporary runtime key file '{}': {e}",
                tmp_path.display()
            )));
        }
        drop(file);
        if let Err(e) = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
        {
            scrub_and_remove_file(&tmp_path);
            return Err(AppError::platform(format!(
                "Failed enforcing 0600 permissions on '{}': {e}",
                tmp_path.display()
            )));
        }

        std::fs::rename(&tmp_path, path).map_err(|e| {
            scrub_and_remove_file(&tmp_path);
            AppError::platform(format!(
                "Failed atomically committing runtime key file '{}': {e}",
                path.display()
            ))
        })
    }

    #[cfg(target_os = "windows")]
    {
        locops_platform::windows::security::write_restricted_file_current_user(path, bytes).map_err(
            |e| {
                AppError::platform(format!(
                    "Failed securing runtime TLS key '{}': {e}",
                    path.display()
                ))
            },
        )
    }

    #[cfg(all(not(unix), not(target_os = "windows")))]
    {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("runtime");
        let tmp_path = parent.join(format!(".{stem}.{}.{seq}.tmp", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                AppError::platform(format!(
                    "Failed creating temporary runtime key file '{}': {e}",
                    tmp_path.display()
                ))
            })?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            scrub_and_remove_file(&tmp_path);
            return Err(AppError::platform(format!(
                "Failed writing temporary runtime key file '{}': {e}",
                tmp_path.display()
            )));
        }
        drop(file);
        std::fs::rename(&tmp_path, path).map_err(|e| {
            scrub_and_remove_file(&tmp_path);
            AppError::platform(format!(
                "Failed atomically committing runtime key file '{}': {e}",
                path.display()
            ))
        })
    }
}

/// Computes the runtime key path without touching disk (used for Caddyfile previews).
#[must_use]
pub fn expected_runtime_key_path(cert_id: &str, key_ref: &str, runtime_tls_dir: &Path) -> PathBuf {
    if key_ref.starts_with(SECRET_URI_SCHEME) {
        runtime_tls_dir.join(format!("{cert_id}.key"))
    } else {
        PathBuf::from(key_ref)
    }
}

/// Resolves a `key_ref` (`locops-secret://...` or legacy path) into a disk key path
/// readable by Caddy with restricted `0o600` permissions on Unix.
pub fn materialize_private_key(
    cert_id: &str,
    key_ref: &str,
    secret_store: &dyn SecretStorePort,
    runtime_tls_dir: &Path,
) -> Result<PathBuf, AppError> {
    if !key_ref.starts_with(SECRET_URI_SCHEME) {
        return Ok(PathBuf::from(key_ref));
    }

    let secret_ref = SecretRef::from_uri(key_ref)?;
    let secret = secret_store.get_secret(&secret_ref)?.ok_or_else(|| {
        AppError::not_found(format!(
            "Private key secret missing from SecretStore for certificate '{cert_id}'"
        ))
    })?;

    let target = runtime_tls_dir.join(format!("{cert_id}.key"));
    write_restricted_key_file(&target, secret.expose_bytes())?;
    Ok(target)
}

/// Migrates legacy disk `.key` paths confined to `paths.private_keys_dir()` into `SecretStorePort`
/// (`locops-secret://tls/<id>`), safely scrubbing and deleting the legacy plaintext `.key` files.
pub fn migrate_legacy_private_keys(
    storage: &SqliteStorage,
    secret_store: &dyn SecretStorePort,
    paths: &AppPaths,
) -> usize {
    let keys_dir = paths.private_keys_dir();
    let Ok(canonical_keys_dir) = std::fs::canonicalize(&keys_dir) else {
        return 0;
    };

    let repo = storage.certificate_repository();
    let Ok(certs) = repo.list_all() else {
        return 0;
    };

    const MAX_KEY_FILE_BYTES: usize = 65_536;
    let mut migrated = 0usize;
    for mut cert in certs {
        let Some(ref key_ref) = cert.key_ref else {
            continue;
        };
        if key_ref.starts_with(SECRET_URI_SCHEME) {
            continue;
        }
        let legacy_path = PathBuf::from(key_ref);
        let Ok(meta) = std::fs::symlink_metadata(&legacy_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Ok(canonical_legacy) = std::fs::canonicalize(&legacy_path) else {
            continue;
        };
        if !canonical_legacy.starts_with(&canonical_keys_dir) {
            tracing::warn!(
                cert_id = %cert.id,
                "Skipping legacy key migration for path outside managed private_keys_dir"
            );
            continue;
        }

        let Ok(file) = std::fs::File::open(&canonical_legacy) else {
            continue;
        };
        let mut key_bytes = Vec::new();
        if file
            .take((MAX_KEY_FILE_BYTES + 1) as u64)
            .read_to_end(&mut key_bytes)
            .is_err()
            || key_bytes.is_empty()
            || key_bytes.len() > MAX_KEY_FILE_BYTES
        {
            key_bytes.zeroize();
            continue;
        }

        let secret_ref = SecretRef::new("tls", &cert.id)
            .with_description(format!("Migrated TLS private key for {}", cert.subject_cn));
        if secret_store
            .set_secret(&secret_ref, &SecretValue::from_bytes(key_bytes))
            .is_err()
        {
            continue;
        }

        cert.key_ref = Some(secret_ref.to_uri());
        if repo.save(&cert).is_ok() {
            scrub_and_remove_file(&canonical_legacy);
            migrated += 1;
            tracing::info!(
                cert_id = %cert.id,
                "Migrated legacy TLS private key into SecretStore"
            );
        }
    }

    migrated
}

/// Imports an external PEM certificate and private key safely, persisting the private key in `SecretStorePort`.
pub fn handle_import_certificate(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    payload: ImportCertificatePayload,
) -> Result<CertificateMetadata, AppError> {
    let cert_pem = payload.certificate_pem.trim();
    let key_pem = payload.private_key_pem.trim();

    // 1. Parse and validate public certificate
    let mut meta = parse_pem_certificate(cert_pem, CertificateSource::CustomImported)?;

    // 2. Validate private key format
    validate_key_pem(key_pem)?;

    // 3. Ensure public certificate directory exists
    let certs_dir = paths.certificates_dir();
    std::fs::create_dir_all(&certs_dir)
        .map_err(|e| AppError::platform(format!("Failed to create certificates directory: {e}")))?;

    // 4. Persist public certificate to disk and private key inside SecretStore
    let cert_file = certs_dir.join(format!("{}.crt", meta.id));
    std::fs::write(&cert_file, cert_pem)
        .map_err(|e| AppError::platform(format!("Failed to write certificate file: {e}")))?;

    let secret_ref = SecretRef::new("tls", &meta.id)
        .with_description(format!("TLS private key for {}", meta.subject_cn));
    secret_store.set_secret(&secret_ref, &SecretValue::from_str(key_pem))?;

    meta.cert_path = Some(cert_file.display().to_string());
    meta.key_ref = Some(secret_ref.to_uri());
    meta.created_at_epoch_s = current_epoch_s();

    // 5. Save metadata record to SQLite
    let repo = storage.certificate_repository();
    if let Err(err) = repo.save(&meta) {
        let _ = secret_store.delete_secret(&secret_ref);
        let _ = std::fs::remove_file(&cert_file);
        return Err(err);
    }

    // 6. Correlate with active CustomCert routes
    let route_repo = storage.route_repository();
    if let Ok(routes) = route_repo.list_all_routes() {
        let mut matched = Vec::new();
        for r in routes {
            if r.status == locops_core::domain::RouteStatus::Active
                && r.tls_mode == TlsMode::CustomCert
                && meta.matches_domain(r.domain.as_str())
            {
                let d = r.domain.as_str().to_string();
                if !matched.contains(&d) {
                    matched.push(d);
                }
            }
        }
        meta.in_use_by_routes = matched;
    }

    tracing::info!(
        cert_id = %meta.id,
        subject_cn = %meta.subject_cn,
        "Imported custom TLS certificate with SecretStore key storage"
    );

    Ok(meta)
}

/// Deletes a custom certificate, its SecretStore private key, and any materialized runtime files.
pub fn handle_delete_certificate(
    storage: &SqliteStorage,
    paths: &AppPaths,
    secret_store: &dyn SecretStorePort,
    id: &str,
) -> Result<bool, AppError> {
    let repo = storage.certificate_repository();
    let cert = repo.get_by_id(id)?.ok_or_else(|| {
        AppError::not_found(format!(
            "Certificate '{id}' not found in custom certificate inventory"
        ))
    })?;

    // Remove public certificate file if present
    if let Some(ref path_str) = cert.cert_path {
        let p = Path::new(path_str);
        if p.exists() {
            let _ = std::fs::remove_file(p);
        }
    }

    // Remove private key from SecretStore (or legacy path) plus any materialized runtime file
    if let Some(ref key_str) = cert.key_ref {
        if key_str.starts_with(SECRET_URI_SCHEME) {
            if let Ok(secret_ref) = SecretRef::from_uri(key_str) {
                let _ = secret_store.delete_secret(&secret_ref);
            }
        } else {
            let p = Path::new(key_str);
            scrub_and_remove_file(p);
        }
    }
    let runtime_key = paths.runtime_tls_dir().join(format!("{id}.key"));
    scrub_and_remove_file(&runtime_key);

    let deleted = repo.delete(id)?;
    tracing::info!(cert_id = %id, deleted = %deleted, "Deleted custom TLS certificate");
    Ok(deleted)
}

/// Returns the path where LocOps caches the public Caddy Local Authority root certificate (`root.crt`).
#[must_use]
pub fn cached_caddy_root_ca_path(paths: &AppPaths) -> PathBuf {
    paths.certificates_dir().join("caddy-local-root.crt")
}

fn cache_public_caddy_root_pem(paths: &AppPaths, pem: &str) {
    if pem.trim().is_empty()
        || parse_pem_certificate(pem, CertificateSource::CaddyInternalCa).is_err()
    {
        return;
    }
    let cache_path = cached_caddy_root_ca_path(paths);
    if std::fs::read_to_string(&cache_path)
        .ok()
        .is_some_and(|existing| existing == pem)
    {
        return;
    }
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&cache_path, pem);
}

/// Queries live Caddy PKI local CA status or falls back to cached/OS-trusted public root CA
/// so stopping Caddy does not falsely report an installed root CA as untrusted.
pub fn handle_get_ca_status(
    provider: &CaddyGatewayProvider,
    paths: &AppPaths,
    ca_trust: &NativeCaTrustAdapter,
) -> Result<CaTrustStatus, AppError> {
    let mut status = provider.get_pki_ca_status()?;

    if let Some(ref pem) = status.root_cert_pem {
        cache_public_caddy_root_pem(paths, pem);
    } else {
        let cache_path = cached_caddy_root_ca_path(paths);
        if let Ok(cached_pem) = std::fs::read_to_string(&cache_path) {
            if let Ok(meta) = parse_pem_certificate(&cached_pem, CertificateSource::CaddyInternalCa)
            {
                status.root_common_name = meta.subject_cn;
                status.thumbprint_sha256 = meta.fingerprint_sha256;
                status.root_cert_pem = Some(cached_pem);
                if status.root_cert_path.is_none() {
                    status.root_cert_path = Some(cache_path.display().to_string());
                }
                status.remediation_hint = None;
            }
        }
    }

    if status.root_cert_pem.is_none() {
        if let Some((pem, fp)) = ca_trust.find_trusted_caddy_local_ca() {
            if let Ok(meta) = parse_pem_certificate(&pem, CertificateSource::CaddyInternalCa) {
                status.root_common_name = meta.subject_cn;
            } else {
                status.root_common_name = "Caddy Local Authority".to_string();
            }
            cache_public_caddy_root_pem(paths, &pem);
            status.thumbprint_sha256 = fp;
            status.root_cert_pem = Some(pem);
            status.is_system_trusted = true;
            status.remediation_hint = None;
        }
    }

    let pem = status.root_cert_pem.as_deref().unwrap_or_default();
    if !pem.is_empty() {
        if let Some(der_fp) = NativeCaTrustAdapter::compute_der_sha256(pem) {
            status.thumbprint_sha256 = der_fp;
        }
    }

    if !status.thumbprint_sha256.is_empty() {
        if let Ok(trusted) = ca_trust.check_ca_trust(pem, &status.thumbprint_sha256) {
            status.is_system_trusted = trusted;
        }
    }

    Ok(status)
}

/// Validates user-specified destination path for CA root certificate export.
pub fn validate_ca_export_path(dest: &Path, paths: &AppPaths) -> Result<PathBuf, AppError> {
    let raw = dest.to_string_lossy();
    if raw.trim().is_empty() || raw.chars().any(char::is_control) {
        return Err(AppError::validation(
            "CA export path cannot be empty or contain control characters",
        ));
    }
    let has_unc_prefix = raw.starts_with("\\\\")
        || raw.starts_with("//")
        || matches!(
            dest.components().next(),
            Some(Component::Prefix(p))
                if matches!(
                    p.kind(),
                    std::path::Prefix::UNC(_, _) | std::path::Prefix::VerbatimUNC(_, _)
                )
        );
    if has_unc_prefix {
        return Err(AppError::validation(
            "CA export destination cannot be a UNC network path",
        ));
    }
    if !dest.is_absolute() {
        return Err(AppError::validation(
            "CA export destination path must be absolute",
        ));
    }
    if dest.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(AppError::validation(
            "CA export destination path cannot contain '..' traversal components",
        ));
    }

    let valid_ext = dest
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("crt") || e.eq_ignore_ascii_case("pem"));
    if !valid_ext {
        return Err(AppError::validation(
            "CA root export destination must end with '.crt' or '.pem'",
        ));
    }

    for ancestor in dest.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink() {
                return Err(AppError::validation(format!(
                    "CA export path cannot traverse symbolic link '{}'",
                    ancestor.display()
                )));
            }
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(AppError::validation(format!(
                        "CA export path cannot traverse reparse point '{}'",
                        ancestor.display()
                    )));
                }
            }
        }
    }

    let forbidden_prefixes = [
        paths.config_dir.clone(),
        paths.secrets_dir(),
        paths.backups_dir(),
        paths.database_path(),
        paths.certificates_dir(),
        paths.log_dir.clone(),
        paths.runtime_tls_dir(),
    ];
    let normalized_dest = dest.to_string_lossy().to_lowercase();
    for forbidden in &forbidden_prefixes {
        let norm_forbidden = forbidden.to_string_lossy().to_lowercase();
        if normalized_dest == norm_forbidden
            || normalized_dest.starts_with(&format!("{norm_forbidden}/"))
            || normalized_dest.starts_with(&format!("{norm_forbidden}\\"))
        {
            return Err(AppError::validation(
                "Refusing to export CA root certificate into protected application directory",
            ));
        }
    }

    Ok(dest.to_path_buf())
}

/// Exports Caddy local authority `root.crt` to a validated `.crt`/`.pem` path or standard export folder.
pub fn handle_export_ca_root(
    provider: &CaddyGatewayProvider,
    paths: &AppPaths,
    ca_trust: &NativeCaTrustAdapter,
    destination_path: Option<String>,
) -> Result<String, AppError> {
    let target_path = if let Some(dest) = destination_path {
        validate_ca_export_path(Path::new(&dest), paths)?
    } else {
        paths.data_dir.join("caddy-root.crt")
    };

    let status = handle_get_ca_status(provider, paths, ca_trust)?;
    let pem_content = if let Some(pem) = status.root_cert_pem {
        pem
    } else if let Some(ref cert_path) = status.root_cert_path {
        std::fs::read_to_string(cert_path).map_err(|e| {
            AppError::platform(format!("Failed to read root certificate from disk: {e}"))
        })?
    } else {
        return Err(AppError::platform(
            "Caddy local authority root certificate is not available",
        ));
    };

    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            AppError::platform(format!(
                "Failed to create export directory '{}': {e}",
                parent.display()
            ))
        })?;
    }

    std::fs::write(&target_path, pem_content)
        .map_err(|e| AppError::platform(format!("Failed to write root.crt: {e}")))?;

    tracing::info!(export_path = %target_path.display(), "Exported Caddy CA root certificate");
    Ok(target_path.display().to_string())
}

/// Installs the Caddy local authority root certificate into the operating system trust store.
pub fn handle_trust_ca(
    provider: &CaddyGatewayProvider,
    paths: &AppPaths,
    ca_trust: &NativeCaTrustAdapter,
) -> Result<CaTrustStatus, AppError> {
    let status = handle_get_ca_status(provider, paths, ca_trust)?;
    let pem = if let Some(ref p) = status.root_cert_pem {
        p.clone()
    } else if let Some(ref cert_path) = status.root_cert_path {
        std::fs::read_to_string(cert_path).map_err(|e| {
            AppError::platform(format!(
                "Root certificate cannot be read from {cert_path}: {e}"
            ))
        })?
    } else {
        return Err(AppError::platform(
            "Caddy local authority root certificate is not available",
        ));
    };

    ca_trust.install_ca_trust(&pem)?;
    handle_get_ca_status(provider, paths, ca_trust)
}

/// Uninstalls the Caddy local authority root certificate from the operating system trust store.
pub fn handle_untrust_ca(
    provider: &CaddyGatewayProvider,
    paths: &AppPaths,
    ca_trust: &NativeCaTrustAdapter,
) -> Result<CaTrustStatus, AppError> {
    let status = handle_get_ca_status(provider, paths, ca_trust)?;
    let pem = if let Some(ref p) = status.root_cert_pem {
        p.clone()
    } else if let Some(ref cert_path) = status.root_cert_path {
        std::fs::read_to_string(cert_path).unwrap_or_default()
    } else {
        String::new()
    };

    ca_trust.uninstall_ca_trust(&pem)?;
    handle_get_ca_status(provider, paths, ca_trust)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
