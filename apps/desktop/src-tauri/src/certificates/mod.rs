//! TLS Certificate inventory, CA trust lifecycle, and HTTPS workflows (LOC-0042).

use std::collections::HashSet;
use std::fmt;
use std::io::{Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
#[cfg(not(target_os = "windows"))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(test))]
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use locops_core::domain::{
    AppError, CaTrustStatus, CertificateMetadata, CertificateSource, SecretRef, SecretValue,
    TlsMode, SECRET_URI_SCHEME,
};
use locops_core::ports::{
    CaTrustPort, CertificateRepositoryPort, RouteRepositoryPort, SecretStorePort,
};
use locops_gateway::CaddyGatewayProvider;
use locops_platform::{parse_pem_certificate, validate_key_pem, NativeCaTrustAdapter};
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
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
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

/// Lists all active TLS certificates across custom imports and Caddy storage.
pub fn handle_list_certificates(
    storage: &SqliteStorage,
    provider: &CaddyGatewayProvider,
    paths: &AppPaths,
    ca_trust: &NativeCaTrustAdapter,
) -> Result<Vec<CertificateMetadata>, AppError> {
    let now = current_epoch_s();
    let mut certificates = Vec::new();
    let mut seen_ids = HashSet::new();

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
    if let Ok(ca_status) = handle_get_ca_status(provider, paths, ca_trust) {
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

    // 3. Scan Caddy certificates directory on disk for leaf and ACME certs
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
                        meta.cert_path = Some(path.display().to_string());
                        if seen_ids.insert(meta.id.clone()) {
                            certificates.push(meta);
                        }
                    }
                }
            }
        }
    }

    // 4. Correlate with configured routes to populate in_use_by_routes
    let route_repo = storage.route_repository();
    if let Ok(routes) = route_repo.list_all_routes() {
        correlate_certificates_with_routes(&mut certificates, &routes);
    }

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
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return;
    }

    if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
        let zeros = [0u8; 4096];
        let mut remaining = meta.len();
        let _ = file.rewind();
        while remaining > 0 {
            let chunk_len = remaining.min(zeros.len() as u64) as usize;
            if file.write_all(&zeros[..chunk_len]).is_err() {
                break;
            }
            remaining -= chunk_len as u64;
        }
        let _ = file.sync_all();
    }
    let _ = std::fs::remove_file(path);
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

// ---------------------------------------------------------------------------
// Tauri Command Handlers (async via spawn_blocking for I/O safety)
// ---------------------------------------------------------------------------

#[cfg(not(test))]
#[tauri::command]
pub async fn certificates_list(
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<Vec<CertificateMetadata>, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_list_certificates(&storage, provider.as_ref(), &paths, &ca_trust)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_list task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn certificates_get(
    id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<Option<CertificateMetadata>, AppError> {
    let storage = storage.require_ready()?;
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_get_certificate(&storage, provider.as_ref(), &paths, &ca_trust, &id)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_get task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn certificates_import(
    payload: ImportCertificatePayload,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
) -> Result<CertificateMetadata, AppError> {
    let storage = storage.require_ready()?;
    let paths = paths.inner().clone();
    let secret_store = secret_store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_import_certificate(&storage, &paths, secret_store.as_ref(), payload)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_import task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn certificates_delete(
    id: String,
    storage: tauri::State<'_, crate::storage_state::ManagedStorage>,
    paths: tauri::State<'_, AppPaths>,
    secret_store: tauri::State<'_, Arc<dyn SecretStorePort>>,
) -> Result<bool, AppError> {
    let storage = storage.require_ready()?;
    let paths = paths.inner().clone();
    let secret_store = secret_store.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_delete_certificate(&storage, &paths, secret_store.as_ref(), &id)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_delete task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn certificates_get_ca_status(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<CaTrustStatus, AppError> {
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_get_ca_status(provider.as_ref(), &paths, &ca_trust)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_get_ca_status task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn certificates_export_ca_root(
    destination_path: Option<String>,
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<String, AppError> {
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_export_ca_root(provider.as_ref(), &paths, &ca_trust, destination_path)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_export_ca_root task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn certificates_trust_ca(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<CaTrustStatus, AppError> {
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_trust_ca(provider.as_ref(), &paths, &ca_trust)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_trust_ca task join error: {e}")))?
}

#[cfg(not(test))]
#[tauri::command]
pub async fn certificates_untrust_ca(
    provider: tauri::State<'_, Arc<CaddyGatewayProvider>>,
    paths: tauri::State<'_, AppPaths>,
    ca_trust: tauri::State<'_, NativeCaTrustAdapter>,
) -> Result<CaTrustStatus, AppError> {
    let provider = provider.inner().clone();
    let paths = paths.inner().clone();
    let ca_trust = ca_trust.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        handle_untrust_ca(provider.as_ref(), &paths, &ca_trust)
    })
    .await
    .map_err(|e| AppError::internal(format!("certificates_untrust_ca task join error: {e}")))?
}

#[cfg(test)]
mod tests {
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
        let imported = handle_import_certificate(&storage, &paths, &secret_store, payload)
            .expect("import cert");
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
        assert!(
            validate_ca_export_path(&dir.path().join("..").join("escape.crt"), &paths).is_err()
        );
        assert!(validate_ca_export_path(&dir.path().join("exported-root.crt"), &paths).is_ok());
    }
}
