use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "windows"))]
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroize;

use locops_core::domain::{
    AppError, CertificateMetadata, CertificateSource, SecretRef, SecretValue, TlsMode,
    SECRET_URI_SCHEME,
};
use locops_core::ports::{CertificateRepositoryPort, RouteRepositoryPort, SecretStorePort};
use locops_platform::{parse_pem_certificate, validate_key_pem};
use locops_storage::SqliteStorage;

use crate::paths::AppPaths;

use super::{current_epoch_s, ImportCertificatePayload};

#[cfg(not(target_os = "windows"))]
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
        use std::io::Write;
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
        use std::io::Write;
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
