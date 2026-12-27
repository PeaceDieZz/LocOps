use std::path::{Component, Path, PathBuf};

use locops_core::domain::{AppError, CaTrustStatus, CertificateSource};
use locops_core::ports::CaTrustPort;
use locops_gateway::CaddyGatewayProvider;
use locops_platform::{parse_pem_certificate, NativeCaTrustAdapter};

use crate::paths::AppPaths;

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
