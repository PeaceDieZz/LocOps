//! Cross-platform Certificate Authority trust store inspection and lifecycle (LOC-0042).

use std::process::Command;

use locops_core::domain::app_error::AppError;
use locops_core::ports::CaTrustPort;
use sha2::{Digest, Sha256};

use crate::process_exec::{run_command_with_timeout, DEFAULT_COMMAND_TIMEOUT};

/// Computes whether a PEM string (single cert or bundle) contains a certificate
/// whose X.509 DER SHA-256 fingerprint equals `clean_hex_sha256`.
#[must_use]
pub fn pem_matches_der_thumbprint(pem: &str, clean_hex_sha256: &str) -> bool {
    let target = clean_hex_sha256
        .replace([':', ' '], "")
        .to_ascii_uppercase();
    if target.is_empty() {
        return false;
    }

    for entry in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()).flatten() {
        let mut hasher = Sha256::new();
        hasher.update(&entry.contents);
        let hash_hex = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>();
        if hash_hex.eq_ignore_ascii_case(&target) {
            return true;
        }
    }

    false
}

/// Native operating system Certificate Authority trust adapter.
#[derive(Debug, Clone, Default)]
pub struct NativeCaTrustAdapter;

impl NativeCaTrustAdapter {
    /// Creates a new `NativeCaTrustAdapter` instance.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Computes SHA-256 fingerprint from PEM certificate binary DER payload.
    #[must_use]
    pub fn compute_der_sha256(pem_str: &str) -> Option<String> {
        use x509_parser::pem::parse_x509_pem;
        let (_, pem) = parse_x509_pem(pem_str.as_bytes()).ok()?;
        Some(Self::compute_der_sha256_bytes(&pem.contents))
    }

    /// Computes colon-separated SHA-256 hex fingerprint from raw DER bytes.
    #[must_use]
    pub fn compute_der_sha256_bytes(der_bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(der_bytes);
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Inspects the OS trusted root store directly for an installed `Caddy Local Authority`
    /// self-signed root certificate and returns `(pem, colon_separated_sha256)` when present.
    ///
    /// Used as an unprivileged offline fallback when the Caddy service/Admin API is stopped
    /// and Caddy's private data directory is owned by a service account (e.g. `LocalSystem`).
    #[must_use]
    pub fn find_trusted_caddy_local_ca(&self) -> Option<(String, String)> {
        #[cfg(windows)]
        {
            find_windows_trusted_caddy_local_ca()
        }
        #[cfg(target_os = "linux")]
        {
            find_linux_trusted_caddy_local_ca()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            None
        }
    }
}

/// Encodes raw DER bytes as a standard 64-column PEM `CERTIFICATE` block.
#[must_use]
pub fn encode_der_as_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }

    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(line) {
            pem.push_str(s);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn is_caddy_local_authority_root(der_bytes: &[u8]) -> bool {
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der_bytes) else {
        return false;
    };
    cert.subject() == cert.issuer()
        && cert
            .subject()
            .to_string()
            .to_ascii_lowercase()
            .contains("caddy local authority")
}

#[cfg(windows)]
fn find_windows_trusted_caddy_local_ca() -> Option<(String, String)> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
        CertOpenSystemStoreW,
    };

    let root_u16: Vec<u16> = "ROOT\0".encode_utf16().collect();
    // SAFETY: `root_u16` is NUL-terminated UTF-16 ("ROOT\0"); all CryptoAPI store and
    // certificate context handles are checked for null and freed/closed on every path.
    unsafe {
        let h_store = CertOpenSystemStoreW(0, root_u16.as_ptr());
        if h_store.is_null() {
            return None;
        }

        let mut p_ctx = CertEnumCertificatesInStore(h_store, std::ptr::null());
        let mut found: Option<(String, String)> = None;

        while !p_ctx.is_null() {
            if let Some(ctx) = p_ctx.as_ref() {
                if ctx.cbCertEncoded > 0 && !ctx.pbCertEncoded.is_null() {
                    let der_bytes =
                        std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize);
                    if is_caddy_local_authority_root(der_bytes) {
                        let pem = encode_der_as_pem(der_bytes);
                        let fp = NativeCaTrustAdapter::compute_der_sha256_bytes(der_bytes);
                        found = Some((pem, fp));
                        CertFreeCertificateContext(p_ctx);
                        break;
                    }
                }
            }
            p_ctx = CertEnumCertificatesInStore(h_store, p_ctx);
        }

        let _ = CertCloseStore(h_store, 0);
        found
    }
}

#[cfg(target_os = "linux")]
fn find_linux_trusted_caddy_local_ca() -> Option<(String, String)> {
    use std::io::Read;
    const MAX_CERT_FILE_BYTES: u64 = 512 * 1024;

    for dir in ["/etc/ssl/certs", "/usr/local/share/ca-certificates"] {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Ok(file) = std::fs::File::open(&path) else {
                continue;
            };
            let mut bytes = Vec::new();
            if file
                .take(MAX_CERT_FILE_BYTES + 1)
                .read_to_end(&mut bytes)
                .is_err()
                || (bytes.len() as u64) > MAX_CERT_FILE_BYTES
            {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            for block in x509_parser::pem::Pem::iter_from_buffer(text.as_bytes()).flatten() {
                if block.label == "CERTIFICATE" && is_caddy_local_authority_root(&block.contents) {
                    let pem = encode_der_as_pem(&block.contents);
                    let fp = NativeCaTrustAdapter::compute_der_sha256_bytes(&block.contents);
                    return Some((pem, fp));
                }
            }
            if is_caddy_local_authority_root(&bytes) {
                let pem = encode_der_as_pem(&bytes);
                let fp = NativeCaTrustAdapter::compute_der_sha256_bytes(&bytes);
                return Some((pem, fp));
            }
        }
    }
    None
}

fn extract_der_from_pem(pem_str: &str) -> Result<Vec<u8>, AppError> {
    use x509_parser::pem::parse_x509_pem;
    let (_, pem) = parse_x509_pem(pem_str.as_bytes())
        .map_err(|e| AppError::platform(format!("Failed to parse CA root PEM certificate: {e}")))?;
    x509_parser::parse_x509_certificate(&pem.contents).map_err(|e| {
        AppError::platform(format!(
            "CA root PEM contains invalid X.509 DER payload: {e}"
        ))
    })?;
    Ok(pem.contents)
}

#[cfg(windows)]
fn check_windows_store_for_thumbprint(store_name: &[u16], target_thumbprint_clean: &str) -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
        CertOpenSystemStoreW,
    };

    // SAFETY: `store_name` is a NUL-terminated UTF-16 string ("ROOT\0"); all CryptoAPI store
    // and certificate context handles are checked for null and freed/closed on every exit path.
    unsafe {
        let h_store = CertOpenSystemStoreW(0, store_name.as_ptr());
        if h_store.is_null() {
            return false;
        }

        let mut p_ctx = CertEnumCertificatesInStore(h_store, std::ptr::null());
        let mut found = false;

        while !p_ctx.is_null() {
            if let Some(ctx) = p_ctx.as_ref() {
                if ctx.cbCertEncoded > 0 && !ctx.pbCertEncoded.is_null() {
                    let der_bytes =
                        std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize);
                    let mut hasher = Sha256::new();
                    hasher.update(der_bytes);
                    let hash_hex = hasher
                        .finalize()
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<String>();

                    if hash_hex.eq_ignore_ascii_case(target_thumbprint_clean) {
                        found = true;
                        CertFreeCertificateContext(p_ctx);
                        break;
                    }
                }
            }
            p_ctx = CertEnumCertificatesInStore(h_store, p_ctx);
        }

        CertCloseStore(h_store, 0);
        found
    }
}

#[cfg(windows)]
fn install_windows_ca_trust(ca_root_pem: &str) -> Result<(), AppError> {
    use windows_sys::Win32::Security::Cryptography::{
        CertAddEncodedCertificateToStore, CertCloseStore, CertOpenSystemStoreW,
        CERT_STORE_ADD_REPLACE_EXISTING, X509_ASN_ENCODING,
    };

    let der_bytes = extract_der_from_pem(ca_root_pem)?;
    let store_name_wide: Vec<u16> = "ROOT\0".encode_utf16().collect();

    // SAFETY: `store_name_wide` is NUL-terminated UTF-16; `der_bytes` pointer/len remain valid
    // for the synchronous `CertAddEncodedCertificateToStore` call, and `h_store` is always closed.
    unsafe {
        let h_store = CertOpenSystemStoreW(0, store_name_wide.as_ptr());
        if h_store.is_null() {
            return Err(AppError::platform(
                "Failed to open Windows CurrentUser Root certificate store",
            ));
        }

        let res = CertAddEncodedCertificateToStore(
            h_store,
            X509_ASN_ENCODING,
            der_bytes.as_ptr(),
            der_bytes.len() as u32,
            CERT_STORE_ADD_REPLACE_EXISTING,
            std::ptr::null_mut(),
        );

        let last_err = if res == 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        let _ = CertCloseStore(h_store, 0);

        if let Some(err) = last_err {
            if err.raw_os_error() == Some(1223) {
                return Err(AppError::new(
                    locops_core::domain::app_error::ErrorCode::PermissionDenied,
                    locops_core::domain::app_error::ErrorCategory::Platform,
                    "Root certificate trust installation was cancelled by the user",
                ));
            }
            return Err(AppError::platform(format!(
                "Windows rejected certificate installation into CurrentUser Root: {err}"
            )));
        }

        Ok(())
    }
}

#[cfg(windows)]
fn uninstall_windows_ca_trust(ca_root_pem: &str) -> Result<(), AppError> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertDeleteCertificateFromStore, CertDuplicateCertificateContext,
        CertEnumCertificatesInStore, CertFreeCertificateContext, CertOpenSystemStoreW,
    };

    let target_der = extract_der_from_pem(ca_root_pem)?;
    let mut hasher = Sha256::new();
    hasher.update(&target_der);
    let target_hash = hasher.finalize();

    let store_name_wide: Vec<u16> = "ROOT\0".encode_utf16().collect();

    // SAFETY: `store_name_wide` is NUL-terminated UTF-16; enumerated `p_ctx` is freed via
    // `CertFreeCertificateContext` when breaking early, and duplicated contexts are consumed
    // by `CertDeleteCertificateFromStore`. `h_store` is closed on return.
    unsafe {
        let h_store = CertOpenSystemStoreW(0, store_name_wide.as_ptr());
        if h_store.is_null() {
            return Err(AppError::platform(
                "Failed to open Windows CurrentUser Root certificate store",
            ));
        }

        let mut p_ctx = CertEnumCertificatesInStore(h_store, std::ptr::null());
        let mut found = false;

        while !p_ctx.is_null() {
            if let Some(ctx) = p_ctx.as_ref() {
                if ctx.cbCertEncoded > 0 && !ctx.pbCertEncoded.is_null() {
                    let der_slice =
                        std::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize);
                    let mut h = Sha256::new();
                    h.update(der_slice);
                    if h.finalize() == target_hash {
                        let dup_ctx = CertDuplicateCertificateContext(p_ctx);
                        if !dup_ctx.is_null() {
                            let del_ok = CertDeleteCertificateFromStore(dup_ctx);
                            if del_ok == 0 {
                                let os_err = std::io::Error::last_os_error();
                                CertFreeCertificateContext(p_ctx);
                                let _ = CertCloseStore(h_store, 0);
                                if os_err.raw_os_error() == Some(1223) {
                                    return Err(AppError::new(
                                        locops_core::domain::app_error::ErrorCode::PermissionDenied,
                                        locops_core::domain::app_error::ErrorCategory::Platform,
                                        "Root certificate removal was cancelled by the user",
                                    ));
                                }
                                return Err(AppError::platform(format!(
                                    "Windows rejected root certificate removal from CurrentUser Root: {os_err}"
                                )));
                            }
                            found = true;
                        }
                        CertFreeCertificateContext(p_ctx);
                        break;
                    }
                }
            }
            p_ctx = CertEnumCertificatesInStore(h_store, p_ctx);
        }

        let _ = CertCloseStore(h_store, 0);

        if !found {
            tracing::info!("Root certificate was not present in CurrentUser Root store");
        }

        Ok(())
    }
}

fn is_forbidden_temp_executable_path(path: &std::path::Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("/tmp/")
        || lower.contains("\\tmp\\")
        || lower.contains("/var/tmp/")
        || lower.contains("\\temp\\")
        || lower.contains("\\appdata\\local\\temp\\")
}

fn is_safe_caddy_candidate(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    if is_forbidden_temp_executable_path(path) {
        return false;
    }
    #[cfg(windows)]
    if crate::windows::security::ensure_no_reparse_points(path).is_err() {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if cfg!(windows) {
        name.eq_ignore_ascii_case("caddy.exe")
    } else {
        name == "caddy"
    }
}

fn resolve_verified_caddy_executable() -> Result<std::path::PathBuf, AppError> {
    #[cfg(windows)]
    {
        let mut candidates =
            vec![crate::windows::service_manager::managed_caddy_system_dir().join("caddy.exe")];
        for dir in crate::windows::service_manager::bundled_caddy_candidate_dirs() {
            candidates.push(dir.join("caddy.exe"));
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                candidates.push(dir.join("caddy.exe"));
            }
        }
        for candidate in candidates {
            if is_safe_caddy_candidate(&candidate) {
                return Ok(candidate);
            }
        }
    }

    #[cfg(not(windows))]
    {
        let mut candidates = vec![
            std::path::PathBuf::from("/usr/bin/caddy"),
            std::path::PathBuf::from("/usr/sbin/caddy"),
            std::path::PathBuf::from("/usr/local/bin/caddy"),
            std::path::PathBuf::from("/usr/local/sbin/caddy"),
            std::path::PathBuf::from("/opt/caddy/caddy"),
        ];
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                candidates.push(dir.join("caddy"));
            }
        }
        for candidate in candidates {
            if is_safe_caddy_candidate(&candidate) {
                return Ok(candidate);
            }
        }
    }

    Err(AppError::platform(
        "No verified non-temporary Caddy executable was found on PATH or in managed directories",
    ))
}

fn run_caddy_trust_command(subcommand: &str) -> Result<std::process::Output, AppError> {
    let caddy_bin = resolve_verified_caddy_executable()?;
    let mut cmd = Command::new(&caddy_bin);
    cmd.arg(subcommand);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    run_command_with_timeout(&mut cmd, DEFAULT_COMMAND_TIMEOUT)
}

impl CaTrustPort for NativeCaTrustAdapter {
    fn check_ca_trust(&self, ca_root_pem: &str, thumbprint_sha256: &str) -> Result<bool, AppError> {
        let clean_thumbprint = if !ca_root_pem.is_empty() {
            if let Some(der_fp) = Self::compute_der_sha256(ca_root_pem) {
                der_fp.replace([':', ' '], "").to_ascii_uppercase()
            } else {
                thumbprint_sha256
                    .replace([':', ' '], "")
                    .to_ascii_uppercase()
            }
        } else {
            thumbprint_sha256
                .replace([':', ' '], "")
                .to_ascii_uppercase()
        };

        if clean_thumbprint.is_empty() {
            return Ok(false);
        }

        #[cfg(windows)]
        {
            let root_u16: Vec<u16> = "ROOT\0".encode_utf16().collect();
            Ok(check_windows_store_for_thumbprint(
                &root_u16,
                &clean_thumbprint,
            ))
        }

        #[cfg(target_os = "linux")]
        {
            for path in ["/etc/ssl/certs", "/usr/local/share/ca-certificates"] {
                if let Ok(entries) = std::fs::read_dir(path) {
                    for entry in entries.flatten() {
                        if let Ok(content) = std::fs::read(entry.path()) {
                            let as_text = String::from_utf8_lossy(&content);
                            if pem_matches_der_thumbprint(&as_text, &clean_thumbprint) {
                                return Ok(true);
                            }
                            // Also support raw binary DER files if present in trust directories.
                            let mut hasher = Sha256::new();
                            hasher.update(&content);
                            let hash_hex = hasher
                                .finalize()
                                .iter()
                                .map(|b| format!("{b:02X}"))
                                .collect::<String>();
                            if hash_hex.eq_ignore_ascii_case(&clean_thumbprint) {
                                return Ok(true);
                            }
                        }
                    }
                }
            }
            Ok(false)
        }

        #[cfg(not(any(windows, target_os = "linux")))]
        {
            Ok(false)
        }
    }

    fn install_ca_trust(&self, ca_root_pem: &str) -> Result<(), AppError> {
        #[cfg(windows)]
        {
            match install_windows_ca_trust(ca_root_pem) {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.code == locops_core::domain::app_error::ErrorCode::PermissionDenied =>
                {
                    return Err(err);
                }
                Err(_) => {}
            }

            match run_caddy_trust_command("trust") {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    Err(AppError::platform(format!(
                        "Installation failed: {stderr}. You can also click 'Export root.crt' and install manually."
                    )))
                }
                Err(e) => Err(AppError::platform(format!(
                    "Failed to install CA certificate ({e}). Please export root.crt and add it to Trusted Root Certification Authorities."
                ))),
            }
        }

        #[cfg(target_os = "linux")]
        {
            let _ = ca_root_pem;
            match run_caddy_trust_command("trust") {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    Err(AppError::platform(format!(
                        "Command 'caddy trust' failed: {stderr}"
                    )))
                }
                Err(e) => Err(AppError::platform(format!(
                    "Failed to invoke 'caddy trust' ({e}). Please export the root certificate (root.crt) and add it to your Trusted Root Certification Authorities."
                ))),
            }
        }

        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = ca_root_pem;
            Err(AppError::platform(
                "CA installation is not supported on this platform",
            ))
        }
    }

    fn uninstall_ca_trust(&self, ca_root_pem: &str) -> Result<(), AppError> {
        #[cfg(windows)]
        {
            match uninstall_windows_ca_trust(ca_root_pem) {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.code == locops_core::domain::app_error::ErrorCode::PermissionDenied =>
                {
                    return Err(err);
                }
                Err(_) => {}
            }

            match run_caddy_trust_command("untrust") {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    Err(AppError::platform(format!(
                        "Command 'caddy untrust' failed: {stderr}"
                    )))
                }
                Err(e) => Err(AppError::platform(format!(
                    "Failed to invoke 'caddy untrust' ({e})"
                ))),
            }
        }

        #[cfg(target_os = "linux")]
        {
            let _ = ca_root_pem;
            match run_caddy_trust_command("untrust") {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    Err(AppError::platform(format!(
                        "Command 'caddy untrust' failed: {stderr}"
                    )))
                }
                Err(e) => Err(AppError::platform(format!(
                    "Failed to invoke 'caddy untrust' ({e})"
                ))),
            }
        }

        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = ca_root_pem;
            Err(AppError::platform(
                "CA uninstallation is not supported on this platform",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_der_as_pem_roundtrips_sha256_fingerprint() {
        let sample_der = b"\x30\x82\x01\x0a\x02\x82\x01\x01\x00test-der-payload-1234567";
        let pem = encode_der_as_pem(sample_der);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));

        let fp = NativeCaTrustAdapter::compute_der_sha256(&pem).expect("compute sha256");
        assert_eq!(
            fp,
            NativeCaTrustAdapter::compute_der_sha256_bytes(sample_der)
        );
        assert!(pem_matches_der_thumbprint(&pem, &fp));
    }

    #[test]
    fn extract_der_from_pem_rejects_invalid_x509_der() {
        let bogus_pem = encode_der_as_pem(b"not-a-valid-x509-certificate");
        let err = extract_der_from_pem(&bogus_pem)
            .expect_err("malformed non-X.509 DER payload inside PEM must be rejected");
        assert!(err.to_string().contains("invalid X.509 DER"));
    }
}
