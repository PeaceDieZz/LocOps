use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use zeroize::Zeroize;

use locops_core::domain::config_history::redact_caddy_json_http_headers;
use locops_core::domain::{AppError, CaddyConfigSourceFormat};

/// In-memory PEM certificate + private key pair delivered to Caddy via `tls.certificates.load_pem`.
/// Zeroizes the private key buffer on drop and redacts it in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct CustomTlsPemPair {
    pub cert_pem: String,
    pub key_pem: String,
}

impl fmt::Debug for CustomTlsPemPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomTlsPemPair")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl Drop for CustomTlsPemPair {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

/// Redacts any inline private keys under `apps.tls.certificates.load_pem[*].key`
/// and sensitive HTTP headers before Caddy JSON is exposed through `inspect`, logs, or UI previews.
#[must_use]
pub fn redact_caddy_json_secrets(raw_json: &str) -> String {
    let Ok(mut root) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return raw_json.to_string();
    };
    let mut modified = false;
    if let Some(load_pem) = root
        .get_mut("apps")
        .and_then(|v| v.get_mut("tls"))
        .and_then(|v| v.get_mut("certificates"))
        .and_then(|v| v.get_mut("load_pem"))
        .and_then(|v| v.as_array_mut())
    {
        for entry in load_pem {
            if let Some(obj) = entry.as_object_mut() {
                if obj.contains_key("key") {
                    obj.insert(
                        "key".to_string(),
                        serde_json::Value::String("[REDACTED]".to_string()),
                    );
                    modified = true;
                }
            }
        }
    }
    if redact_caddy_json_http_headers(&mut root) {
        modified = true;
    }
    if modified {
        serde_json::to_string_pretty(&root).unwrap_or_else(|_| raw_json.to_string())
    } else {
        raw_json.to_string()
    }
}

/// Validates whether a Caddy `admin.listen` address is strictly loopback-bound (`127.0.0.1:<port>`,
/// `[::1]:<port>`, or `localhost:<port>` with a non-zero port).
#[must_use]
pub fn is_safe_loopback_admin_listen(listen: &str) -> bool {
    let trimmed = listen.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains('{')
        || trimmed.contains('}')
        || trimmed.starts_with("unix/")
    {
        return false;
    }

    let port_str = if let Some(rest) = trimmed.strip_prefix("127.0.0.1:") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("[::1]:") {
        rest
    } else if trimmed.len() > "localhost:".len()
        && trimmed[.."localhost:".len()].eq_ignore_ascii_case("localhost:")
    {
        &trimmed["localhost:".len()..]
    } else {
        return false;
    };

    matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

/// Validates that any explicit `admin` listen address configured in Caddy JSON or Caddyfile
/// strictly binds to loopback (`127.0.0.1`, `::1`, or `localhost`) or is explicitly disabled (`admin off`).
pub fn validate_caddy_admin_listen_policy(
    raw_content: &str,
    format: CaddyConfigSourceFormat,
) -> Result<(), AppError> {
    match format {
        CaddyConfigSourceFormat::Json => {
            let root: serde_json::Value = serde_json::from_str(raw_content.trim())
                .map_err(|e| AppError::validation(format!("Invalid Caddy JSON syntax: {e}")))?;
            if let Some(admin_val) = root.get("admin") {
                if let Some(listen_val) = admin_val.get("listen") {
                    match listen_val.as_str() {
                        Some(listen) if is_safe_loopback_admin_listen(listen) => {}
                        Some(listen) => {
                            return Err(AppError::validation(format!(
                                "Caddy Admin API endpoint '{listen}' violates LocOps loopback-only policy (must be 127.0.0.1:<port>, [::1]:<port>, or localhost:<port>)"
                            )));
                        }
                        None if !listen_val.is_null() => {
                            return Err(AppError::validation(
                                "Caddy JSON 'admin.listen' must be a loopback address string",
                            ));
                        }
                        _ => {}
                    }
                }
            }
            Ok(())
        }
        CaddyConfigSourceFormat::Caddyfile => {
            let lines: Vec<&str> = raw_content.lines().collect();
            let mut first_code_idx: Option<usize> = None;
            for (idx, line) in lines.iter().enumerate() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                first_code_idx = Some(idx);
                break;
            }
            let Some(start_idx) = first_code_idx else {
                return Ok(());
            };
            if lines[start_idx].trim() != "{" {
                return Ok(());
            }

            for line in lines.iter().skip(start_idx + 1) {
                let no_comment = line.split('#').next().unwrap_or("").trim();
                if no_comment.is_empty() {
                    continue;
                }
                if no_comment == "}" {
                    break;
                }
                let words: Vec<&str> = no_comment.split_whitespace().collect();
                if words.first().copied() == Some("admin") {
                    let arg = words.get(1).copied().unwrap_or("");
                    if words.len() != 2 || (arg != "off" && !is_safe_loopback_admin_listen(arg)) {
                        return Err(AppError::validation(format!(
                            "Caddy Admin API directive '{no_comment}' violates LocOps loopback-only policy (must be 'admin off' or loopback host:port)"
                        )));
                    }
                }
            }
            Ok(())
        }
    }
}

/// RAII temporary configuration file for CLI probes (`caddy validate` / `caddy adapt`).
/// Creates the file exclusively (`create_new`, Unix `0o600` inside a `0o700` per-uid dir)
/// and zeroes its bytes before removal on `Drop`.
pub(super) struct PrivateTempConfigFile {
    path: PathBuf,
    len: usize,
    #[cfg(unix)]
    _private_dir: Option<PathBuf>,
}

impl PrivateTempConfigFile {
    pub(super) fn create(prefix: &str, ext: &str, contents: &[u8]) -> std::io::Result<Self> {
        #[cfg(unix)]
        let (dir, priv_dir) = {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
            // Obtain effective uid via std::env/proc fallback without unsafe FFI, or /proc/self status
            let uid = fs::symlink_metadata("/proc/self")
                .map(|m| m.uid())
                .unwrap_or(0);
            let priv_dir = std::env::temp_dir().join(format!("locops-priv-{uid}"));
            match fs::symlink_metadata(&priv_dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "Unsafe symlink in private temp directory",
                        ));
                    }
                    let _ = fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o700);
                    builder.create(&priv_dir)?;
                }
                Err(e) => return Err(e),
            }
            (priv_dir.clone(), Some(priv_dir))
        };
        #[cfg(not(unix))]
        let dir = std::env::temp_dir();

        let path = dir.join(format!("{prefix}-{}.{ext}", Uuid::new_v4()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        file.write_all(contents)?;
        file.flush()?;
        drop(file);

        Ok(Self {
            path,
            len: contents.len(),
            #[cfg(unix)]
            _private_dir: priv_dir,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempConfigFile {
    fn drop(&mut self) {
        if self.len > 0 {
            if let Ok(mut f) = OpenOptions::new().write(true).open(&self.path) {
                let zeros = vec![0u8; self.len.min(1024 * 1024)];
                let _ = f.write_all(&zeros);
                let _ = f.flush();
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}
