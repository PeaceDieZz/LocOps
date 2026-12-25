//! Out-of-process narrow privileged helper server & peer-verified IPC transport (ADR-0027).

pub mod transport;

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use locops_core::domain::{
    HelperError, HelperErrorCode, PrivilegedRequest, PrivilegedResponse, HELPER_PROTOCOL_VERSION,
};
use locops_core::ports::PrivilegedHelperPort;
use locops_platform::helper::{verify_session_token, RequestValidator, HELPER_TOKEN_ENV_VAR};
use locops_platform::NativePrivilegedHelperAdapter;
use zeroize::Zeroizing;

const MAX_TOKEN_FILE_BYTES: usize = 1024;

/// Checks whether a connecting/parent `caller_exe` path is authorized to invoke `helper_exe`.
///
/// In release builds (`allow_debug_test_runners == false`), strictly requires `caller_exe`
/// to be `locops-desktop(.exe)` or `locops(.exe)` located in the exact same directory as `helper_exe`.
/// In debug/test builds (`allow_debug_test_runners == true`), additionally permits Cargo test
/// runner binaries in `<helper_dir>/deps/`.
#[must_use]
pub fn is_allowed_caller_image_path(
    caller_exe: &Path,
    helper_exe: &Path,
    allow_debug_test_runners: bool,
) -> bool {
    let Some(helper_dir) = helper_exe.parent() else {
        return false;
    };
    let Some(caller_dir) = caller_exe.parent() else {
        return false;
    };
    let Some(caller_name) = caller_exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };

    let same_dir = if cfg!(windows) {
        caller_dir
            .to_string_lossy()
            .eq_ignore_ascii_case(&helper_dir.to_string_lossy())
    } else {
        caller_dir == helper_dir
    };

    if same_dir {
        let allowed_desktop = if cfg!(windows) {
            caller_name.eq_ignore_ascii_case("locops-desktop.exe")
                || caller_name.eq_ignore_ascii_case("locops.exe")
        } else {
            caller_name == "locops-desktop" || caller_name == "locops"
        };
        if allowed_desktop {
            return true;
        }
    }

    if allow_debug_test_runners {
        let deps_dir = helper_dir.join("deps");
        let in_deps = if cfg!(windows) {
            caller_dir
                .to_string_lossy()
                .eq_ignore_ascii_case(&deps_dir.to_string_lossy())
        } else {
            caller_dir == deps_dir
        };
        if in_deps {
            return true;
        }
    }

    false
}

/// Safely reads a one-shot session token from `--token-file` (rejecting symlinks/reparse points,
/// non-regular files, overly permissive Unix modes, and files > 1 KiB), zero-overwrites it before
/// deletion, or falls back to `LOCOPS_HELPER_TOKEN`.
pub fn read_and_consume_token(token_file: Option<&Path>) -> Result<Zeroizing<String>, String> {
    if let Some(path) = token_file {
        #[cfg(target_os = "windows")]
        locops_platform::windows::security::ensure_no_reparse_points(path)?;

        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("Failed inspecting token file '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "Token file '{}' must be a regular non-symlink file",
                path.display()
            ));
        }

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o077) != 0 {
                return Err(format!(
                    "Token file '{}' must have owner-only permissions (0o600)",
                    path.display()
                ));
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_OPEN_REPARSE_POINT prevents traversing reparse points if swapped after metadata check
            opts.custom_flags(0x0020_0000);
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(path)
            .map_err(|e| format!("Failed opening token file '{}': {e}", path.display()))?;

        let open_meta = file.metadata().map_err(|e| {
            format!(
                "Failed inspecting opened token file '{}': {e}",
                path.display()
            )
        })?;
        if !open_meta.is_file() {
            return Err(format!(
                "Opened token file '{}' is not a regular file",
                path.display()
            ));
        }

        let mut buf = Zeroizing::new(Vec::new());
        file.take((MAX_TOKEN_FILE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading token file '{}': {e}", path.display()))?;

        if buf.len() > MAX_TOKEN_FILE_BYTES {
            return Err(format!(
                "Token file '{}' exceeds maximum allowed size of {MAX_TOKEN_FILE_BYTES} bytes",
                path.display()
            ));
        }

        let raw_str =
            Zeroizing::new(String::from_utf8(buf.to_vec()).map_err(|_| {
                format!("Token file '{}' must contain valid UTF-8", path.display())
            })?);

        // Zero-overwrite token file before unlinking
        if let Ok(mut wfile) = OpenOptions::new().write(true).open(path) {
            use std::io::Write;
            let zeros = vec![0u8; open_meta.len().min(MAX_TOKEN_FILE_BYTES as u64) as usize];
            let _ = wfile.write_all(&zeros);
            let _ = wfile.sync_all();
        }
        let _ = fs::remove_file(path);

        let trimmed = raw_str.trim().to_string();
        if trimmed.is_empty() {
            return Err("Token file was empty".to_string());
        }
        return Ok(Zeroizing::new(trimmed));
    }

    let env_val = Zeroizing::new(
        std::env::var(HELPER_TOKEN_ENV_VAR)
            .map_err(|_| format!("Missing {HELPER_TOKEN_ENV_VAR} or --token-file"))?,
    );
    std::env::remove_var(HELPER_TOKEN_ENV_VAR);
    let trimmed = env_val.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("{HELPER_TOKEN_ENV_VAR} was empty"));
    }
    Ok(Zeroizing::new(trimmed))
}

/// Fail-closed out-of-process helper request processor binding OS peer PID and session token.
#[derive(Debug, Clone)]
pub struct HelperServer {
    expected_session_token: Zeroizing<String>,
    expected_client_pid: Option<u32>,
    validator: RequestValidator,
    adapter: NativePrivilegedHelperAdapter,
}

impl HelperServer {
    /// Creates a new helper server requiring a non-empty authorization session token.
    pub fn new(
        expected_session_token: impl Into<String>,
        expected_client_pid: Option<u32>,
    ) -> Result<Self, HelperError> {
        let token = expected_session_token.into();
        if token.trim().is_empty() {
            return Err(HelperError::new(
                HelperErrorCode::UnauthorizedCaller,
                "HelperServer requires a non-empty session token",
            ));
        }

        let validator = RequestValidator::with_session_token(token.clone());
        let adapter = NativePrivilegedHelperAdapter::new().with_session_token(token.clone());

        Ok(Self {
            expected_session_token: Zeroizing::new(token),
            expected_client_pid,
            validator,
            adapter,
        })
    }

    /// Validates caller protocol version, OS-verified peer PID, session token, and request invariants,
    /// then dispatches execution to `NativePrivilegedHelperAdapter`.
    #[must_use]
    pub fn handle_request(
        &self,
        request: &PrivilegedRequest,
        verified_peer_pid: Option<u32>,
    ) -> PrivilegedResponse {
        if request.version != HELPER_PROTOCOL_VERSION {
            return PrivilegedResponse::failure(
                request.id,
                HelperError::new(
                    HelperErrorCode::InvalidVersion,
                    format!(
                        "Unsupported protocol version {}: expected {HELPER_PROTOCOL_VERSION}",
                        request.version
                    ),
                ),
            );
        }

        if let Some(expected_pid) = self.expected_client_pid {
            if request.caller.client_pid != expected_pid {
                return PrivilegedResponse::failure(
                    request.id,
                    HelperError::new(
                        HelperErrorCode::UnauthorizedCaller,
                        "Caller PID mismatch against bound parent PID",
                    ),
                );
            }
            if let Some(peer_pid) = verified_peer_pid {
                if peer_pid != expected_pid {
                    return PrivilegedResponse::failure(
                        request.id,
                        HelperError::new(
                            HelperErrorCode::UnauthorizedCaller,
                            "OS peer PID verification failed",
                        ),
                    );
                }
            }
        }

        if !verify_session_token(&self.expected_session_token, &request.caller.session_token) {
            return PrivilegedResponse::failure(
                request.id,
                HelperError::new(
                    HelperErrorCode::UnauthorizedCaller,
                    "Session token verification failed",
                ),
            );
        }

        if let Err(err) = self.validator.validate(request) {
            return PrivilegedResponse::failure(request.id, err);
        }

        match self.adapter.execute(request) {
            Ok(resp) => resp,
            Err(err) => PrivilegedResponse::failure(
                request.id,
                HelperError::new(HelperErrorCode::ExecutionFailed, err.message),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_caller_image_path_verification() {
        let helper = PathBuf::from(r"C:\Program Files\LocOps\locops-helper.exe");
        let desktop = PathBuf::from(r"C:\Program Files\LocOps\locops-desktop.exe");
        let third_party = PathBuf::from(r"C:\Users\Alice\evil.exe");
        let sibling_other = PathBuf::from(r"C:\Program Files\LocOps\uninstall.exe");
        let imposter_dir = PathBuf::from(r"C:\Temp\locops-desktop.exe");
        let debug_test = PathBuf::from(r"C:\Program Files\LocOps\deps\helper_ipc_tests-123.exe");

        assert!(is_allowed_caller_image_path(&desktop, &helper, false));
        assert!(!is_allowed_caller_image_path(&third_party, &helper, false));
        assert!(!is_allowed_caller_image_path(
            &sibling_other,
            &helper,
            false
        ));
        assert!(!is_allowed_caller_image_path(&imposter_dir, &helper, false));
        assert!(!is_allowed_caller_image_path(&debug_test, &helper, false));
        assert!(is_allowed_caller_image_path(&debug_test, &helper, true));
    }
}
