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

/// Safely reads a one-shot session token from `--token-file` (rejecting symlinks,
/// non-regular files, overly permissive Unix modes, and files > 1 KiB) or from `LOCOPS_HELPER_TOKEN`.
pub fn read_and_consume_token(token_file: Option<&Path>) -> Result<Zeroizing<String>, String> {
    if let Some(path) = token_file {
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
