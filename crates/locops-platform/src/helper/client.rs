//! Out-of-process client helpers for invoking the narrow `locops-helper` binary.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use locops_core::domain::{
    AppError, HelperError, HelperErrorCode, PrivilegedRequest, PrivilegedResponse,
};

use super::framing::{read_response, write_request};

/// Environment variable used by non-elevated stdio spawns to deliver the ephemeral session token
/// without exposing it in OS process command-line arguments.
pub const HELPER_TOKEN_ENV_VAR: &str = "LOCOPS_HELPER_TOKEN";
const HELPER_STDIO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_STDERR_CAPTURE_BYTES: u64 = 16 * 1024;

/// Resolves the co-located `locops-helper` binary next to the current executable
/// (or parent directory when invoked from a Cargo `deps/` test binary).
pub fn resolve_colocated_helper_binary() -> Result<PathBuf, AppError> {
    let helper_filename = if cfg!(windows) {
        "locops-helper.exe"
    } else {
        "locops-helper"
    };

    let current_exe = std::env::current_exe().map_err(|e| {
        AppError::platform(format!(
            "Failed resolving current executable directory for locops-helper: {e}"
        ))
    })?;

    let exe_dir = current_exe.parent().ok_or_else(|| {
        AppError::platform("Current executable path has no parent directory for locops-helper")
    })?;

    let direct_candidate = exe_dir.join(helper_filename);
    if direct_candidate.is_file() {
        return Ok(direct_candidate);
    }

    // When running under `cargo test`, the test binary lives in `target/<profile>/deps/`.
    if exe_dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("deps"))
    {
        if let Some(profile_dir) = exe_dir.parent() {
            let sibling_candidate = profile_dir.join(helper_filename);
            if sibling_candidate.is_file() {
                return Ok(sibling_candidate);
            }
        }
    }

    tracing::warn!(
        helper_filename,
        current_exe = %current_exe.display(),
        "Privileged helper binary was not found next to executable"
    );
    Err(AppError::platform(format!(
        "Privileged helper binary '{helper_filename}' was not found next to '{}'",
        current_exe.display()
    )))
}

/// Client wrapper for exchanging single framed `PrivilegedRequest`/`PrivilegedResponse` messages
/// with an out-of-process `locops-helper` executable.
#[derive(Debug, Clone)]
pub struct OutOfProcessHelperClient {
    helper_binary: PathBuf,
}

impl OutOfProcessHelperClient {
    /// Creates a client pointing to a concrete `locops-helper` binary path.
    #[must_use]
    pub fn new(helper_binary: impl Into<PathBuf>) -> Self {
        Self {
            helper_binary: helper_binary.into(),
        }
    }

    /// Returns the configured helper binary path.
    #[must_use]
    pub fn helper_binary(&self) -> &Path {
        &self.helper_binary
    }

    pub(crate) fn validate_helper_binary(&self) -> Result<(), AppError> {
        if !self.helper_binary.is_absolute() {
            return Err(AppError::validation(format!(
                "locops-helper binary path must be absolute: '{}'",
                self.helper_binary.display()
            )));
        }

        let raw = self.helper_binary.to_string_lossy();
        if raw.chars().any(char::is_control) {
            return Err(AppError::validation(
                "locops-helper binary path cannot contain control characters",
            ));
        }

        let lower = raw.to_lowercase();
        if lower.contains("..") {
            return Err(AppError::validation(
                "locops-helper binary path cannot contain '..' components",
            ));
        }

        if lower.contains("/tmp/")
            || lower.contains("\\tmp\\")
            || lower.contains("/var/tmp/")
            || lower.contains("\\temp\\")
            || lower.contains("\\appdata\\local\\temp\\")
        {
            return Err(AppError::validation(
                "Refusing to execute locops-helper from temporary directory",
            ));
        }

        let meta = std::fs::symlink_metadata(&self.helper_binary).map_err(|e| {
            AppError::platform(format!(
                "Failed inspecting locops-helper binary '{}': {e}",
                self.helper_binary.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(AppError::validation(format!(
                "locops-helper binary '{}' must be a regular non-symlink file",
                self.helper_binary.display()
            )));
        }

        #[cfg(target_os = "windows")]
        crate::windows::security::ensure_no_reparse_points(&self.helper_binary)
            .map_err(AppError::validation)?;

        Ok(())
    }

    /// Executes a single `PrivilegedRequest` over `--stdio` with a child `locops-helper` process.
    ///
    /// Note: Spawns unprivileged with the current user's security context, binding the helper
    /// via `--expected-pid <current_pid>` and delivering `expected_session_token` via environment.
    pub fn execute_stdio(
        &self,
        expected_session_token: &str,
        request: &PrivilegedRequest,
    ) -> Result<PrivilegedResponse, AppError> {
        if expected_session_token.trim().is_empty() {
            return Err(AppError::validation(
                "Session token must not be empty when invoking locops-helper",
            ));
        }
        self.validate_helper_binary()?;

        let current_pid = std::process::id().to_string();
        let mut cmd = Command::new(&self.helper_binary);
        cmd.args(["--stdio", "--expected-pid", &current_pid])
            .env(HELPER_TOKEN_ENV_VAR, expected_session_token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }

        let mut child = cmd.spawn().map_err(|e| {
            AppError::platform(format!(
                "Failed to spawn locops-helper '{}': {e}",
                self.helper_binary.display()
            ))
        })?;

        let stderr_handle = child.stderr.take().map(|stderr| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stderr.take(MAX_STDERR_CAPTURE_BYTES).read_to_end(&mut buf);
                String::from_utf8_lossy(&buf).into_owned()
            })
        });

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| AppError::platform("locops-helper stdin pipe unavailable"))?;
        if let Err(e) = write_request(&mut stdin, request) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(AppError::platform(format!(
                "Failed writing request frame to locops-helper: {e}"
            )));
        }
        drop(stdin);

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::platform("locops-helper stdout pipe unavailable"))?;
        let response_res = read_response(&mut stdout);

        let deadline = Instant::now() + HELPER_STDIO_TIMEOUT;
        let output_status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        if let Some(h) = stderr_handle {
                            let _ = h.join();
                        }
                        return Err(AppError::platform(format!(
                            "locops-helper execution timed out after {}s",
                            HELPER_STDIO_TIMEOUT.as_secs()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(AppError::platform(format!(
                        "Failed waiting on locops-helper: {e}"
                    )));
                }
            }
        };

        let _stderr_text = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        let response = response_res.map_err(|e| {
            AppError::platform(format!(
                "Failed reading response frame from locops-helper: {e}"
            ))
        })?;

        let resp = match response {
            Some(r) => r,
            None => {
                return Ok(PrivilegedResponse::failure(
                    request.id,
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!(
                            "locops-helper closed stream without response (exit code {:?})",
                            output_status.code()
                        ),
                    ),
                ));
            }
        };

        if resp.request_id != request.id {
            return Err(AppError::platform(format!(
                "Mismatched locops-helper response request_id: expected {}, got {}",
                request.id, resp.request_id
            )));
        }

        Ok(resp)
    }

    /// Launches the narrow `locops-helper.exe` elevated via Windows UAC (`ShellExecuteExW("runas")`)
    /// and communicates a single framed `PrivilegedRequest` over an ACL-restricted named pipe.
    #[cfg(target_os = "windows")]
    pub fn execute_elevated_windows(
        &self,
        request: &PrivilegedRequest,
    ) -> Result<PrivilegedResponse, AppError> {
        use std::ffi::OsStr;
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::windows::ffi::OsStrExt;
        use uuid::Uuid;
        use windows::Win32::Foundation::{S_FALSE, S_OK};
        use windows::Win32::System::Com::{
            CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        };
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY,
            WAIT_OBJECT_0,
        };
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, GetProcessId, TerminateProcess, WaitForSingleObject,
        };
        use windows_sys::Win32::UI::Shell::{
            ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

        struct StaComGuard {
            should_uninit: bool,
        }
        impl Drop for StaComGuard {
            fn drop(&mut self) {
                if self.should_uninit {
                    // SAFETY: Matches successful `CoInitializeEx` on this `spawn_blocking` thread.
                    unsafe { CoUninitialize() };
                }
            }
        }

        // `ShellExecuteExW` expects an STA COM apartment when called from worker threads.
        // SAFETY: Null reserved pointer with standard STA flags on a worker thread.
        let com_hr =
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        let _com_guard = StaComGuard {
            should_uninit: com_hr == S_OK || com_hr == S_FALSE,
        };

        if request.caller.session_token.trim().is_empty() {
            return Err(AppError::validation(
                "Session token must not be empty when invoking elevated locops-helper",
            ));
        }
        self.validate_helper_binary()?;

        struct TokenFileGuard(PathBuf);
        impl Drop for TokenFileGuard {
            fn drop(&mut self) {
                if let Ok(meta) = std::fs::symlink_metadata(&self.0) {
                    if meta.file_type().is_file() && !meta.file_type().is_symlink() {
                        if let Ok(mut f) = OpenOptions::new().write(true).open(&self.0) {
                            let zeros = vec![0u8; meta.len().min(4096) as usize];
                            let _ = f.write_all(&zeros);
                            let _ = f.sync_all();
                        }
                    }
                }
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let runtime_dir = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                self.helper_binary
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf()
            })
            .join("LocOps")
            .join("runtime");

        crate::windows::security::ensure_no_reparse_points(&runtime_dir)
            .map_err(AppError::validation)?;
        std::fs::create_dir_all(&runtime_dir).map_err(|e| {
            AppError::platform(format!(
                "Failed preparing runtime directory '{}': {e}",
                runtime_dir.display()
            ))
        })?;

        let invocation_id = Uuid::new_v4().simple().to_string();
        let token_path = runtime_dir.join(format!("helper-token-{invocation_id}.tok"));
        crate::windows::security::write_restricted_file_current_user(
            &token_path,
            request.caller.session_token.as_bytes(),
        )
        .map_err(|e| {
            AppError::platform(format!(
                "Failed creating restricted helper token file '{}': {e}",
                token_path.display()
            ))
        })?;
        let _token_guard = TokenFileGuard(token_path.clone());

        let pipe_name = format!(r"\\.\pipe\locops-helper-{invocation_id}");
        let current_pid = std::process::id();
        let params = format!(
            "--pipe \"{}\" --expected-pid {} --token-file \"{}\"",
            pipe_name,
            current_pid,
            token_path.display()
        );

        let to_wide =
            |s: &str| -> Vec<u16> { OsStr::new(s).encode_wide().chain(Some(0)).collect() };
        tracing::info!(
            helper_binary = %self.helper_binary.display(),
            request_id = %request.id,
            "Launching elevated locops-helper via ShellExecuteExW(runas)"
        );
        let system32_dir = crate::windows::security::known_system32_dir();
        let verb_w = to_wide("runas");
        let file_w = to_wide(&self.helper_binary.to_string_lossy());
        let params_w = to_wide(&params);
        let dir_w = to_wide(&system32_dir.to_string_lossy());

        let h_process = {
            // SAFETY: `sei` is zero-initialized with valid `cbSize` and NUL-terminated UTF-16 pointers.
            // `SEE_MASK_NOCLOSEPROCESS` returns an owned `hProcess` waited on and closed below.
            let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb_w.as_ptr();
            sei.lpFile = file_w.as_ptr();
            sei.lpParameters = params_w.as_ptr();
            sei.lpDirectory = dir_w.as_ptr();
            sei.nShow = SW_HIDE;

            // SAFETY: Calling Win32 `ShellExecuteExW` with populated `SHELLEXECUTEINFOW`.
            let ok = unsafe { ShellExecuteExW(&mut sei) };
            if ok == 0 {
                // SAFETY: Calling Win32 `GetLastError` immediately after failed `ShellExecuteExW` on the same thread.
                let err = unsafe { GetLastError() };
                if err == ERROR_CANCELLED {
                    tracing::warn!("Windows UAC elevation prompt was cancelled by user");
                    return Err(AppError::permission_denied(
                        "Elevation request was cancelled by the user",
                    ));
                }
                tracing::warn!(win32_error = err, "ShellExecuteExW(runas) failed");
                return Err(AppError::platform(format!(
                    "Failed to launch elevated locops-helper: Win32 error {err}"
                )));
            }
            sei.hProcess
        };

        struct ProcessHandleGuard(windows_sys::Win32::Foundation::HANDLE);
        impl Drop for ProcessHandleGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: Owned handle from `ShellExecuteExW` (`SEE_MASK_NOCLOSEPROCESS`).
                    unsafe { CloseHandle(self.0) };
                }
            }
        }
        let process_guard = ProcessHandleGuard(h_process);
        let server_pid = if process_guard.0.is_null() {
            0
        } else {
            // SAFETY: `process_guard.0` is a valid non-null child process handle from `ShellExecuteExW`.
            unsafe { GetProcessId(process_guard.0) }
        };
        if server_pid == 0 {
            return Err(AppError::platform(
                "Elevated helper launch did not return a verifiable server PID",
            ));
        }

        let deadline = Instant::now() + HELPER_STDIO_TIMEOUT;
        let mut pipe = loop {
            match OpenOptions::new().read(true).write(true).open(&pipe_name) {
                Ok(stream) => break stream,
                Err(e)
                    if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32)
                        || e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) =>
                {
                    if !process_guard.0.is_null() {
                        // SAFETY: `process_guard.0` is a valid Win32 process handle.
                        let wait_rc = unsafe { WaitForSingleObject(process_guard.0, 0) };
                        if wait_rc == WAIT_OBJECT_0 {
                            let mut exit_code: u32 = 0;
                            // SAFETY: Valid process handle and writable `exit_code`.
                            unsafe { GetExitCodeProcess(process_guard.0, &mut exit_code) };
                            return Err(AppError::platform(format!(
                                "Elevated locops-helper exited prematurely before opening IPC pipe (exit code {exit_code})"
                            )));
                        }
                    }

                    if Instant::now() >= deadline {
                        if !process_guard.0.is_null() {
                            // SAFETY: Terminate timed-out elevated helper before returning error.
                            unsafe { TerminateProcess(process_guard.0, 1) };
                        }
                        tracing::warn!("Timed out waiting for elevated locops-helper pipe");
                        return Err(AppError::platform(
                            "Timed out waiting for elevated locops-helper pipe",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    if !process_guard.0.is_null() {
                        // SAFETY: Prevent orphan elevated helper if pipe connection fails.
                        unsafe { TerminateProcess(process_guard.0, 1) };
                    }
                    tracing::warn!(error = %e, "Failed connecting to elevated locops-helper pipe");
                    return Err(AppError::platform(format!(
                        "Failed connecting to elevated locops-helper pipe: {e}"
                    )));
                }
            }
        };

        if let Err(err) = crate::windows::security::verify_named_pipe_server_pid(&pipe, server_pid)
        {
            if !process_guard.0.is_null() {
                // SAFETY: Terminate unexpected helper on pipe ownership mismatch.
                unsafe { TerminateProcess(process_guard.0, 1) };
            }
            return Err(AppError::permission_denied(format!(
                "Elevated helper pipe ownership verification failed: {err}"
            )));
        }

        write_request(&mut pipe, request).map_err(|e| {
            AppError::platform(format!(
                "Failed writing request frame to elevated locops-helper: {e}"
            ))
        })?;
        pipe.flush().map_err(|e| {
            AppError::platform(format!(
                "Failed flushing request frame to locops-helper: {e}"
            ))
        })?;

        let response = read_response(&mut pipe).map_err(|e| {
            AppError::platform(format!(
                "Failed reading response frame from elevated locops-helper: {e}"
            ))
        })?;

        drop(pipe);
        if !process_guard.0.is_null() {
            // SAFETY: Wait briefly for clean helper shutdown before closing handle in `Drop`.
            unsafe { WaitForSingleObject(process_guard.0, 5000) };
        }

        let resp = response.ok_or_else(|| {
            AppError::platform("Elevated locops-helper closed IPC pipe without response")
        })?;

        if resp.request_id != request.id {
            return Err(AppError::platform(format!(
                "Mismatched elevated locops-helper response request_id: expected {}, got {}",
                request.id, resp.request_id
            )));
        }

        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_helper_binary_rejections() {
        assert!(OutOfProcessHelperClient::new("relative/locops-helper")
            .validate_helper_binary()
            .is_err());
        assert!(
            OutOfProcessHelperClient::new(PathBuf::from("/usr/bin/../sbin/locops-helper"))
                .validate_helper_binary()
                .is_err()
        );

        let temp_path = std::env::temp_dir().join("locops-helper-evil.exe");
        assert!(OutOfProcessHelperClient::new(&temp_path)
            .validate_helper_binary()
            .is_err());

        #[cfg(unix)]
        {
            // Non-symlink directory outside /tmp check via relative-safe prefix or symlink test
            let dir = tempfile::tempdir().expect("tempdir");
            let real = dir.path().join("real-helper");
            let sym = dir.path().join("sym-helper");
            std::fs::write(&real, b"bin").unwrap();
            std::os::unix::fs::symlink(&real, &sym).unwrap();
            assert!(OutOfProcessHelperClient::new(&sym)
                .validate_helper_binary()
                .is_err());
        }
    }
}
