//! Session-scoped privileged helper broker (`ElevatedSessionBroker`, Вариант A).
//!
//! Spawns a single UAC-elevated `locops-helper.exe --session-pipe ...` instance on demand and
//! reuses it across allowlisted Windows Firewall and Windows Service control operations within the
//! desktop session, reducing UAC prompts from one-per-action to at most one per session/idle window.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use locops_core::domain::app_error::{AppError, ErrorCode};
use locops_core::domain::helper::{
    HelperError, HelperErrorCode, PrivilegedOperation, PrivilegedRequest, PrivilegedResponse,
};
use uuid::Uuid;
use windows::Win32::Foundation::{S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessId, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use zeroize::Zeroizing;

use crate::helper::framing::{read_response, write_request};
use crate::helper::{
    generate_session_token, resolve_colocated_helper_binary, OutOfProcessHelperClient,
};
use crate::windows::security::{
    ensure_no_reparse_points, known_system32_dir, verify_named_pipe_server_pid,
    write_restricted_file_current_user,
};

const SESSION_IDLE_TIMEOUT_SECS: u64 = 900;
const PIPE_SPAWN_TIMEOUT: Duration = Duration::from_secs(15);
const PIPE_REUSE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

static GLOBAL_SESSION_BROKER: OnceLock<ElevatedSessionBroker> = OnceLock::new();

struct StaComGuard {
    should_uninit: bool,
}

impl Drop for StaComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Matches a successful `CoInitializeEx` on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

struct OwnedProcessHandle(HANDLE);

// SAFETY: Win32 process `HANDLE` values are process-wide kernel handles valid across threads
// until explicitly closed by `CloseHandle`.
unsafe impl Send for OwnedProcessHandle {}

impl OwnedProcessHandle {
    fn is_alive(&self) -> bool {
        if self.0.is_null() {
            return false;
        }
        // SAFETY: `self.0` is a valid non-null Win32 process handle.
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_TIMEOUT }
    }

    fn terminate_quietly(&self) {
        if self.is_alive() {
            // SAFETY: `self.0` is an alive owned process handle; best-effort cleanup on shutdown.
            unsafe {
                let _ = TerminateProcess(self.0, 0);
            }
        }
    }
}

impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was obtained from `ShellExecuteExW` (`SEE_MASK_NOCLOSEPROCESS`).
            unsafe { CloseHandle(self.0) };
        }
    }
}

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

struct ActiveSession {
    pipe_name: String,
    session_token: Zeroizing<String>,
    server_pid: u32,
    process: Option<OwnedProcessHandle>,
}

/// Manages a lazily-elevated session-scoped `locops-helper.exe` daemon on Windows.
#[derive(Debug)]
pub struct ElevatedSessionBroker {
    state: Mutex<Option<ActiveSession>>,
}

impl std::fmt::Debug for ActiveSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveSession")
            .field("pipe_name", &self.pipe_name)
            .field("has_process", &self.process.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for ElevatedSessionBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl ElevatedSessionBroker {
    /// Creates an empty session broker instance.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(None),
        }
    }

    /// Returns the process-wide singleton session broker.
    #[must_use]
    pub fn global() -> &'static Self {
        GLOBAL_SESSION_BROKER.get_or_init(Self::new)
    }

    /// Terminates any cached elevated helper session and closes owned handles cleanly.
    pub fn shutdown(&self) {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(session) = guard.take() {
                if let Some(ref proc_handle) = session.process {
                    proc_handle.terminate_quietly();
                }
            }
        }
    }

    /// Executes an allowlisted [`PrivilegedOperation`] via the session-scoped elevated helper,
    /// reusing an active session if alive or prompting via UAC once to establish one.
    pub fn execute_elevated(
        &self,
        operation: PrivilegedOperation,
    ) -> Result<PrivilegedResponse, HelperError> {
        let mut guard = self.state.lock().map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Elevated session broker lock poisoned: {e}"),
            )
        })?;

        // 1. Try reusing live cached session (if child process is still running).
        if let Some(session) = guard.as_ref() {
            let alive = session
                .process
                .as_ref()
                .is_none_or(OwnedProcessHandle::is_alive);
            if alive {
                match Self::connect_and_transact(
                    &session.pipe_name,
                    session.session_token.as_str(),
                    session.server_pid,
                    operation.clone(),
                ) {
                    Ok(resp) => return Ok(resp),
                    Err(e) => {
                        tracing::debug!(
                            pipe_name = %session.pipe_name,
                            error = %e.message,
                            "Cached elevated helper session disconnected; resetting session"
                        );
                    }
                }
            }
        }

        // Clear any stale session before establishing a fresh one (single retry, never loops on UAC cancel).
        if let Some(stale) = guard.take() {
            if let Some(ref proc_handle) = stale.process {
                proc_handle.terminate_quietly();
            }
        }

        let helper_bin =
            resolve_colocated_helper_binary().map_err(|e| Self::map_app_error_to_helper(&e))?;

        let (session, resp) = Self::spawn_session_and_execute(&helper_bin, operation)?;
        *guard = Some(session);
        Ok(resp)
    }

    fn map_app_error_to_helper(err: &AppError) -> HelperError {
        let code = if matches!(err.code, ErrorCode::PermissionDenied) {
            HelperErrorCode::UnauthorizedCaller
        } else {
            HelperErrorCode::ExecutionFailed
        };
        HelperError::new(code, err.message.clone())
    }

    fn connect_and_transact(
        pipe_name: &str,
        session_token: &str,
        expected_server_pid: u32,
        operation: PrivilegedOperation,
    ) -> Result<PrivilegedResponse, HelperError> {
        let deadline = Instant::now() + PIPE_REUSE_CONNECT_TIMEOUT;
        let mut pipe = loop {
            match OpenOptions::new().read(true).write(true).open(pipe_name) {
                Ok(stream) => break stream,
                Err(e)
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                        || e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) =>
                {
                    if Instant::now() >= deadline {
                        return Err(HelperError::new(
                            HelperErrorCode::ExecutionFailed,
                            format!("Timed out reconnecting to session pipe '{pipe_name}': {e}"),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    return Err(HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!("Failed reconnecting to session pipe '{pipe_name}': {e}"),
                    ));
                }
            }
        };

        verify_named_pipe_server_pid(&pipe, expected_server_pid).map_err(|e| {
            HelperError::new(
                HelperErrorCode::UnauthorizedCaller,
                format!("Session pipe server PID verification failed: {e}"),
            )
        })?;

        Self::send_and_receive(&mut pipe, session_token, operation)
    }

    fn send_and_receive(
        pipe: &mut File,
        session_token: &str,
        operation: PrivilegedOperation,
    ) -> Result<PrivilegedResponse, HelperError> {
        let req = PrivilegedRequest::new(operation, std::process::id(), session_token.to_string());
        let req_id = req.id;

        write_request(pipe, &req).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed writing request to elevated session helper: {e}"),
            )
        })?;
        pipe.flush().map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed flushing request to elevated session helper: {e}"),
            )
        })?;

        let response = read_response(pipe).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed reading response from elevated session helper: {e}"),
            )
        })?;

        let resp = response.ok_or_else(|| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                "Elevated session helper closed IPC pipe without response",
            )
        })?;

        if resp.request_id != req_id {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Privileged session response correlation mismatch (expected {req_id}, got {})",
                    resp.request_id
                ),
            ));
        }

        if !resp.success {
            return Err(resp.error.unwrap_or_else(|| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    "Elevated operation failed without structured error",
                )
            }));
        }

        Ok(resp)
    }

    fn spawn_session_and_execute(
        helper_bin: &Path,
        operation: PrivilegedOperation,
    ) -> Result<(ActiveSession, PrivilegedResponse), HelperError> {
        OutOfProcessHelperClient::new(helper_bin)
            .validate_helper_binary()
            .map_err(|e| Self::map_app_error_to_helper(&e))?;

        // `ShellExecuteExW` expects an STA COM apartment when called from worker threads.
        // SAFETY: Standard STA initialization on current thread matched by `StaComGuard`.
        let com_hr =
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        let _com_guard = StaComGuard {
            should_uninit: com_hr == S_OK || com_hr == S_FALSE,
        };

        let runtime_dir = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                helper_bin
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf()
            })
            .join("LocOps")
            .join("runtime");

        ensure_no_reparse_points(&runtime_dir).map_err(|msg| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Refusing runtime directory '{}': {msg}",
                    runtime_dir.display()
                ),
            )
        })?;
        std::fs::create_dir_all(&runtime_dir).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed preparing runtime directory '{}': {e}",
                    runtime_dir.display()
                ),
            )
        })?;

        let session_id = Uuid::new_v4().simple().to_string();
        let session_token = Zeroizing::new(generate_session_token());
        let token_path = runtime_dir.join(format!("helper-session-{session_id}.tok"));
        write_restricted_file_current_user(&token_path, session_token.as_bytes()).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed creating restricted helper token file '{}': {e}",
                    token_path.display()
                ),
            )
        })?;
        let _token_guard = TokenFileGuard(token_path.clone());

        let pipe_name = format!(r"\\.\pipe\locops-helper-sess-{session_id}");
        let current_pid = std::process::id();
        let params = format!(
            "--session-pipe \"{}\" --expected-pid {} --token-file \"{}\" --idle-timeout-secs {}",
            pipe_name,
            current_pid,
            token_path.display(),
            SESSION_IDLE_TIMEOUT_SECS
        );

        let to_wide =
            |s: &str| -> Vec<u16> { OsStr::new(s).encode_wide().chain(Some(0)).collect() };
        tracing::info!(
            helper_binary = %helper_bin.display(),
            "Launching session-scoped elevated locops-helper via ShellExecuteExW(runas)"
        );

        let system32_dir = known_system32_dir();
        let verb_w = to_wide("runas");
        let file_w = to_wide(&helper_bin.to_string_lossy());
        let params_w = to_wide(&params);
        let dir_w = to_wide(&system32_dir.to_string_lossy());

        let h_process = {
            // SAFETY: Zeroed `SHELLEXECUTEINFOW` with valid NUL-terminated UTF-16 pointers and
            // `SEE_MASK_NOCLOSEPROCESS` so we own the returned child `hProcess`.
            let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb_w.as_ptr();
            sei.lpFile = file_w.as_ptr();
            sei.lpParameters = params_w.as_ptr();
            sei.lpDirectory = dir_w.as_ptr();
            sei.nShow = SW_HIDE;

            // SAFETY: All string pointers in `sei` remain valid for the synchronous `ShellExecuteExW` call.
            let ok = unsafe { ShellExecuteExW(&mut sei) };
            if ok == 0 {
                // SAFETY: Reading thread-local Win32 last error immediately after failure.
                let err = unsafe { GetLastError() };
                if err == ERROR_CANCELLED {
                    tracing::warn!("Windows UAC elevation prompt was cancelled by user");
                    return Err(HelperError::new(
                        HelperErrorCode::UnauthorizedCaller,
                        "Elevation request was cancelled by the user",
                    ));
                }
                tracing::warn!(win32_error = err, "ShellExecuteExW(runas) failed");
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed to launch elevated locops-helper: Win32 error {err}"),
                ));
            }
            sei.hProcess
        };

        let process_guard = (!h_process.is_null()).then_some(OwnedProcessHandle(h_process));
        // SAFETY: `h_process` is either null or a valid child process handle from `ShellExecuteExW`.
        let server_pid = if h_process.is_null() {
            0
        } else {
            unsafe { GetProcessId(h_process) }
        };
        if server_pid == 0 {
            if let Some(ref proc_handle) = process_guard {
                proc_handle.terminate_quietly();
            }
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                "Elevated helper launch did not return a verifiable server PID",
            ));
        }

        let deadline = Instant::now() + PIPE_SPAWN_TIMEOUT;
        let mut pipe = loop {
            match OpenOptions::new().read(true).write(true).open(&pipe_name) {
                Ok(stream) => break stream,
                Err(e)
                    if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32)
                        || e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) =>
                {
                    if let Some(ref proc_handle) = process_guard {
                        // SAFETY: Valid process handle checked for premature termination.
                        let wait_rc = unsafe { WaitForSingleObject(proc_handle.0, 0) };
                        if wait_rc == WAIT_OBJECT_0 {
                            let mut exit_code: u32 = 0;
                            // SAFETY: Valid process handle and writable `exit_code`.
                            unsafe { GetExitCodeProcess(proc_handle.0, &mut exit_code) };
                            return Err(HelperError::new(
                                HelperErrorCode::ExecutionFailed,
                                format!(
                                    "Elevated session helper exited prematurely before opening IPC pipe (exit code {exit_code})"
                                ),
                            ));
                        }
                    }

                    if Instant::now() >= deadline {
                        if let Some(ref proc_handle) = process_guard {
                            proc_handle.terminate_quietly();
                        }
                        return Err(HelperError::new(
                            HelperErrorCode::ExecutionFailed,
                            "Timed out waiting for elevated session helper pipe",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    if let Some(ref proc_handle) = process_guard {
                        proc_handle.terminate_quietly();
                    }
                    return Err(HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!("Failed connecting to elevated session helper pipe: {e}"),
                    ));
                }
            }
        };

        if let Err(err) = verify_named_pipe_server_pid(&pipe, server_pid) {
            if let Some(ref proc_handle) = process_guard {
                proc_handle.terminate_quietly();
            }
            return Err(HelperError::new(
                HelperErrorCode::UnauthorizedCaller,
                format!("Elevated helper pipe ownership verification failed: {err}"),
            ));
        }

        let resp = Self::send_and_receive(&mut pipe, session_token.as_str(), operation)?;
        let session = ActiveSession {
            pipe_name,
            session_token,
            server_pid,
            process: process_guard,
        };
        Ok((session, resp))
    }
}

/// Shuts down the global Windows [`ElevatedSessionBroker`], terminating any cached helper process.
pub fn shutdown_elevated_session_broker() {
    ElevatedSessionBroker::global().shutdown();
}
