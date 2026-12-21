//! Framed IPC transports for the narrow `locops-helper` daemon/one-shot server.

use std::io::{self, ErrorKind, Read, Write};

use locops_platform::helper::framing::{read_request, write_response};

use crate::HelperServer;

/// Processes a single framed `PrivilegedRequest` over `reader` and writes the
/// corresponding `PrivilegedResponse` to `writer`.
pub fn serve_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    server: &HelperServer,
    verified_peer_pid: Option<u32>,
) -> io::Result<()> {
    let request = read_request(reader)?.ok_or_else(|| {
        io::Error::new(
            ErrorKind::UnexpectedEof,
            "Client closed IPC stream before sending request frame",
        )
    })?;

    let response = server.handle_request(&request, verified_peer_pid);
    write_response(writer, &response)?;
    writer.flush()
}

/// Validates that a Windows Named Pipe name strictly follows `\\.\pipe\locops-helper-*`.
#[must_use]
pub fn is_valid_locops_pipe_name(pipe_name: &str) -> bool {
    let Some(suffix) = pipe_name.strip_prefix(r"\\.\pipe\locops-helper-") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 80
        && suffix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Builds the SDDL security descriptor string for the elevated helper's Windows Named Pipe.
///
/// Grants full control (`GA`) to System (`SY`) and Administrators (`BA`), read/write (`GRGW`)
/// to `caller_sid`, and attaches a Medium Mandatory Integrity Label (`ML;;NW;;;ME`) so the
/// unprivileged Medium-IL desktop client can open the High-IL pipe while Low/AppContainer remain blocked.
#[must_use]
pub fn build_pipe_sddl(caller_sid: &str) -> String {
    format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{caller_sid})S:(ML;;NW;;;ME)")
}

#[cfg(target_os = "windows")]
pub mod windows_pipe {
    use std::fs::File;
    use std::io::{self, ErrorKind};
    use std::mem::ManuallyDrop;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA,
        ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken, WaitForSingleObject,
        INFINITE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    use super::{build_pipe_sddl, is_valid_locops_pipe_name, serve_stream};
    use crate::HelperServer;

    const PIPE_BUFFER_SIZE: u32 = 65536;
    const ERROR_BROKEN_PIPE_CODE: i32 = 109;

    fn now_epoch_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Queries the user SID in SDDL string form (e.g. `S-1-5-21-...`) for a given process handle.
    fn user_sid_for_process_handle(process_handle: HANDLE) -> io::Result<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `process_handle` is a valid process handle or pseudo-handle; `token` receives the opened token handle.
        let ok = unsafe { OpenProcessToken(process_handle, TOKEN_QUERY, &mut token) };
        if ok == 0 || token.is_null() {
            return Err(io::Error::last_os_error());
        }

        let mut needed: u32 = 0;
        // SAFETY: Querying required buffer length with null buffer and zero size is valid Win32 usage.
        unsafe {
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        }
        // SAFETY: Safe to read Win32 last error on current thread.
        let last_err = unsafe { GetLastError() };
        if last_err != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
            // SAFETY: `token` is a valid opened handle.
            unsafe { CloseHandle(token) };
            return Err(io::Error::from_raw_os_error(last_err as i32));
        }

        let mut buf = vec![0u8; needed as usize];
        // SAFETY: `buf` is allocated with `needed` bytes for `TOKEN_USER`.
        let info_ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        // SAFETY: `token` is no longer needed and must be closed regardless of outcome.
        unsafe { CloseHandle(token) };
        if info_ok == 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `buf` holds a valid `TOKEN_USER` structure populated by `GetTokenInformation`.
        let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_pwstr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `token_user.User.Sid` points inside `buf`; `sid_pwstr` is freed via `LocalFree`.
        let conv_ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) };
        if conv_ok == 0 || sid_pwstr.is_null() {
            return Err(io::Error::last_os_error());
        }

        let mut len = 0usize;
        // SAFETY: `sid_pwstr` is a valid NUL-terminated UTF-16 string allocated by `ConvertSidToStringSidW`.
        while unsafe { *sid_pwstr.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `len` stops before NUL terminator within the allocated SID string.
        let sid_slice = unsafe { std::slice::from_raw_parts(sid_pwstr, len) };
        let sid_string = String::from_utf16_lossy(sid_slice);
        // SAFETY: `sid_pwstr` was allocated by `ConvertSidToStringSidW` and must be freed with `LocalFree`.
        unsafe { LocalFree(sid_pwstr.cast()) };

        Ok(sid_string)
    }

    fn resolve_caller_user_sid(expected_pid: Option<u32>) -> io::Result<String> {
        // SAFETY: `GetCurrentProcessId` is always safe.
        let self_pid = unsafe { GetCurrentProcessId() };
        if let Some(pid) = expected_pid.filter(|&p| p != 0 && p != self_pid) {
            // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` returns an owned handle or null.
            let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !proc_handle.is_null() {
                let sid_res = user_sid_for_process_handle(proc_handle);
                // SAFETY: `proc_handle` is non-null and owned here.
                unsafe { CloseHandle(proc_handle) };
                if let Ok(sid) = sid_res {
                    return Ok(sid);
                }
            }
        }
        // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle.
        user_sid_for_process_handle(unsafe { GetCurrentProcess() })
    }

    fn create_restricted_named_pipe(
        pipe_name: &str,
        expected_pid: Option<u32>,
    ) -> io::Result<HANDLE> {
        if !is_valid_locops_pipe_name(pipe_name) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("Invalid LocOps helper pipe name: '{pipe_name}'"),
            ));
        }

        let user_sid = resolve_caller_user_sid(expected_pid)?;
        let sddl = build_pipe_sddl(&user_sid);

        let pipe_w: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
        let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16; `sd` receives a heap descriptor freed with `LocalFree`.
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if sd_ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        // SAFETY: `pipe_w` is valid NUL-terminated UTF-16 and `sa.lpSecurityDescriptor` is valid
        // for the synchronous `CreateNamedPipeW` call; `FILE_FLAG_FIRST_PIPE_INSTANCE` fails
        // closed if a local attacker pre-created the pipe; `sd` is freed immediately afterwards.
        let handle = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                5000,
                &sa,
            )
        };
        // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe { LocalFree(sd) };

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }

        Ok(handle)
    }

    fn spawn_parent_exit_watchdog(expected_pid: u32) {
        std::thread::spawn(move || {
            // SAFETY: `OpenProcess(PROCESS_SYNCHRONIZE)` requests wait-only access to the caller PID.
            let proc_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, expected_pid) };
            if proc_handle.is_null() {
                std::process::exit(0);
            }
            // SAFETY: `proc_handle` is a valid opened process handle waiting until parent terminates.
            unsafe {
                WaitForSingleObject(proc_handle, INFINITE);
                CloseHandle(proc_handle);
            }
            std::process::exit(0);
        });
    }

    fn spawn_idle_timeout_watchdog(idle_timeout_secs: u64, last_activity: Arc<AtomicU64>) {
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            let last = last_activity.load(Ordering::Relaxed);
            if now_epoch_secs().saturating_sub(last) >= idle_timeout_secs {
                std::process::exit(0);
            }
        });
    }

    /// Accepts one local connection on a first-instance restricted Windows Named Pipe, verifies
    /// `GetNamedPipeClientProcessId`, serves one request frame, and disconnects.
    ///
    /// When `ready_tx` is provided, sends the normalized pipe path once `CreateNamedPipeW`
    /// succeeds so callers/tests avoid sleep-based synchronization.
    pub fn serve_single_named_pipe(
        pipe_name: &str,
        server: &HelperServer,
        expected_pid: Option<u32>,
        ready_tx: Option<mpsc::Sender<String>>,
    ) -> io::Result<()> {
        let handle = create_restricted_named_pipe(pipe_name, expected_pid)?;

        if let Some(tx) = ready_tx {
            let _ = tx.send(pipe_name.to_string());
        }

        // SAFETY: `handle` is a valid named pipe server handle returned by `CreateNamedPipeW`.
        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        if connected == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_PIPE_CONNECTED as i32) {
                // SAFETY: `handle` is open and not yet wrapped in `File`.
                unsafe { CloseHandle(handle) };
                return Err(err);
            }
        }

        let mut client_pid: u32 = 0;
        // SAFETY: `handle` is a connected named pipe handle and `client_pid` is writable on stack.
        let pid_ok = unsafe { GetNamedPipeClientProcessId(handle, &mut client_pid) };
        if pid_ok == 0 {
            let err = io::Error::last_os_error();
            // SAFETY: Disconnect and close handle before returning error.
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
            return Err(err);
        }

        // SAFETY: Transferring exclusive ownership of valid `handle` into `File` for safe Read/Write;
        // we clone nothing else so `File::drop` closes the handle once after `DisconnectNamedPipe`.
        let stream = unsafe { File::from_raw_handle(handle as RawHandle) };
        let mut reader = &stream;
        let mut writer = &stream;
        let serve_res = serve_stream(&mut reader, &mut writer, server, Some(client_pid));

        // SAFETY: `stream` still owns the valid pipe handle before `drop(stream)`.
        // `FlushFileBuffers` blocks until the client has drained all written response bytes.
        unsafe {
            FlushFileBuffers(handle);
            DisconnectNamedPipe(handle);
        }
        drop(stream);
        serve_res
    }

    /// Runs a session-scoped Windows Named Pipe server bound to `expected_pid`, serving sequential
    /// framed requests across its lifetime and automatically terminating on parent PID exit or idle
    /// timeout (`idle_timeout_secs`).
    pub fn serve_windows_named_pipe_session(
        pipe_name: &str,
        server: &HelperServer,
        expected_pid: u32,
        idle_timeout_secs: u64,
        ready_tx: Option<mpsc::Sender<String>>,
    ) -> io::Result<()> {
        serve_windows_named_pipe_session_bounded(
            pipe_name,
            server,
            expected_pid,
            idle_timeout_secs,
            ready_tx,
            None,
            true,
        )
    }

    /// Core implementation of [`serve_windows_named_pipe_session`] with optional request-count
    /// bound and watchdog toggle for deterministic in-process unit testing.
    pub fn serve_windows_named_pipe_session_bounded(
        pipe_name: &str,
        server: &HelperServer,
        expected_pid: u32,
        idle_timeout_secs: u64,
        ready_tx: Option<mpsc::Sender<String>>,
        max_requests: Option<usize>,
        enable_watchdogs: bool,
    ) -> io::Result<()> {
        if expected_pid == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Session pipe server requires a non-zero expected_pid",
            ));
        }

        let handle = create_restricted_named_pipe(pipe_name, Some(expected_pid))?;
        let last_activity = Arc::new(AtomicU64::new(now_epoch_secs()));
        if enable_watchdogs {
            spawn_parent_exit_watchdog(expected_pid);
            spawn_idle_timeout_watchdog(idle_timeout_secs, Arc::clone(&last_activity));
        }

        if let Some(tx) = ready_tx {
            let _ = tx.send(pipe_name.to_string());
        }

        // SAFETY: Wrap `handle` in `ManuallyDrop<File>` so each iteration can borrow `&File` for
        // `Read`/`Write` and reset via `DisconnectNamedPipe` without closing the pipe instance.
        let pipe_file = ManuallyDrop::new(unsafe { File::from_raw_handle(handle as RawHandle) });
        let mut served_count = 0usize;

        let loop_res = loop {
            if let Some(limit) = max_requests {
                if served_count >= limit {
                    break Ok(());
                }
            }

            // SAFETY: `handle` is the live server pipe instance returned by `CreateNamedPipeW`.
            let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
            if connected == 0 {
                let err = io::Error::last_os_error();
                let raw = err.raw_os_error();
                if raw != Some(ERROR_PIPE_CONNECTED as i32) {
                    if raw == Some(ERROR_NO_DATA as i32) || raw == Some(ERROR_BROKEN_PIPE_CODE) {
                        // SAFETY: Reset pipe instance cleanly after transient client disconnect.
                        unsafe { DisconnectNamedPipe(handle) };
                        continue;
                    }
                    break Err(err);
                }
            }

            last_activity.store(now_epoch_secs(), Ordering::Relaxed);

            let mut client_pid: u32 = 0;
            // SAFETY: `handle` is currently connected and `client_pid` is writable on stack.
            let pid_ok = unsafe { GetNamedPipeClientProcessId(handle, &mut client_pid) };
            if pid_ok == 0 || client_pid != expected_pid {
                // SAFETY: Immediately disconnect unauthorized or unidentifiable peer without serving.
                unsafe { DisconnectNamedPipe(handle) };
                continue;
            }

            let mut reader = &*pipe_file;
            let mut writer = &*pipe_file;
            match serve_stream(&mut reader, &mut writer, server, Some(client_pid)) {
                Ok(()) => {
                    served_count += 1;
                }
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    // Client disconnected cleanly without sending a frame; reset pipe and keep waiting.
                }
                Err(_) => {
                    // Structured/framing error on single request must not tear down authorized session
                    // unless pipe itself broke; flush & reset cleanly.
                }
            }

            last_activity.store(now_epoch_secs(), Ordering::Relaxed);
            // SAFETY: Drain response bytes and reset server end of the pipe for the next request.
            unsafe {
                FlushFileBuffers(handle);
                DisconnectNamedPipe(handle);
            }
        };

        // SAFETY: `handle` was kept in `ManuallyDrop` until loop completion; close once now.
        unsafe { CloseHandle(handle) };
        loop_res
    }
}

#[cfg(target_os = "linux")]
pub mod linux_socket {
    use std::fs::{self, Permissions};
    use std::io;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Component, Path, PathBuf};
    use std::time::Duration;

    use super::serve_stream;
    use crate::HelperServer;

    struct SocketCleanup(PathBuf);

    impl Drop for SocketCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    struct UmaskGuard(libc::mode_t);

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            // SAFETY: Restoring caller process umask to the value previously returned by `libc::umask`.
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    /// Validates that `socket_path` is an absolute non-symlink path named `locops-helper-*.sock`
    /// inside an existing non-symlink owner-only (`0o700`) runtime directory owned by `expected_uid` or root.
    pub fn validate_unix_socket_path(socket_path: &Path, expected_uid: u32) -> io::Result<()> {
        if !socket_path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Unix socket path must be absolute: '{}'",
                    socket_path.display()
                ),
            ));
        }

        if socket_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unix socket path cannot contain '..' components",
            ));
        }

        let raw_str = socket_path.to_string_lossy();
        if raw_str.chars().any(char::is_control) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unix socket path cannot contain control characters",
            ));
        }

        let file_name = socket_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "Socket path missing filename")
            })?;

        let valid_stem = file_name
            .strip_prefix("locops-helper-")
            .and_then(|rest| rest.strip_suffix(".sock"))
            .is_some_and(|mid| {
                !mid.is_empty()
                    && file_name.len() <= 96
                    && mid
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            });
        if !valid_stem {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Invalid Unix socket filename '{file_name}' (must match locops-helper-*.sock)"
                ),
            ));
        }

        let parent = socket_path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "Socket path missing parent directory",
            )
        })?;
        let parent_meta = fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Unix socket parent directory '{}' must be a real non-symlink directory",
                    parent.display()
                ),
            ));
        }
        if (parent_meta.permissions().mode() & 0o077) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Unix socket directory '{}' must have owner-only permissions (0o700)",
                    parent.display()
                ),
            ));
        }
        let parent_uid = parent_meta.uid();
        if parent_uid != expected_uid && parent_uid != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Unix socket directory owner UID {parent_uid} is not {expected_uid} or root"
                ),
            ));
        }

        if let Ok(existing_meta) = fs::symlink_metadata(socket_path) {
            if existing_meta.file_type().is_symlink() || !existing_meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Refusing to remove existing non-socket path '{}'",
                        socket_path.display()
                    ),
                ));
            }
            fs::remove_file(socket_path)?;
        }

        Ok(())
    }

    /// Queries the kernel-verified peer PID and UID of a connected Unix domain socket via `SO_PEERCRED`.
    pub fn peer_credentials(stream: &UnixStream) -> io::Result<(u32, u32)> {
        // SAFETY: `libc::ucred` is a POD C struct; zeroed initialization followed by `getsockopt`
        // with `SOL_SOCKET`/`SO_PEERCRED` populates `pid`, `uid`, `gid` cleanly.
        unsafe {
            let mut cred: libc::ucred = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((cred.pid as u32, cred.uid))
        }
    }

    /// Queries kernel-supplied `SO_PEERCRED` credentials and verifies `peer_uid == expected_uid`.
    /// Returns the kernel-verified `peer_pid` on match.
    pub fn verify_unix_peer_uid(stream: &UnixStream, expected_uid: u32) -> io::Result<u32> {
        let (peer_pid, peer_uid) = peer_credentials(stream)?;
        if peer_uid != expected_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Peer UID {peer_uid} does not match expected UID {expected_uid}"),
            ));
        }
        Ok(peer_pid)
    }

    /// Binds a `0o600` Unix domain socket at `socket_path` (validated inside a `0o700` dir with `umask(0o077)`),
    /// verifies `SO_PEERCRED` against `expected_uid`, and serves one frame.
    pub fn serve_single_unix_socket(
        socket_path: &Path,
        server: &HelperServer,
        expected_uid: u32,
    ) -> io::Result<()> {
        serve_single_unix_socket_with_ready(socket_path, server, expected_uid, None)
    }

    /// Variant of [`serve_single_unix_socket`] that signals `ready_tx` once the socket is bound and `0o600`-chmodded.
    pub fn serve_single_unix_socket_with_ready(
        socket_path: &Path,
        server: &HelperServer,
        expected_uid: u32,
        ready_tx: Option<std::sync::mpsc::Sender<PathBuf>>,
    ) -> io::Result<()> {
        validate_unix_socket_path(socket_path, expected_uid)?;

        let listener = {
            // SAFETY: Setting restrictive process umask `0o077` around `UnixListener::bind` guarantees
            // zero group/other access before `set_permissions(0o600)` while preserving owner dir search bit;
            // `UmaskGuard` restores the prior umask immediately.
            let prev = unsafe { libc::umask(0o077) };
            let _guard = UmaskGuard(prev);
            UnixListener::bind(socket_path)?
        };
        let _cleanup = SocketCleanup(socket_path.to_path_buf());
        fs::set_permissions(socket_path, Permissions::from_mode(0o600))?;
        if let Some(tx) = ready_tx {
            let _ = tx.send(socket_path.to_path_buf());
        }

        let (stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let peer_pid = verify_unix_peer_uid(&stream, expected_uid)?;

        let mut reader = stream.try_clone()?;
        let mut writer = stream;
        serve_stream(&mut reader, &mut writer, server, Some(peer_pid))
    }
}
