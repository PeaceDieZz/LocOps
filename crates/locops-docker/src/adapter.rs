//! Native read-only Docker Engine adapter (Linux Unix socket + fixed-argv CLI read-only fallback) (LOC-0061).
//!
//! Security boundaries:
//! - Only `"/version"` and `"/containers/json?all=0"` are allowed on the Engine API socket.
//! - Zero shell wrappers, zero user-provided flags or endpoints, zero `Env`/`inspect` calls.
//! - Response reads are strictly bounded (`2 MiB`) and time-limited (`2.5s–5s`).

use std::io::Read;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use locops_core::domain::app_error::AppError;
use locops_core::domain::docker::{
    DockerAvailability, DockerBackendKind, DockerContainerSummary, DockerDiscoveryReport,
    DockerPortReachability,
};
use locops_core::ports::DockerDiscoveryPort;

use crate::parser::parse_cli_ps_ndjson;
#[cfg(target_os = "linux")]
use crate::parser::{parse_engine_api_containers_json, parse_engine_version_json};

const ALLOWED_READONLY_ENGINE_PATHS: &[&str] = &["/version", "/containers/json?all=0"];
const MAX_DOCKER_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const CLI_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const SOCKET_TIMEOUT: Duration = Duration::from_millis(2500);

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validates that an Engine API path matches the strict read-only allowlist.
pub fn validate_readonly_engine_path(path: &str) -> Result<&'static str, AppError> {
    ALLOWED_READONLY_ENGINE_PATHS
        .iter()
        .copied()
        .find(|&allowed| allowed == path)
        .ok_or_else(|| {
            AppError::validation(format!(
                "Rejected non-allowlisted Docker Engine API path '{path}'; only read-only /version and /containers/json?all=0 are permitted"
            ))
        })
}

fn read_bounded_pipe(pipe: impl Read, max_bytes: usize) -> Vec<u8> {
    let mut reader = pipe.take(max_bytes as u64);
    let mut buf = Vec::new();
    let _ = reader.read_to_end(&mut buf);
    buf
}

fn is_safe_docker_cli_dir(dir: &Path) -> bool {
    if !dir.is_absolute() {
        return false;
    }
    let temp_dir = std::env::temp_dir();
    if dir == temp_dir || dir.starts_with(&temp_dir) {
        return false;
    }
    if let Ok(canon_temp) = std::fs::canonicalize(&temp_dir) {
        if let Ok(canon_dir) = std::fs::canonicalize(dir) {
            if canon_dir == canon_temp || canon_dir.starts_with(&canon_temp) {
                return false;
            }
        }
    }
    true
}

fn is_valid_docker_binary(candidate: &Path) -> bool {
    std::fs::metadata(candidate)
        .map(|meta| meta.is_file())
        .unwrap_or(false)
}

/// Resolves the `docker` CLI binary strictly from absolute non-temp `PATH` directories
/// (never resolving relative CWD entries).
fn resolve_docker_cli_binary() -> Option<PathBuf> {
    let exe_name = if cfg!(windows) {
        "docker.exe"
    } else {
        "docker"
    };

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !is_safe_docker_cli_dir(&dir) {
                continue;
            }
            let candidate = dir.join(exe_name);
            if is_valid_docker_binary(&candidate) {
                return Some(candidate);
            }
        }
    }

    #[cfg(windows)]
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        let std_path = PathBuf::from(pf).join("Docker\\Docker\\resources\\bin\\docker.exe");
        if is_valid_docker_binary(&std_path) {
            return Some(std_path);
        }
    }

    None
}

/// Checks without elevated privileges whether `ip` is bound to any local host network interface.
#[must_use]
pub fn is_ip_assigned_to_local_host(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

fn enrich_local_host_interface_flags(containers: &mut [DockerContainerSummary]) {
    for container in containers {
        for binding in &mut container.ports {
            if binding.reachability == DockerPortReachability::SpecificHostInterface {
                let raw = binding.host_ip.as_deref().unwrap_or("").trim();
                let stripped = if raw.starts_with('[') && raw.ends_with(']') && raw.len() >= 2 {
                    &raw[1..raw.len() - 1]
                } else {
                    raw
                };
                if let Ok(ip) = stripped.parse::<IpAddr>() {
                    binding.is_local_host_ip = is_ip_assigned_to_local_host(ip);
                }
            }
        }
    }
}

fn sanitize_error_detail(raw: &str) -> Option<String> {
    let first_line = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    if first_line.is_empty() {
        return None;
    }
    let truncated: String = first_line.chars().take(240).collect();
    Some(truncated)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn resolve_rootless_socket_candidate(xdg_runtime: &str) -> Option<PathBuf> {
    let trimmed = xdg_runtime.trim();
    if trimmed.is_empty() {
        return None;
    }
    let dir = Path::new(trimmed);
    if !dir.is_absolute() {
        return None;
    }
    let sock = dir.join("docker.sock");
    sock.exists().then_some(sock)
}

fn run_fixed_docker_cli(args: &[&str]) -> Result<std::process::Output, CliExecError> {
    let docker_bin = resolve_docker_cli_binary().ok_or(CliExecError::NotFound)?;
    let mut cmd = Command::new(&docker_bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CliExecError::NotFound
        } else if e.kind() == std::io::ErrorKind::PermissionDenied {
            CliExecError::PermissionDenied(e.to_string())
        } else {
            CliExecError::Other(e.to_string())
        }
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_h = thread::spawn(move || {
        stdout_pipe
            .map(|p| read_bounded_pipe(p, MAX_DOCKER_RESPONSE_BYTES))
            .unwrap_or_default()
    });
    let stderr_h = thread::spawn(move || {
        stderr_pipe
            .map(|p| read_bounded_pipe(p, 64 * 1024))
            .unwrap_or_default()
    });

    let deadline = Instant::now() + CLI_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_h.join();
                    let _ = stderr_h.join();
                    return Err(CliExecError::Other(
                        "Docker read-only CLI command timed out after 5s".to_string(),
                    ));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_h.join();
                let _ = stderr_h.join();
                return Err(CliExecError::Other(format!(
                    "Failed waiting for Docker CLI process: {e}"
                )));
            }
        }
    };

    let stdout = stdout_h.join().unwrap_or_default();
    let stderr = stderr_h.join().unwrap_or_default();

    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

enum CliExecError {
    NotFound,
    PermissionDenied(String),
    Other(String),
}

fn classify_cli_stderr(stderr: &str) -> DockerAvailability {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("access is denied") {
        DockerAvailability::PermissionDenied
    } else if lower.contains("cannot connect to the docker daemon")
        || lower.contains("error during connect")
        || lower.contains("is the docker daemon running")
        || lower.contains("pipe/docker_engine")
        || lower.contains("the system cannot find the file specified")
    {
        DockerAvailability::DaemonNotRunning
    } else {
        DockerAvailability::Error
    }
}

/// Decodes a chunked HTTP transfer body safely within `MAX_DOCKER_RESPONSE_BYTES`.
pub fn decode_chunked_http_body(body: &[u8]) -> Result<String, AppError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut saw_zero_chunk = false;

    while pos < body.len() {
        let Some(rel_crlf) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(AppError::platform(
                "Truncated chunked Docker Engine HTTP response (missing chunk size CRLF)",
            ));
        };
        let size_line = String::from_utf8_lossy(&body[pos..pos + rel_crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() {
            return Err(AppError::platform(
                "Empty chunk size in Docker Engine HTTP response",
            ));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|e| {
            AppError::platform(format!(
                "Malformed chunk size '{size_hex}' in Docker response: {e}"
            ))
        })?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            saw_zero_chunk = true;
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_DOCKER_RESPONSE_BYTES {
            return Err(AppError::platform(
                "Docker Engine response exceeded 2 MiB safety limit",
            ));
        }
        if pos.saturating_add(chunk_len) > body.len() {
            return Err(AppError::platform(
                "Truncated chunked Docker Engine HTTP response",
            ));
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len;
        if body.get(pos..pos + 2) != Some(b"\r\n") {
            return Err(AppError::platform(
                "Malformed chunked Docker Engine HTTP response (missing post-chunk CRLF)",
            ));
        }
        pos += 2;
    }

    if !saw_zero_chunk {
        return Err(AppError::platform(
            "Truncated chunked Docker Engine HTTP response (missing terminating zero chunk)",
        ));
    }

    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Executes a bounded read-only HTTP `GET` request over an already-validated local Unix socket.
#[cfg(target_os = "linux")]
pub fn query_unix_socket_readonly(
    socket_path: &Path,
    engine_path: &str,
) -> Result<String, SocketQueryError> {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    let validated_path = validate_readonly_engine_path(engine_path)
        .map_err(|e| SocketQueryError::Other(e.message))?;

    let mut stream = UnixStream::connect(socket_path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => SocketQueryError::NotFound,
        std::io::ErrorKind::PermissionDenied => SocketQueryError::PermissionDenied(e.to_string()),
        std::io::ErrorKind::ConnectionRefused => SocketQueryError::DaemonNotRunning(e.to_string()),
        _ => SocketQueryError::Other(e.to_string()),
    })?;

    let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));

    let req = format!(
        "GET {validated_path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: LocOps-DockerDiscovery/0.1\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| SocketQueryError::Other(format!("Failed writing Docker request: {e}")))?;
    let _ = stream.flush();

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if Instant::now() >= deadline {
            return Err(SocketQueryError::Other(
                "Docker socket HTTP response timed out".to_string(),
            ));
        }
        let remaining = MAX_DOCKER_RESPONSE_BYTES.saturating_sub(raw.len());
        if remaining == 0 {
            return Err(SocketQueryError::Other(
                "Docker socket response exceeded 2 MiB cap".to_string(),
            ));
        }
        let read_cap = remaining.min(chunk.len());
        match stream.read(&mut chunk[..read_cap]) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(SocketQueryError::Other(format!(
                    "Docker socket read timed out: {e}"
                )));
            }
            Err(e) => {
                return Err(SocketQueryError::Other(format!(
                    "Docker socket read error: {e}"
                )));
            }
        }
    }

    let Some(split_idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(SocketQueryError::Other(
            "Malformed HTTP response from Docker socket".to_string(),
        ));
    };

    let headers_str = String::from_utf8_lossy(&raw[..split_idx]);
    let body_bytes = &raw[split_idx + 4..];

    let status_line = headers_str.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        return Err(SocketQueryError::Other(format!(
            "Docker Engine API returned HTTP status {code}"
        )));
    }

    let is_chunked = headers_str.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    if is_chunked {
        decode_chunked_http_body(body_bytes).map_err(|e| SocketQueryError::Other(e.message))
    } else {
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub enum SocketQueryError {
    NotFound,
    PermissionDenied(String),
    DaemonNotRunning(String),
    Other(String),
}

/// Native read-only Docker container discovery adapter.
#[derive(Debug, Clone, Default)]
pub struct NativeDockerDiscoveryAdapter {
    #[cfg(target_os = "linux")]
    override_socket_path: Option<std::path::PathBuf>,
}

impl NativeDockerDiscoveryAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_socket_path(socket_path: std::path::PathBuf) -> Self {
        Self {
            override_socket_path: Some(socket_path),
        }
    }

    fn discover_via_fixed_cli(&self) -> DockerDiscoveryReport {
        let now = current_epoch_s();
        let ps_out = match run_fixed_docker_cli(&["ps", "--no-trunc", "--format", "{{json .}}"]) {
            Ok(out) => out,
            Err(CliExecError::NotFound) => {
                return DockerDiscoveryReport {
                    availability: DockerAvailability::CliNotFound,
                    backend_kind: DockerBackendKind::Unavailable,
                    engine_version: None,
                    security_notice_code: None,
                    containers: Vec::new(),
                    collected_at_epoch_s: now,
                    error_details: None,
                };
            }
            Err(CliExecError::PermissionDenied(err)) => {
                return DockerDiscoveryReport {
                    availability: DockerAvailability::PermissionDenied,
                    backend_kind: DockerBackendKind::CliReadOnly,
                    engine_version: None,
                    security_notice_code: cfg!(target_os = "linux")
                        .then(|| "linux_docker_group_privilege".to_string()),
                    containers: Vec::new(),
                    collected_at_epoch_s: now,
                    error_details: sanitize_error_detail(&err),
                };
            }
            Err(CliExecError::Other(err)) => {
                return DockerDiscoveryReport {
                    availability: DockerAvailability::Error,
                    backend_kind: DockerBackendKind::CliReadOnly,
                    engine_version: None,
                    security_notice_code: None,
                    containers: Vec::new(),
                    collected_at_epoch_s: now,
                    error_details: sanitize_error_detail(&err),
                };
            }
        };

        if !ps_out.status.success() {
            let stderr = String::from_utf8_lossy(&ps_out.stderr).trim().to_string();
            let availability = classify_cli_stderr(&stderr);
            return DockerDiscoveryReport {
                availability,
                backend_kind: DockerBackendKind::CliReadOnly,
                engine_version: None,
                security_notice_code: (cfg!(target_os = "linux")
                    && availability == DockerAvailability::PermissionDenied)
                    .then(|| "linux_docker_group_privilege".to_string()),
                containers: Vec::new(),
                collected_at_epoch_s: now,
                error_details: sanitize_error_detail(&stderr),
            };
        }

        let stdout = String::from_utf8_lossy(&ps_out.stdout);
        let mut containers = match parse_cli_ps_ndjson(&stdout) {
            Ok(c) => c,
            Err(e) => {
                return DockerDiscoveryReport {
                    availability: DockerAvailability::Error,
                    backend_kind: DockerBackendKind::CliReadOnly,
                    engine_version: None,
                    security_notice_code: None,
                    containers: Vec::new(),
                    collected_at_epoch_s: now,
                    error_details: Some(e.message),
                };
            }
        };
        enrich_local_host_interface_flags(&mut containers);

        let engine_version = run_fixed_docker_cli(&["version", "--format", "{{.Server.Version}}"])
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|s| !s.is_empty());

        DockerDiscoveryReport {
            availability: DockerAvailability::Available,
            backend_kind: DockerBackendKind::CliReadOnly,
            engine_version,
            security_notice_code: cfg!(target_os = "linux")
                .then(|| "linux_docker_group_privilege".to_string()),
            containers,
            collected_at_epoch_s: now,
            error_details: None,
        }
    }

    #[cfg(target_os = "linux")]
    fn discover_linux(&self) -> DockerDiscoveryReport {
        let now = current_epoch_s();
        let mut candidates: Vec<(std::path::PathBuf, DockerBackendKind, Option<&'static str>)> =
            Vec::new();

        if let Some(ref custom) = self.override_socket_path {
            candidates.push((custom.clone(), DockerBackendKind::UnixSocket, None));
        } else {
            if let Ok(xdg_runtime) = std::env::var("XDG_RUNTIME_DIR") {
                if let Some(rootless) = resolve_rootless_socket_candidate(&xdg_runtime) {
                    candidates.push((rootless, DockerBackendKind::RootlessUnixSocket, None));
                }
            }
            let default_sock = Path::new("/var/run/docker.sock").to_path_buf();
            candidates.push((
                default_sock,
                DockerBackendKind::UnixSocket,
                Some("linux_docker_group_privilege"),
            ));
        }

        let mut saw_permission_denied: Option<String> = None;
        let mut saw_daemon_down: Option<String> = None;

        for (sock_path, kind, security_notice) in candidates {
            if !sock_path.exists() {
                continue;
            }
            match query_unix_socket_readonly(&sock_path, "/containers/json?all=0") {
                Ok(containers_raw) => match parse_engine_api_containers_json(&containers_raw) {
                    Ok(mut containers) => {
                        enrich_local_host_interface_flags(&mut containers);
                        let engine_version = query_unix_socket_readonly(&sock_path, "/version")
                            .ok()
                            .and_then(|v| parse_engine_version_json(&v));
                        return DockerDiscoveryReport {
                            availability: DockerAvailability::Available,
                            backend_kind: kind,
                            engine_version,
                            security_notice_code: security_notice.map(str::to_string),
                            containers,
                            collected_at_epoch_s: now,
                            error_details: None,
                        };
                    }
                    Err(e) => {
                        return DockerDiscoveryReport {
                            availability: DockerAvailability::Error,
                            backend_kind: kind,
                            engine_version: None,
                            security_notice_code: security_notice.map(str::to_string),
                            containers: Vec::new(),
                            collected_at_epoch_s: now,
                            error_details: Some(e.message),
                        };
                    }
                },
                Err(SocketQueryError::PermissionDenied(e)) => {
                    saw_permission_denied = Some(e);
                }
                Err(SocketQueryError::DaemonNotRunning(e)) => {
                    saw_daemon_down = Some(e);
                }
                Err(SocketQueryError::NotFound) => {}
                Err(SocketQueryError::Other(e)) => {
                    tracing::debug!(socket = %sock_path.display(), error = %e, "Unix socket Docker discovery probe skipped");
                }
            }
        }

        // If user overrides socket explicitly in tests/config, do not mask result with CLI
        if self.override_socket_path.is_some() {
            if let Some(err) = saw_permission_denied {
                return DockerDiscoveryReport {
                    availability: DockerAvailability::PermissionDenied,
                    backend_kind: DockerBackendKind::UnixSocket,
                    engine_version: None,
                    security_notice_code: Some("linux_docker_group_privilege".to_string()),
                    containers: Vec::new(),
                    collected_at_epoch_s: now,
                    error_details: Some(err),
                };
            }
            return DockerDiscoveryReport {
                availability: DockerAvailability::DaemonNotRunning,
                backend_kind: DockerBackendKind::UnixSocket,
                engine_version: None,
                security_notice_code: None,
                containers: Vec::new(),
                collected_at_epoch_s: now,
                error_details: saw_daemon_down,
            };
        }

        // Fallback to fixed-argv read-only CLI (e.g. non-default Docker context)
        let cli_report = self.discover_via_fixed_cli();
        if cli_report.availability == DockerAvailability::CliNotFound {
            if let Some(err) = saw_permission_denied {
                return DockerDiscoveryReport {
                    availability: DockerAvailability::PermissionDenied,
                    backend_kind: DockerBackendKind::UnixSocket,
                    engine_version: None,
                    security_notice_code: Some("linux_docker_group_privilege".to_string()),
                    containers: Vec::new(),
                    collected_at_epoch_s: now,
                    error_details: Some(err),
                };
            }
            if let Some(err) = saw_daemon_down {
                return DockerDiscoveryReport {
                    availability: DockerAvailability::DaemonNotRunning,
                    backend_kind: DockerBackendKind::UnixSocket,
                    engine_version: None,
                    security_notice_code: None,
                    containers: Vec::new(),
                    collected_at_epoch_s: now,
                    error_details: Some(err),
                };
            }
        }
        cli_report
    }
}

impl DockerDiscoveryPort for NativeDockerDiscoveryAdapter {
    fn discover_running_containers(&self) -> Result<DockerDiscoveryReport, AppError> {
        #[cfg(target_os = "linux")]
        {
            Ok(self.discover_linux())
        }

        #[cfg(target_os = "windows")]
        {
            Ok(self.discover_via_fixed_cli())
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Ok(DockerDiscoveryReport {
                availability: DockerAvailability::UnsupportedPlatform,
                backend_kind: DockerBackendKind::Unavailable,
                engine_version: None,
                security_notice_code: None,
                containers: Vec::new(),
                collected_at_epoch_s: current_epoch_s(),
                error_details: Some(
                    "Docker discovery is supported on Windows and Linux".to_string(),
                ),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_cli_stderr_windows_and_linux_messages() {
        assert_eq!(
            classify_cli_stderr(
                "permission denied while trying to connect to the Docker daemon socket"
            ),
            DockerAvailability::PermissionDenied
        );
        assert_eq!(
            classify_cli_stderr(
                "error during connect: open //./pipe/docker_engine: Access is denied."
            ),
            DockerAvailability::PermissionDenied
        );
        assert_eq!(
            classify_cli_stderr("error during connect: open //./pipe/docker_engine: The system cannot find the file specified."),
            DockerAvailability::DaemonNotRunning
        );
        assert_eq!(
            classify_cli_stderr("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"),
            DockerAvailability::DaemonNotRunning
        );
        assert_eq!(
            classify_cli_stderr("unexpected flag failure"),
            DockerAvailability::Error
        );
    }

    #[test]
    fn test_cli_binary_dir_safety_and_rootless_xdg_validation() {
        assert!(!is_safe_docker_cli_dir(Path::new(".")));
        assert!(!is_safe_docker_cli_dir(Path::new("bin/docker")));
        assert!(!is_safe_docker_cli_dir(&std::env::temp_dir()));
        assert!(!is_safe_docker_cli_dir(&std::env::temp_dir().join("sub")));

        assert!(resolve_rootless_socket_candidate("").is_none());
        assert!(resolve_rootless_socket_candidate("   ").is_none());
        assert!(resolve_rootless_socket_candidate("relative/dir").is_none());
    }

    #[test]
    fn test_sanitize_error_detail_caps_length_and_multiline() {
        assert_eq!(sanitize_error_detail("  \n  "), None);
        assert_eq!(
            sanitize_error_detail("  first useful line  \nsecond ignored line"),
            Some("first useful line".to_string())
        );
        let long = "x".repeat(400);
        assert_eq!(sanitize_error_detail(&long).unwrap().chars().count(), 240);
    }

    #[test]
    fn test_is_ip_assigned_to_local_host() {
        assert!(is_ip_assigned_to_local_host("127.0.0.1".parse().unwrap()));
        assert!(!is_ip_assigned_to_local_host("0.0.0.0".parse().unwrap()));
        assert!(!is_ip_assigned_to_local_host(
            "198.51.100.250".parse().unwrap()
        ));
    }
}
