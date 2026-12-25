//! Caddy installation and operational status discovery service.
//!
//! Inspects host filesystem, PATH environment, system services, running processes,
//! listening TCP ports, and queries the local Caddy Admin API.

use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use locops_core::domain::{
    AdminApiStatus, AppError, CaddyDiscoveryResult, DiscoveredSystemService, GatewayKind,
    GatewayManagementMode, GatewayProviderInfo, GatewayStatus, ServiceStatus,
};
use locops_core::ports::SystemServiceDiscoveryPort;

use crate::caddy::admin_client::{
    CaddyAdminClientPort, LoopbackCaddyAdminClient, DEFAULT_ADMIN_ENDPOINT,
    DEFAULT_PROBE_TIMEOUT_MS,
};
use crate::caddy::{run_command_with_timeout, DEFAULT_CADDY_CLI_TIMEOUT};

/// Canonical Windows/OS service name for the LocOps-managed Caddy service.
pub const MANAGED_CADDY_SERVICE_NAME: &str = "locops-caddy";

/// Service names checked for Caddy in OS service managers (SCM / systemd).
pub const CADDY_SERVICE_NAMES: &[&str] = &[
    "caddy",
    "locops-caddy",
    "LocOpsGateway",
    "locopsgateway",
    "locops-gateway",
    "caddysvc",
    "caddy-server",
];
/// Standard TCP ports associated with Caddy (HTTP, HTTPS, Admin API).
pub const CADDY_DEFAULT_PORTS: &[u16] = &[80, 443, 2019];

/// Helper creating a `Command` with `CREATE_NO_WINDOW` on Windows to avoid flashing console windows.
fn create_command<P: AsRef<std::ffi::OsStr>>(program: P) -> Command {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new(program);
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        cmd
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new(program)
    }
}

/// Fallback no-op discovery adapter when no platform port is injected (e.g., isolated unit tests).
#[derive(Debug, Default)]
struct NoopSystemServiceDiscovery;

impl SystemServiceDiscoveryPort for NoopSystemServiceDiscovery {
    fn query_service_status(&self, _service_name: &str) -> Result<ServiceStatus, AppError> {
        Ok(ServiceStatus::NotFound)
    }

    fn query_service_binary_path(&self, _service_name: &str) -> Option<PathBuf> {
        None
    }

    fn enumerate_services_matching(&self, _keywords: &[&str]) -> Vec<DiscoveredSystemService> {
        Vec::new()
    }

    fn is_process_running(&self, _process_name: &str) -> bool {
        false
    }
}

/// Caddy discovery service responsible for gathering host and runtime status.
#[derive(Debug, Clone)]
pub struct CaddyDiscoveryService {
    service_discovery: Arc<dyn SystemServiceDiscoveryPort>,
}

impl Default for CaddyDiscoveryService {
    fn default() -> Self {
        Self::new()
    }
}

impl CaddyDiscoveryService {
    #[must_use]
    pub fn new() -> Self {
        Self {
            service_discovery: Arc::new(NoopSystemServiceDiscovery),
        }
    }

    /// Creates a discovery service backed by a platform `SystemServiceDiscoveryPort`.
    #[must_use]
    pub fn with_service_discovery(service_discovery: Arc<dyn SystemServiceDiscoveryPort>) -> Self {
        Self { service_discovery }
    }

    /// Performs discovery against the host system using default platform utilities and admin client.
    pub fn discover(
        &self,
        custom_binary_path: Option<&Path>,
        custom_admin_endpoint: Option<&str>,
    ) -> CaddyDiscoveryResult {
        let admin_client = LoopbackCaddyAdminClient::new();
        self.discover_internal(custom_binary_path, custom_admin_endpoint, &admin_client)
    }

    /// Performs discovery with an injected Admin API client (used for unit testing).
    pub fn discover_with_client<C: CaddyAdminClientPort>(
        &self,
        custom_binary_path: Option<&Path>,
        custom_admin_endpoint: Option<&str>,
        admin_client: &C,
    ) -> CaddyDiscoveryResult {
        self.discover_internal(custom_binary_path, custom_admin_endpoint, admin_client)
    }

    fn discover_internal<C: CaddyAdminClientPort>(
        &self,
        custom_binary_path: Option<&Path>,
        custom_admin_endpoint: Option<&str>,
        admin_client: &C,
    ) -> CaddyDiscoveryResult {
        let mut diagnostics = Vec::new();

        // 1. Candidate paths enumeration
        let (discovered_path, found_in_path, candidate_paths, discovered_service_name) =
            self.locate_caddy_binary(custom_binary_path, &mut diagnostics);

        // 2. Version probe (if binary found)
        let (is_installed, version) = if let Some(ref path) = discovered_path {
            match self.probe_binary_version(path) {
                Ok(v) => {
                    diagnostics.push(format!(
                        "Detected Caddy version '{v}' at {}",
                        path.display()
                    ));
                    (true, Some(v))
                }
                Err(e) => {
                    diagnostics.push(format!(
                        "Caddy executable found at {} but failed version check: {e}",
                        path.display()
                    ));
                    (false, None)
                }
            }
        } else {
            diagnostics.push(
                "Caddy binary not detected in PATH or standard system directories".to_string(),
            );
            (false, None)
        };

        // 3. Service status inspection
        let (service_status, service_name) = self.inspect_service_status(
            discovered_service_name.as_deref(),
            discovered_path.as_deref(),
            &mut diagnostics,
        );

        // 4. Standalone process inspection
        let process_running = self.is_caddy_process_running(&mut diagnostics);

        // 5. Listening ports inspection (80, 443, 2019)
        let listening_ports = self.check_listening_ports();

        // 6. Admin API probe
        let admin_endpoint = custom_admin_endpoint.unwrap_or(DEFAULT_ADMIN_ENDPOINT);
        let admin_api_status =
            admin_client.probe_admin_api(admin_endpoint, DEFAULT_PROBE_TIMEOUT_MS);

        if let AdminApiStatus::Reachable { ref endpoint } = admin_api_status {
            diagnostics.push(format!("Caddy Admin API is responding on {endpoint}"));
        } else if let AdminApiStatus::Unreachable { ref reason, .. } = admin_api_status {
            diagnostics.push(format!("Caddy Admin API is unreachable: {reason}"));
        }

        // 7. Synthesize consolidated GatewayStatus
        let provider_info = GatewayProviderInfo {
            name: "Caddy".to_string(),
            kind: GatewayKind::Caddy,
            version: version.clone(),
            binary_path: discovered_path.clone(),
        };

        let mode = GatewayManagementMode::LocOpsManaged;

        let status = GatewayStatus {
            is_installed,
            service_status,
            admin_api_status: admin_api_status.clone(),
            listening_ports: listening_ports.clone(),
            active_routes_count: 0,
            active_snapshot_id: None,
            mode,
            last_reload_epoch_s: None,
        };

        let bundled_binary_path = bundled_caddy_candidates().into_iter().find(|p| p.is_file());
        let is_bundled_binary = discovered_path
            .as_ref()
            .is_some_and(|p| is_bundled_caddy_path(p));

        CaddyDiscoveryResult {
            provider_info,
            is_installed,
            binary_path: discovered_path,
            version,
            found_in_path,
            candidate_paths,
            service_status,
            service_name,
            process_running,
            admin_api_status,
            listening_ports,
            status,
            diagnostics,
            is_bundled_binary,
            bundled_binary_path,
        }
    }

    /// Locates candidate binary paths and returns the first existing executable.
    fn locate_caddy_binary(
        &self,
        custom_path: Option<&Path>,
        diagnostics: &mut Vec<String>,
    ) -> (Option<PathBuf>, bool, Vec<PathBuf>, Option<String>) {
        let mut candidate_paths = Vec::new();
        let mut discovered_svc_name = None;

        // If custom path is explicitly provided, verify it strictly (filename, non-reparse, non-temp)
        if let Some(path) = custom_path {
            candidate_paths.push(path.to_path_buf());
            if is_verified_caddy_binary(path) {
                diagnostics.push(format!(
                    "Using user-configured Caddy path: {}",
                    path.display()
                ));
                if let Some((svc_bin, svc_name)) = self.locate_service_binary() {
                    if svc_bin == path {
                        discovered_svc_name = Some(svc_name);
                    }
                }
                return (
                    Some(path.to_path_buf()),
                    false,
                    candidate_paths,
                    discovered_svc_name,
                );
            }
            if path.is_file() {
                diagnostics.push(format!(
                    "Configured custom Caddy path '{}' rejected by binary verification policy (must be regular non-symlink caddy/caddy.exe outside temp directories)",
                    path.display()
                ));
            } else {
                diagnostics.push(format!(
                    "Configured custom Caddy path does not exist or is not a file: {}",
                    path.display()
                ));
            }
            return (None, false, candidate_paths, None);
        }

        // Check system PATH
        let binary_name = if cfg!(windows) { "caddy.exe" } else { "caddy" };
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join(binary_name);
                if !candidate_paths.contains(&candidate) {
                    candidate_paths.push(candidate.clone());
                }
                if is_verified_caddy_binary(&candidate) {
                    return (Some(candidate), true, candidate_paths, None);
                }
            }
        }

        // Check registered background service binary path
        if let Some((service_bin, svc_name)) = self.locate_service_binary() {
            if !candidate_paths.contains(&service_bin) {
                candidate_paths.push(service_bin.clone());
            }
            if is_verified_caddy_binary(&service_bin) {
                diagnostics.push(format!(
                    "Discovered Caddy binary from background service '{svc_name}': {}",
                    service_bin.display()
                ));
                return (Some(service_bin), false, candidate_paths, Some(svc_name));
            }
        }

        // Check standard well-known locations
        let standard_dirs = get_standard_caddy_directories();
        for dir in standard_dirs {
            let candidate = dir.join(binary_name);
            if !candidate_paths.contains(&candidate) {
                candidate_paths.push(candidate.clone());
            }
            if is_verified_caddy_binary(&candidate) {
                return (Some(candidate), false, candidate_paths, None);
            }
        }

        (None, false, candidate_paths, None)
    }

    /// Inspects registered background services to locate the configured Caddy binary path and service name.
    fn locate_service_binary(&self) -> Option<(PathBuf, String)> {
        // 1. Probe known Caddy service names
        for service_name in CADDY_SERVICE_NAMES {
            if let Some(raw_path) = self
                .service_discovery
                .query_service_binary_path(service_name)
            {
                if let Some(resolved) = Self::resolve_caddy_from_service_path(&raw_path) {
                    return Some((resolved, (*service_name).to_string()));
                }
            }
        }

        // 2. Dynamic enumeration via platform port
        let candidates = self
            .service_discovery
            .enumerate_services_matching(&["caddy", "gateway"]);
        for cand in candidates {
            if let Some(raw_path) = cand.binary_path {
                if let Some(resolved) = Self::resolve_caddy_from_service_path(&raw_path) {
                    return Some((resolved, cand.name));
                }
            }
        }

        None
    }

    /// Resolves the actual Caddy executable from a service path, including wrapper inspection (WinSW/NSSM).
    fn resolve_caddy_from_service_path(service_path: &Path) -> Option<PathBuf> {
        // 1. Direct verified caddy.exe or caddy binary
        if is_verified_caddy_binary(service_path) {
            return Some(service_path.to_path_buf());
        }

        // 2. Service wrapper (e.g. LocOpsGateway.exe, winsw.exe) with XML configuration
        if let Some(parent) = service_path.parent() {
            let stem = service_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            let xml_candidates = [
                parent.join(format!("{stem}.xml")),
                parent.join("winsw.xml"),
                parent.join("service.xml"),
            ];

            for xml_path in &xml_candidates {
                if is_non_reparse_regular_file(xml_path) {
                    if let Ok(xml_content) = std::fs::read_to_string(xml_path) {
                        if let Some(start) = xml_content.find("<executable>") {
                            let after = &xml_content[start + "<executable>".len()..];
                            if let Some(end) = after.find("</executable>") {
                                let raw_exe = after[..end].trim();
                                let base_dir_str = parent.to_string_lossy();
                                let resolved = raw_exe
                                    .replace("%BASE%", &base_dir_str)
                                    .replace("%base%", &base_dir_str);
                                let resolved_path = PathBuf::from(resolved);
                                if is_verified_caddy_binary(&resolved_path) {
                                    return Some(resolved_path);
                                }
                            }
                        }
                    }
                }
            }

            // 3. Sibling or child paths relative to the wrapper service directory
            let relative_candidates = [
                parent.join("caddy.exe"),
                parent.join("bin").join("caddy.exe"),
                parent.join("..").join("bin").join("caddy.exe"),
                parent.join("..").join("caddy.exe"),
            ];

            for candidate in &relative_candidates {
                if is_verified_caddy_binary(candidate) {
                    return Some(candidate.clone());
                }
            }
        }

        None
    }

    /// Safely probes the binary version without shell execution, using a bounded timeout.
    fn probe_binary_version(&self, binary_path: &Path) -> Result<String, String> {
        if !is_verified_caddy_binary(binary_path) {
            return Err(format!(
                "refusing to probe unverified binary path: {}",
                binary_path.display()
            ));
        }
        let mut cmd = create_command(binary_path);
        cmd.arg("version");
        let output = run_command_with_timeout(&mut cmd, DEFAULT_CADDY_CLI_TIMEOUT)
            .map_err(|e| format!("failed to execute {}: {e}", binary_path.display()))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "process exited with code {:?}: {stderr}",
                output.status.code()
            ));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_caddy_version_output(&stdout)
    }

    /// Queries background service status for known or discovered Caddy service names.
    fn inspect_service_status(
        &self,
        service_name_hint: Option<&str>,
        discovered_binary: Option<&Path>,
        diagnostics: &mut Vec<String>,
    ) -> (ServiceStatus, Option<String>) {
        // 1. If service name hint is provided, query it first
        if let Some(hint) = service_name_hint {
            if let Ok(st) = self.service_discovery.query_service_status(hint) {
                if st != ServiceStatus::NotFound {
                    diagnostics.push(format!("Background service '{hint}' is {st:?}"));
                    return (st, Some(hint.to_string()));
                }
            }
        }

        // 2. Check known service names
        for service_name in CADDY_SERVICE_NAMES {
            if let Ok(st) = self.service_discovery.query_service_status(service_name) {
                if st != ServiceStatus::NotFound {
                    diagnostics.push(format!("Background service '{service_name}' is {st:?}"));
                    return (st, Some((*service_name).to_string()));
                }
            }
        }

        // 3. Dynamic candidate enumeration
        let candidates = self
            .service_discovery
            .enumerate_services_matching(&["caddy", "gateway"]);
        for cand in candidates {
            if cand.status != ServiceStatus::NotFound {
                if let Some(raw_path) = cand.binary_path {
                    if let Some(resolved) = Self::resolve_caddy_from_service_path(&raw_path) {
                        if discovered_binary.is_none()
                            || discovered_binary == Some(resolved.as_path())
                        {
                            diagnostics.push(format!(
                                "Background service '{}' is {:?}",
                                cand.name, cand.status
                            ));
                            return (cand.status, Some(cand.name));
                        }
                    }
                }
            }
        }

        (ServiceStatus::NotFound, None)
    }

    /// Checks if a standalone caddy process is running.
    fn is_caddy_process_running(&self, _diagnostics: &mut Vec<String>) -> bool {
        self.service_discovery.is_process_running("caddy")
    }

    /// Checks listening TCP ports on local loopback (80, 443, 2019).
    fn check_listening_ports(&self) -> Vec<u16> {
        let mut active = Vec::new();
        let timeout = Duration::from_millis(100);

        for &port in CADDY_DEFAULT_PORTS {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                active.push(port);
            }
        }

        active
    }
}

/// Parses the output of `caddy version` into a clean semantic version string.
///
/// Handles common formats:
/// - `v2.8.4 h1:negQvrpx...` -> `v2.8.4`
/// - `v2.9.0-beta.1 (devel)` -> `v2.9.0-beta.1`
/// - `2.8.4` -> `2.8.4`
pub fn parse_caddy_version_output(stdout: &str) -> Result<String, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("empty version output".to_string());
    }

    let first_line = trimmed.lines().next().unwrap_or(trimmed);
    let first_token = first_line.split_whitespace().next().unwrap_or(first_line);

    if first_token.is_empty() {
        return Err("no version token found in output".to_string());
    }

    Ok(first_token.to_string())
}

/// Returns bundled Caddy binary candidate paths managed by LocOps.
#[must_use]
pub fn bundled_caddy_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let mut candidates = Vec::new();
        if let Ok(pf) = std::env::var("ProgramFiles") {
            let p = PathBuf::from(pf)
                .join("LocOps")
                .join("caddy")
                .join("caddy.exe");
            candidates.push(p);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let p = dir.join("caddy").join("caddy.exe");
                if !candidates.iter().any(|existing| existing == &p) {
                    candidates.push(p);
                }
            }
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let p = PathBuf::from(local_app)
                .join("LocOps")
                .join("caddy")
                .join("caddy.exe");
            if !candidates.iter().any(|existing| existing == &p) {
                candidates.push(p);
            }
        }
        candidates
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

/// Returns `true` when `path` points to a LocOps-bundled or LocOps-managed Caddy binary.
#[must_use]
pub fn is_bundled_caddy_path(path: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let normalized = path.to_string_lossy().replace('/', "\\").to_lowercase();
        if normalized.ends_with("\\locops\\caddy\\caddy.exe") {
            return true;
        }
        bundled_caddy_candidates().into_iter().any(|candidate| {
            candidate
                .to_string_lossy()
                .replace('/', "\\")
                .eq_ignore_ascii_case(&normalized)
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        false
    }
}

/// Returns platform-specific standard installation candidate directories.
fn get_standard_caddy_directories() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    #[cfg(target_os = "windows")]
    {
        for bundled_exe in bundled_caddy_candidates() {
            if let Some(parent) = bundled_exe.parent() {
                dirs.push(parent.to_path_buf());
            }
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            dirs.push(PathBuf::from(pf).join("Caddy"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            dirs.push(PathBuf::from(pf86).join("Caddy"));
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            dirs.push(PathBuf::from(&local_app).join("locops").join("bin"));
            dirs.push(PathBuf::from(&local_app).join("Programs").join("caddy"));
        }
        if let Ok(app_data) = std::env::var("APPDATA") {
            dirs.push(PathBuf::from(app_data).join("caddy"));
        }
    }

    #[cfg(target_os = "linux")]
    {
        dirs.push(PathBuf::from("/usr/local/bin"));
        dirs.push(PathBuf::from("/usr/bin"));
        dirs.push(PathBuf::from("/bin"));
        dirs.push(PathBuf::from("/opt/caddy/bin"));
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join(".local").join("bin"));
        }
    }

    dirs
}

fn is_caddy_executable_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    #[cfg(target_os = "windows")]
    {
        name.eq_ignore_ascii_case("caddy.exe") || name.eq_ignore_ascii_case("caddy")
    }
    #[cfg(not(target_os = "windows"))]
    {
        name == "caddy"
    }
}

fn is_non_reparse_regular_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return false;
        }
    }
    true
}

fn is_in_temp_directory(path: &Path) -> bool {
    let temp = std::env::temp_dir();
    if path.starts_with(&temp) {
        return true;
    }
    if let (Ok(canon_path), Ok(canon_temp)) = (path.canonicalize(), temp.canonicalize()) {
        if canon_path.starts_with(&canon_temp) {
            return true;
        }
    }
    let norm = path
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    norm.contains("/appdata/local/temp/")
        || norm.contains("/windows/temp/")
        || norm.starts_with("/tmp/")
        || norm.starts_with("/var/tmp/")
}

fn is_verified_caddy_binary(path: &Path) -> bool {
    is_caddy_executable_name(path)
        && is_non_reparse_regular_file(path)
        && !is_in_temp_directory(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caddy::admin_client::MockCaddyAdminClient;

    #[test]
    fn test_parse_caddy_version_output() {
        let v1 =
            parse_caddy_version_output("v2.8.4 h1:negQvrpxG81308ohPP5hNlYpxspmRtz49i88zkg8aGg=\n")
                .unwrap();
        assert_eq!(v1, "v2.8.4");

        let v2 = parse_caddy_version_output("v2.9.0-beta.1 (devel)\n").unwrap();
        assert_eq!(v2, "v2.9.0-beta.1");

        let v3 = parse_caddy_version_output("2.7.6\n").unwrap();
        assert_eq!(v3, "2.7.6");

        let err = parse_caddy_version_output("   \n").unwrap_err();
        assert_eq!(err, "empty version output");
    }

    #[test]
    fn test_discovery_with_mock_client_uninstalled() {
        let service = CaddyDiscoveryService::new();
        let mock_admin = MockCaddyAdminClient::unreachable("connection refused");

        // Non-existent custom path to simulate uninstalled state
        let fake_path = PathBuf::from("Z:\\non_existent_fake_caddy_binary.exe");
        let result = service.discover_with_client(Some(&fake_path), None, &mock_admin);

        // Result should not crash and indicate uninstalled status
        assert!(!result.is_installed);
        assert!(result.candidate_paths.contains(&fake_path));
        assert!(matches!(
            result.admin_api_status,
            AdminApiStatus::Unreachable { .. }
        ));
        assert!(!result.diagnostics.is_empty());
    }

    #[test]
    fn test_discovery_with_mock_client_reachable_api() {
        let service = CaddyDiscoveryService::new();
        let mock_admin = MockCaddyAdminClient::reachable(Some("{\"apps\":{}}"));

        let fake_path = PathBuf::from("Z:\\non_existent_fake_caddy_binary.exe");
        let result = service.discover_with_client(Some(&fake_path), None, &mock_admin);

        assert!(matches!(
            result.admin_api_status,
            AdminApiStatus::Reachable { .. }
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_is_bundled_caddy_path_distinguishes_managed_vs_external_paths() {
        assert!(is_bundled_caddy_path(Path::new(
            r"C:\Program Files\LocOps\caddy\caddy.exe"
        )));
        assert!(is_bundled_caddy_path(Path::new(
            r"C:\Users\Alice\AppData\Local\LocOps\caddy\caddy.exe"
        )));
        assert!(!is_bundled_caddy_path(Path::new(
            r"C:\Program Files\Caddy\caddy.exe"
        )));
        assert!(!is_bundled_caddy_path(Path::new(r"D:\tools\caddy.exe")));
    }

    #[test]
    fn test_resolve_caddy_rejects_arbitrary_executables_and_temp_binaries() {
        let dir = tempfile::tempdir().unwrap();

        // Arbitrary executable name must never be accepted directly or via WinSW XML
        let evil_exe = dir.path().join("evil.exe");
        std::fs::write(&evil_exe, b"MZ").unwrap();
        assert!(CaddyDiscoveryService::resolve_caddy_from_service_path(&evil_exe).is_none());

        let svc_wrapper = dir.path().join("LocOpsGateway.exe");
        std::fs::write(&svc_wrapper, b"MZ").unwrap();
        let wrapper_xml = dir.path().join("LocOpsGateway.xml");
        std::fs::write(
            &wrapper_xml,
            format!(
                "<service><executable>{}</executable></service>",
                evil_exe.display()
            ),
        )
        .unwrap();
        assert!(CaddyDiscoveryService::resolve_caddy_from_service_path(&svc_wrapper).is_none());

        // Even a file named caddy.exe inside temp_dir must be rejected
        let temp_caddy = dir.path().join("caddy.exe");
        std::fs::write(&temp_caddy, b"MZ").unwrap();
        assert!(!is_verified_caddy_binary(&temp_caddy));
        assert!(CaddyDiscoveryService::resolve_caddy_from_service_path(&temp_caddy).is_none());

        let service = CaddyDiscoveryService::new();
        let mock_admin = MockCaddyAdminClient::unreachable("none");
        let res = service.discover_with_client(Some(&temp_caddy), None, &mock_admin);
        assert!(res.binary_path.is_none());
    }
}
