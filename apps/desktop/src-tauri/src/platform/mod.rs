//! Platform IPC command handlers and state management.

use locops_core::domain::{AppError, PlatformCapabilities, PortStatus, ServiceStatus};
use locops_core::ports::{
    PlatformInfoPort, PortInspectorPort, ProcessInspectorPort, ServiceManagerPort,
};
#[cfg(not(test))]
use locops_platform::NativePlatformAdapter;

/// Pure handler for querying platform runtime capabilities.
#[must_use]
pub fn handle_get_capabilities<P: PlatformInfoPort>(adapter: &P) -> PlatformCapabilities {
    adapter.get_capabilities()
}

/// Pure handler for checking port availability.
pub fn handle_check_port<P: PortInspectorPort>(
    adapter: &P,
    port: u16,
) -> Result<PortStatus, AppError> {
    adapter.check_tcp_port(port)
}

/// Pure handler for querying background service status.
pub fn handle_query_service<P: ServiceManagerPort>(
    adapter: &P,
    service_name: &str,
) -> Result<ServiceStatus, AppError> {
    adapter.query_service_status(service_name)
}

/// Pure handler for finding an executable binary in PATH.
#[must_use]
pub fn handle_find_executable<P: ProcessInspectorPort>(
    adapter: &P,
    binary_name: &str,
) -> Option<String> {
    adapter
        .find_executable_in_path(binary_name)
        .map(|p| p.to_string_lossy().to_string())
}

/// Pure handler for checking whether a named process is currently running.
#[must_use]
pub fn handle_is_process_running<P: ProcessInspectorPort>(adapter: &P, process_name: &str) -> bool {
    adapter.is_process_running(process_name)
}

/// Validates that a URL is safe to open in an external browser.
/// Strictly enforces http:// or https:// scheme and basic URI character hygiene.
pub fn validate_external_url(url: &str) -> Result<(), AppError> {
    locops_platform::validate_external_url(url)
}

/// Opens an external URL in the default operating system browser.
pub fn handle_open_external_url(url: &str) -> Result<(), AppError> {
    locops_platform::open_external_url_native(url)
}

// --- Tauri IPC Commands ---

#[cfg(not(test))]
#[tauri::command]
pub fn platform_get_capabilities(
    adapter: tauri::State<NativePlatformAdapter>,
) -> Result<PlatformCapabilities, AppError> {
    Ok(handle_get_capabilities(&*adapter))
}

#[cfg(not(test))]
#[tauri::command]
pub fn platform_check_port(
    port: u16,
    adapter: tauri::State<NativePlatformAdapter>,
) -> Result<PortStatus, AppError> {
    handle_check_port(&*adapter, port)
}

#[cfg(not(test))]
#[tauri::command]
pub fn platform_query_service(
    service_name: String,
    adapter: tauri::State<NativePlatformAdapter>,
) -> Result<ServiceStatus, AppError> {
    handle_query_service(&*adapter, &service_name)
}

#[cfg(not(test))]
#[tauri::command]
pub fn platform_find_executable(
    binary_name: String,
    adapter: tauri::State<NativePlatformAdapter>,
) -> Result<Option<String>, AppError> {
    Ok(handle_find_executable(&*adapter, &binary_name))
}

#[cfg(not(test))]
#[tauri::command]
pub fn platform_is_process_running(
    process_name: String,
    adapter: tauri::State<NativePlatformAdapter>,
) -> Result<bool, AppError> {
    Ok(handle_is_process_running(&*adapter, &process_name))
}

#[cfg(not(test))]
#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), AppError> {
    handle_open_external_url(&url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use locops_core::application::InMemoryPlatformAdapter;
    use locops_core::domain::PlatformKind;
    use std::path::PathBuf;

    #[test]
    fn test_platform_handlers_with_mock() {
        let mock = InMemoryPlatformAdapter::new();

        // Capabilities
        let caps = handle_get_capabilities(&mock);
        assert_eq!(caps.platform, PlatformKind::Windows);

        // Port check
        mock.set_port_status(8080, PortStatus::Available);
        let status = handle_check_port(&mock, 8080).expect("check port");
        assert_eq!(status, PortStatus::Available);

        // Service query
        mock.set_service_status("caddy", ServiceStatus::Running);
        let svc = handle_query_service(&mock, "caddy").expect("query service");
        assert_eq!(svc, ServiceStatus::Running);

        // Executable lookup
        mock.register_executable("caddy", PathBuf::from("C:\\bin\\caddy.exe"));
        let exe = handle_find_executable(&mock, "caddy");
        assert_eq!(exe, Some("C:\\bin\\caddy.exe".to_string()));

        // Process running
        mock.set_process_running("caddy", true);
        assert!(handle_is_process_running(&mock, "caddy"));
    }

    #[test]
    fn test_validate_external_url() {
        assert!(validate_external_url("http://localhost").is_ok());
        assert!(validate_external_url("http://localhost:3000").is_ok());
        assert!(validate_external_url("https://example.com/test?a=1").is_ok());
        assert!(validate_external_url("http://api.locops.local").is_ok());

        assert!(validate_external_url("ftp://example.com").is_err());
        assert!(validate_external_url("file:///C:/Windows/System32").is_err());
        assert!(validate_external_url("javascript:alert(1)").is_err());
        assert!(validate_external_url("http://example.com\nmalicious").is_err());
        assert!(validate_external_url("http://example.com\" && calc").is_err());
        assert!(validate_external_url("https://").is_err());
        assert!(validate_external_url("http://example.com\\path").is_err());
        assert!(validate_external_url("http://example.com/a b").is_err());
        assert!(validate_external_url("http://example.com/%00").is_err());
        assert!(validate_external_url("http://user:pass@example.com").is_err());
        assert!(validate_external_url("http://@").is_err());
        assert!(validate_external_url("https://:8080").is_err());
        assert!(
            validate_external_url(&format!("https://example.com/{}", "a".repeat(2040))).is_err()
        );
        assert!(validate_external_url("").is_err());
    }
}
