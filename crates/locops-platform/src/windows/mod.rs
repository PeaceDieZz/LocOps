//! Windows platform adapter for capability detection, process lookup, and SCM queries.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;

use locops_core::domain::{
    AppError, DiscoveredSystemService, PlatformCapabilities, PlatformKind, PortStatus,
    ServiceStatus,
};
use locops_core::ports::{
    PlatformInfoPort, PortInspectorPort, ProcessInspectorPort, ServiceManagerPort,
    SystemServiceDiscoveryPort,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    QueryServiceStatusEx, ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATE_ALL, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_WIN32,
};

use crate::port_inspector::NativePortInspector;

pub mod firewall;
pub mod firewall_manager;
pub mod helper_adapter;
pub mod notifications;
pub mod secret_delivery;
pub mod security;
pub mod service_manager;
pub mod session_broker;

pub use firewall::WindowsFirewallAdapter;
pub use firewall_manager::WindowsFirewallManager;
pub use helper_adapter::{is_current_process_elevated, WindowsPrivilegedHelperAdapter};
pub use secret_delivery::WindowsServiceSecretManager;
pub use service_manager::{
    bundled_caddy_candidate_dirs, download_and_stage_bundled_caddy, managed_caddy_system_dir,
    WindowsServiceManager, BUNDLED_CADDY_VERSION, BUNDLED_CADDY_WINDOWS_AMD64_SHA256,
    BUNDLED_CADDY_WINDOWS_AMD64_URL, BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA256,
    BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA512, CADDY_BOOTSTRAP_JSON, MANAGED_CADDY_DISPLAY_NAME,
    MANAGED_CADDY_SERVICE_NAME,
};
pub use session_broker::{shutdown_elevated_session_broker, ElevatedSessionBroker};

/// Windows platform adapter.
#[derive(Debug, Clone, Default)]
pub struct WindowsPlatformAdapter {
    port_inspector: NativePortInspector,
}

impl WindowsPlatformAdapter {
    /// Creates a new Windows platform adapter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            port_inspector: NativePortInspector::new(),
        }
    }
}

pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Applies native Windows 11 rounded window corners (`DWMWCP_ROUND`) via DWM without requiring
/// transparent window surfaces. Safely ignored on Windows 10 or unsupported DWM environments.
pub fn apply_windows_rounded_corners(hwnd: isize) {
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    };

    if hwnd == 0 {
        return;
    }

    let preference = DWMWCP_ROUND;
    // SAFETY: `hwnd` is a valid Win32 window handle provided by Tauri's `HWND`, and `preference`
    // is a stack-allocated 4-byte `DWM_WINDOW_CORNER_PREFERENCE` matching `size_of::<i32>()`.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd as HWND,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&raw const preference).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

impl PlatformInfoPort for WindowsPlatformAdapter {
    fn current_platform(&self) -> PlatformKind {
        PlatformKind::Windows
    }

    fn get_capabilities(&self) -> PlatformCapabilities {
        let os_version = std::env::var("OS").unwrap_or_else(|_| "Windows".to_string());

        let has_privileged_helper = crate::helper::resolve_colocated_helper_binary().is_ok();

        PlatformCapabilities {
            platform: PlatformKind::Windows,
            os_version,
            os_arch: std::env::consts::ARCH.to_string(),
            has_privileged_helper,
            supports_system_services: true,
            supports_firewall_management: true,
            firewall_backend: Some("windows_firewall_com".to_string()),
            supports_credential_vault: true,
        }
    }
}

impl PortInspectorPort for WindowsPlatformAdapter {
    fn check_tcp_port(&self, port: u16) -> Result<PortStatus, AppError> {
        self.port_inspector.check_tcp_port(port)
    }
}

impl ProcessInspectorPort for WindowsPlatformAdapter {
    fn find_executable_in_path(&self, binary_name: &str) -> Option<PathBuf> {
        let name_with_ext = if binary_name.ends_with(".exe") {
            binary_name.to_string()
        } else {
            format!("{binary_name}.exe")
        };

        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join(&name_with_ext);
                if candidate.is_file() {
                    return Some(candidate);
                }
                let plain_candidate = dir.join(binary_name);
                if plain_candidate.is_file() {
                    return Some(plain_candidate);
                }
            }
        }

        // Standard well-known Windows locations
        if let Ok(prog_files) = std::env::var("ProgramFiles") {
            let candidate = PathBuf::from(prog_files).join("Caddy").join(&name_with_ext);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let candidate = PathBuf::from(local_app)
                .join("locops")
                .join("bin")
                .join(&name_with_ext);
            if candidate.is_file() {
                return Some(candidate);
            }
        }

        None
    }

    fn is_process_running(&self, process_name: &str) -> bool {
        let search_target = if process_name.ends_with(".exe") {
            process_name.to_lowercase()
        } else {
            format!("{}.exe", process_name.to_lowercase())
        };

        // SAFETY: Snapshot handle is inspected, validated against INVALID_HANDLE_VALUE,
        // and safely closed via CloseHandle.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return false;
            }

            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);

                    if exe_name.to_lowercase() == search_target {
                        CloseHandle(snapshot);
                        return true;
                    }

                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }

            CloseHandle(snapshot);
            false
        }
    }
}

impl ServiceManagerPort for WindowsPlatformAdapter {
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatus, AppError> {
        // Validate service name: alphanumeric, hyphen, underscore, dot only
        if !service_name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return Err(AppError::validation("Invalid service name format"));
        }

        let service_name_w = to_wide_null(service_name);

        // SAFETY: SCM and service handles are acquired with least privileges,
        // checked for null/errors, and systematically closed via CloseServiceHandle.
        unsafe {
            // Open SCM with read-only / connect rights
            let scm = OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            );

            if scm.is_null() {
                let err = GetLastError();
                if err == ERROR_ACCESS_DENIED {
                    return Ok(ServiceStatus::PermissionDenied);
                }
                return Err(AppError::platform(format!(
                    "Failed to open Windows Service Control Manager: error {err}"
                )));
            }

            // Open Service with status query right
            let service = OpenServiceW(scm, service_name_w.as_ptr(), SERVICE_QUERY_STATUS);
            if service.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);

                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(ServiceStatus::NotFound);
                }
                if err == ERROR_ACCESS_DENIED {
                    return Ok(ServiceStatus::PermissionDenied);
                }
                return Err(AppError::platform(format!(
                    "Failed to open service '{service_name}': error {err}"
                )));
            }

            // Query service process status
            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut bytes_needed = 0;
            let ok = QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                &mut ssp as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            );

            CloseServiceHandle(service);
            CloseServiceHandle(scm);

            if ok == 0 {
                let err = GetLastError();
                return Err(AppError::platform(format!(
                    "QueryServiceStatusEx failed for '{service_name}': error {err}"
                )));
            }

            match ssp.dwCurrentState {
                SERVICE_RUNNING => Ok(ServiceStatus::Running),
                SERVICE_STOPPED => Ok(ServiceStatus::Stopped),
                SERVICE_START_PENDING | SERVICE_STOP_PENDING => Ok(ServiceStatus::Unknown),
                _ => Ok(ServiceStatus::Unknown),
            }
        }
    }
}

/// Converts a NUL-terminated UTF-16 C pointer to a Rust `String`.
///
/// # Safety
/// `ptr` must either be null or point to a valid NUL-terminated UTF-16 string within an
/// allocation managed by the caller for the duration of this call.
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: Caller guarantees `ptr` is valid and NUL-terminated.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `ptr` points to `len` initialized `u16` code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

fn extract_path_from_command_line(val: &str) -> Option<PathBuf> {
    let trimmed = val.trim();
    let extracted = if let Some(stripped) = trimmed.strip_prefix('"') {
        if let Some(end_quote) = stripped.find('"') {
            &stripped[..end_quote]
        } else {
            stripped
        }
    } else {
        trimmed.split_whitespace().next().unwrap_or(trimmed)
    };
    if extracted.is_empty() {
        None
    } else {
        Some(PathBuf::from(extracted))
    }
}

/// Queries the binary executable path for an open SCM handle and service name.
///
/// # Safety
/// `scm` must be a valid non-null `SC_HANDLE` opened with `SC_MANAGER_CONNECT`.
unsafe fn query_win32_service_binary_path(scm: SC_HANDLE, service_name: &str) -> Option<PathBuf> {
    let name_w = to_wide_null(service_name);
    // SAFETY: `scm` is valid per caller precondition and `name_w` is NUL-terminated UTF-16.
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_CONFIG) };
    if svc.is_null() {
        return None;
    }

    let mut bytes_needed = 0u32;
    // SAFETY: First probe call passes null buffer to obtain required byte size.
    unsafe {
        QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut bytes_needed);
    }
    if bytes_needed == 0 {
        // SAFETY: `svc` is a valid handle returned by `OpenServiceW`.
        unsafe { CloseServiceHandle(svc) };
        return None;
    }

    // Allocate 8-byte aligned storage so casting to `*mut QUERY_SERVICE_CONFIGW` obeys alignment.
    let word_count = (bytes_needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut aligned_buf = vec![0u64; word_count];
    let buf_byte_len = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;

    // SAFETY: `aligned_buf` provides at least `bytes_needed` bytes with 8-byte alignment.
    let ok = unsafe {
        QueryServiceConfigW(
            svc,
            aligned_buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
            buf_byte_len,
            &mut bytes_needed,
        )
    };

    let result = if ok != 0 {
        // SAFETY: `QueryServiceConfigW` succeeded and initialized `QUERY_SERVICE_CONFIGW` at buffer start.
        let config = unsafe { &*aligned_buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
        if !config.lpBinaryPathName.is_null() {
            // SAFETY: `lpBinaryPathName` points inside `aligned_buf` to a NUL-terminated UTF-16 string.
            let s = unsafe { wide_ptr_to_string(config.lpBinaryPathName) };
            extract_path_from_command_line(&s)
        } else {
            None
        }
    } else {
        None
    };

    // SAFETY: `svc` is a valid service handle owned by this scope.
    unsafe { CloseServiceHandle(svc) };
    result
}

impl SystemServiceDiscoveryPort for WindowsPlatformAdapter {
    fn query_service_status(&self, service_name: &str) -> Result<ServiceStatus, AppError> {
        ServiceManagerPort::query_service_status(self, service_name)
    }

    fn query_service_binary_path(&self, service_name: &str) -> Option<PathBuf> {
        if service_name.is_empty()
            || !service_name
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
        {
            return None;
        }
        // SAFETY: `OpenSCManagerW` opens read-only connect handle; checked for null and closed cleanly.
        unsafe {
            let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return None;
            }
            let result = query_win32_service_binary_path(scm, service_name);
            CloseServiceHandle(scm);
            result
        }
    }

    fn enumerate_services_matching(&self, keywords: &[&str]) -> Vec<DiscoveredSystemService> {
        let mut results = Vec::new();
        let lower_kw: Vec<String> = keywords.iter().map(|k| k.to_ascii_lowercase()).collect();

        // SAFETY: SCM handle is opened with read-only enumeration rights, buffer is 8-byte aligned,
        // and all handles are closed before returning.
        unsafe {
            let scm = OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
            );
            if scm.is_null() {
                return results;
            }

            let mut bytes_needed = 0u32;
            let mut services_returned = 0u32;
            let mut resume_handle = 0u32;

            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                std::ptr::null_mut(),
                0,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                std::ptr::null(),
            );

            if bytes_needed > 0 {
                // Use 8-byte aligned storage for `ENUM_SERVICE_STATUS_PROCESSW` array.
                let word_count = (bytes_needed as usize).div_ceil(std::mem::size_of::<u64>());
                let mut aligned_buf = vec![0u64; word_count];
                let buf_byte_len = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;
                resume_handle = 0;

                let ok = EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    aligned_buf.as_mut_ptr().cast::<u8>(),
                    buf_byte_len,
                    &mut bytes_needed,
                    &mut services_returned,
                    &mut resume_handle,
                    std::ptr::null(),
                );

                if ok != 0 && services_returned > 0 {
                    let entries = std::slice::from_raw_parts(
                        aligned_buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                        services_returned as usize,
                    );
                    for entry in entries {
                        let name = wide_ptr_to_string(entry.lpServiceName);
                        let display_name = wide_ptr_to_string(entry.lpDisplayName);
                        let name_lower = name.to_ascii_lowercase();
                        let display_lower = display_name.to_ascii_lowercase();
                        if lower_kw
                            .iter()
                            .any(|k| name_lower.contains(k) || display_lower.contains(k))
                        {
                            let status = match entry.ServiceStatusProcess.dwCurrentState {
                                SERVICE_RUNNING => ServiceStatus::Running,
                                SERVICE_STOPPED => ServiceStatus::Stopped,
                                _ => ServiceStatus::Unknown,
                            };
                            let binary_path = query_win32_service_binary_path(scm, &name);
                            results.push(DiscoveredSystemService {
                                name,
                                display_name,
                                binary_path,
                                status,
                            });
                        }
                    }
                }
            }

            CloseServiceHandle(scm);
        }

        results
    }

    fn is_process_running(&self, process_name: &str) -> bool {
        ProcessInspectorPort::is_process_running(self, process_name)
    }
}
