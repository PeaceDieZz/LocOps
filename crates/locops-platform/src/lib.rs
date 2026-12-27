//! LocOps Platform integration, operating system capability detection, port inspection,
//! background service queries, and privileged helper protocol.

pub mod backend_probe;
pub mod ca_trust;
pub mod dns;
pub mod firewall_parsers;
pub mod fs_atomic;
pub mod helper;
pub mod network_probe;
pub mod port_inspector;
pub mod process_exec;
pub mod x509_parser_adapter;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

pub use backend_probe::{probe_upstream_target, DEFAULT_BACKEND_PROBE_TIMEOUT_MS};
pub use ca_trust::NativeCaTrustAdapter;
pub use dns::{default_hosts_path, ManagedHostsManager, NativeDnsResolver, NativeHostsFileReader};
pub use network_probe::{
    is_loopback_tcp_listening, probe_loopback_tls_leaf_der, NativeNetworkProbeAdapter,
};
pub use port_inspector::NativePortInspector;
pub use x509_parser_adapter::{parse_der_certificate, parse_pem_certificate, validate_key_pem};

/// Detects the current operating system user locale as a clean BCP 47-like tag (e.g. `"ru-RU"`),
/// returning `None` when unavailable or unparseable (`C`/`POSIX`).
#[must_use]
pub fn detect_os_locale() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;

        // Win32 LOCALE_NAME_MAX_LENGTH is 85 UTF-16 units including NUL.
        let mut buf = [0u16; 85];
        // SAFETY: `buf` is a stack-allocated writable buffer of `buf.len()` UTF-16 code units.
        let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
        if len > 1 {
            let tag = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
            let trimmed = tag.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        None
    }

    #[cfg(not(target_os = "windows"))]
    {
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(raw) = std::env::var(key) {
                let base = raw
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .split('@')
                    .next()
                    .unwrap_or("")
                    .trim();
                if base.is_empty()
                    || base.eq_ignore_ascii_case("C")
                    || base.eq_ignore_ascii_case("POSIX")
                {
                    continue;
                }
                return Some(base.replace('_', "-"));
            }
        }
        None
    }
}

/// Validates that a URL is safe to open externally (strictly `http://` or `https://`,
/// no control/whitespace/shell-metacharacters, no userinfo authority, valid non-empty host).
pub fn validate_external_url(url: &str) -> Result<(), locops_core::domain::AppError> {
    let trimmed = url.trim();
    if trimmed != url {
        return Err(locops_core::domain::AppError::validation(
            "External URL cannot contain leading or trailing whitespace",
        ));
    }
    if trimmed.len() > 2048 {
        return Err(locops_core::domain::AppError::validation(
            "External URL exceeds maximum length of 2048 characters",
        ));
    }

    let rest = if let Some(after) = trimmed.strip_prefix("https://") {
        after
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        after
    } else {
        return Err(locops_core::domain::AppError::validation(
            "Only HTTP and HTTPS URLs are permitted for external opening",
        ));
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(locops_core::domain::AppError::validation(
            "External URL must include a valid host without embedded credentials",
        ));
    }

    // Extract host (IPv6 bracketed `[::1]:port` or host[:port]) and ensure non-empty host
    let host_only = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_open.split_once(']') else {
            return Err(locops_core::domain::AppError::validation(
                "Malformed IPv6 host in URL",
            ));
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return Err(locops_core::domain::AppError::validation(
                "Malformed port separator after IPv6 host",
            ));
        }
        ipv6_host
    } else {
        authority.split(':').next().unwrap_or("")
    };

    if host_only.is_empty() || !host_only.chars().any(|c| c.is_ascii_alphanumeric()) {
        return Err(locops_core::domain::AppError::validation(
            "External URL must include a valid non-empty hostname",
        ));
    }

    const FORBIDDEN_URL_CHARS: &[char] = &['\\', '"', '\'', '`', '<', '>', '{', '}', '|', '^', ';'];
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || FORBIDDEN_URL_CHARS.contains(&c))
        || trimmed.to_ascii_lowercase().contains("%00")
    {
        return Err(locops_core::domain::AppError::validation(
            "URL contains invalid characters",
        ));
    }

    Ok(())
}

/// Opens a validated `http://` or `https://` URL in the user's default browser using
/// native OS APIs without shell wrappers.
pub fn open_external_url_native(url: &str) -> Result<(), locops_core::domain::AppError> {
    validate_external_url(url)?;

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb_w: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
        let url_w: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: `verb_w` and `url_w` are valid NUL-terminated UTF-16 strings kept alive
        // for the synchronous `ShellExecuteW` invocation with null HWND/params/dir pointers.
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb_w.as_ptr(),
                url_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if (result as isize) <= 32 {
            return Err(locops_core::domain::AppError::platform(format!(
                "ShellExecuteW failed to open URL (code {})",
                result as isize
            )));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .args(["--", url])
            .spawn()
            .map_err(|e| {
                locops_core::domain::AppError::platform(format!(
                    "Failed to open URL in browser: {e}"
                ))
            })?;
        Ok(())
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = url;
        Err(locops_core::domain::AppError::platform(
            "Unsupported platform for opening browser",
        ))
    }
}

#[cfg(target_os = "windows")]
pub use windows::{
    firewall::WindowsFirewallAdapter as NativeFirewallDiscovery,
    firewall_manager::WindowsFirewallManager as NativeFirewallManager,
    WindowsPlatformAdapter as NativePlatformAdapter,
    WindowsPrivilegedHelperAdapter as NativePrivilegedHelperAdapter,
};

#[cfg(target_os = "linux")]
pub use linux::{
    firewall::LinuxFirewallAdapter as NativeFirewallDiscovery,
    firewall_manager::LinuxFirewallManager as NativeFirewallManager,
    LinuxPlatformAdapter as NativePlatformAdapter,
    LinuxPrivilegedHelperAdapter as NativePrivilegedHelperAdapter,
};

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod fallback {
    use std::path::PathBuf;

    use locops_core::domain::{
        AppError, DiscoveredSystemService, PlatformCapabilities, PlatformKind, PortStatus,
        ServiceStatus,
    };
    use locops_core::ports::{
        PlatformInfoPort, PortInspectorPort, ProcessInspectorPort, ServiceManagerPort,
        SystemServiceDiscoveryPort,
    };

    use crate::port_inspector::NativePortInspector;

    #[derive(Debug, Clone, Default)]
    pub struct FallbackPlatformAdapter {
        port_inspector: NativePortInspector,
    }

    impl FallbackPlatformAdapter {
        #[must_use]
        pub fn new() -> Self {
            Self {
                port_inspector: NativePortInspector::new(),
            }
        }
    }

    impl PlatformInfoPort for FallbackPlatformAdapter {
        fn current_platform(&self) -> PlatformKind {
            PlatformKind::Unsupported
        }

        fn get_capabilities(&self) -> PlatformCapabilities {
            PlatformCapabilities {
                platform: PlatformKind::Unsupported,
                os_version: "unknown".to_string(),
                os_arch: std::env::consts::ARCH.to_string(),
                has_privileged_helper: false,
                supports_system_services: false,
                supports_firewall_management: false,
                firewall_backend: None,
                supports_credential_vault: false,
            }
        }
    }

    impl PortInspectorPort for FallbackPlatformAdapter {
        fn check_tcp_port(&self, port: u16) -> Result<PortStatus, AppError> {
            self.port_inspector.check_tcp_port(port)
        }
    }

    impl ProcessInspectorPort for FallbackPlatformAdapter {
        fn find_executable_in_path(&self, _binary_name: &str) -> Option<PathBuf> {
            None
        }

        fn is_process_running(&self, _process_name: &str) -> bool {
            false
        }
    }

    impl ServiceManagerPort for FallbackPlatformAdapter {
        fn query_service_status(&self, _service_name: &str) -> Result<ServiceStatus, AppError> {
            Ok(ServiceStatus::NotFound)
        }
    }

    impl SystemServiceDiscoveryPort for FallbackPlatformAdapter {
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

    #[derive(Debug, Clone, Default)]
    pub struct FallbackPrivilegedHelperAdapter;

    impl FallbackPrivilegedHelperAdapter {
        #[must_use]
        pub fn new() -> Self {
            Self
        }

        #[must_use]
        pub fn with_session_token(self, _token: impl Into<String>) -> Self {
            self
        }

        #[must_use]
        pub fn session_token(&self) -> Option<&str> {
            None
        }
    }

    impl locops_core::ports::PrivilegedHelperPort for FallbackPrivilegedHelperAdapter {
        fn execute(
            &self,
            request: &locops_core::domain::helper::PrivilegedRequest,
        ) -> Result<locops_core::domain::helper::PrivilegedResponse, AppError> {
            Ok(locops_core::domain::helper::PrivilegedResponse::failure(
                request.id,
                locops_core::domain::helper::HelperError::new(
                    locops_core::domain::helper::HelperErrorCode::ExecutionFailed,
                    "Privileged operations are not supported on this platform",
                ),
            ))
        }

        fn check_health(&self) -> Result<locops_core::ports::HelperHealth, AppError> {
            Ok(locops_core::ports::HelperHealth {
                protocol_version: locops_core::domain::helper::HELPER_PROTOCOL_VERSION,
                is_elevated: false,
                platform: PlatformKind::Unsupported,
            })
        }
    }

    #[derive(Debug, Clone, Default)]
    pub struct FallbackFirewallDiscovery;

    impl locops_core::ports::FirewallDiscoveryPort for FallbackFirewallDiscovery {
        fn list_rules(&self) -> Result<Vec<locops_core::domain::firewall::FirewallRule>, AppError> {
            Ok(Vec::new())
        }
    }

    #[derive(Debug, Clone, Default)]
    pub struct FallbackFirewallManager;

    impl locops_core::ports::FirewallManagerPort for FallbackFirewallManager {
        fn query_scoped_rule(
            &self,
            _rule_id: &str,
        ) -> Result<Option<locops_core::domain::firewall::ScopedFirewallRule>, AppError> {
            Ok(None)
        }

        fn apply_scoped_rule(
            &self,
            _rule: &locops_core::domain::firewall::ScopedFirewallRule,
        ) -> Result<locops_core::domain::firewall::FirewallTransitionRecord, AppError> {
            Err(AppError::platform(
                "Firewall is not supported on this platform",
            ))
        }

        fn remove_scoped_rule(
            &self,
            _rule_id: &str,
        ) -> Result<locops_core::domain::firewall::FirewallTransitionRecord, AppError> {
            Err(AppError::platform(
                "Firewall is not supported on this platform",
            ))
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
pub use fallback::{
    FallbackFirewallDiscovery as NativeFirewallDiscovery,
    FallbackFirewallManager as NativeFirewallManager,
    FallbackPlatformAdapter as NativePlatformAdapter,
    FallbackPrivilegedHelperAdapter as NativePrivilegedHelperAdapter,
};
