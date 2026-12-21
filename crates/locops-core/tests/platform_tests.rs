use std::path::PathBuf;

use locops_core::application::InMemoryPlatformAdapter;
use locops_core::domain::{
    PlatformCapabilities, PlatformKind, PortStatus, ProcessInfo, ServiceStatus,
};
use locops_core::ports::{
    PlatformInfoPort, PortInspectorPort, ProcessInspectorPort, ServiceManagerPort,
};

#[test]
fn test_platform_kind_serde_and_display() {
    assert_eq!(PlatformKind::Windows.to_string(), "windows");
    assert_eq!(PlatformKind::Linux.to_string(), "linux");
    assert_eq!(PlatformKind::Unsupported.to_string(), "unsupported");

    let json = serde_json::to_string(&PlatformKind::Windows).expect("serialize");
    assert_eq!(json, "\"windows\"");

    let deserialized: PlatformKind = serde_json::from_str("\"linux\"").expect("deserialize");
    assert_eq!(deserialized, PlatformKind::Linux);
}

#[test]
fn test_platform_capabilities_serde_roundtrip() {
    let caps = PlatformCapabilities {
        platform: PlatformKind::Windows,
        os_version: "Windows 11 Pro 23H2".to_string(),
        os_arch: "x86_64".to_string(),
        has_privileged_helper: true,
        supports_system_services: true,
        supports_firewall_management: true,
        firewall_backend: Some("netsh".to_string()),
        supports_credential_vault: true,
    };

    let json = serde_json::to_string(&caps).expect("serialize");
    let deserialized: PlatformCapabilities = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(caps, deserialized);
}

#[test]
fn test_port_status_variants_and_helpers() {
    let avail = PortStatus::Available;
    assert!(avail.is_available());
    assert!(!avail.is_bound());

    let bound = PortStatus::Bound {
        scope: "127.0.0.1".to_string(),
    };
    assert!(!bound.is_available());
    assert!(bound.is_bound());

    let perm = PortStatus::PermissionDenied;
    assert!(!perm.is_available());
    assert!(!perm.is_bound());

    let conflict = PortStatus::Conflict {
        reason: "Address already in use".to_string(),
    };
    assert!(!conflict.is_available());
    assert!(!conflict.is_bound());

    // Serde tagged check
    let json = serde_json::to_string(&bound).expect("serialize");
    assert!(json.contains("\"status\":\"bound\""));
    assert!(json.contains("\"scope\":\"127.0.0.1\""));
}

#[test]
fn test_service_status_helpers() {
    assert!(ServiceStatus::Running.is_running());
    assert!(!ServiceStatus::Stopped.is_running());
    assert!(!ServiceStatus::NotFound.is_running());
    assert!(!ServiceStatus::PermissionDenied.is_running());
    assert!(!ServiceStatus::Unknown.is_running());
}

#[test]
fn test_in_memory_platform_adapter_capabilities() {
    let adapter = InMemoryPlatformAdapter::new();
    assert_eq!(adapter.current_platform(), PlatformKind::Windows);

    let mut caps = adapter.get_capabilities();
    assert_eq!(caps.platform, PlatformKind::Windows);

    caps.platform = PlatformKind::Linux;
    caps.os_version = "Ubuntu 24.04".to_string();
    caps.firewall_backend = Some("nftables".to_string());
    adapter.set_capabilities(caps.clone());

    assert_eq!(adapter.current_platform(), PlatformKind::Linux);
    assert_eq!(adapter.get_capabilities(), caps);
}

#[test]
fn test_in_memory_platform_adapter_port_inspection() {
    let adapter = InMemoryPlatformAdapter::new();

    // Default: port is available
    let status_80 = adapter.check_tcp_port(80).expect("port check");
    assert_eq!(status_80, PortStatus::Available);

    // Mock occupied port 443
    adapter.set_port_status(
        443,
        PortStatus::Bound {
            scope: "0.0.0.0".to_string(),
        },
    );
    let status_443 = adapter.check_tcp_port(443).expect("port check");
    assert_eq!(
        status_443,
        PortStatus::Bound {
            scope: "0.0.0.0".to_string(),
        }
    );

    // Mock restricted port
    adapter.set_port_status(22, PortStatus::PermissionDenied);
    let status_22 = adapter.check_tcp_port(22).expect("port check");
    assert_eq!(status_22, PortStatus::PermissionDenied);
}

#[test]
fn test_in_memory_platform_adapter_process_and_service_inspection() {
    let adapter = InMemoryPlatformAdapter::new();

    // Executable discovery
    assert!(adapter.find_executable_in_path("caddy").is_none());
    let caddy_path = PathBuf::from("C:\\tools\\caddy\\caddy.exe");
    adapter.register_executable("caddy", caddy_path.clone());
    assert_eq!(adapter.find_executable_in_path("caddy"), Some(caddy_path));

    // Process check
    assert!(!adapter.is_process_running("caddy"));
    adapter.set_process_running("caddy", true);
    assert!(adapter.is_process_running("caddy"));
    adapter.set_process_running("caddy", false);
    assert!(!adapter.is_process_running("caddy"));

    // Service status
    assert_eq!(
        adapter
            .query_service_status("caddy")
            .expect("query service"),
        ServiceStatus::NotFound
    );
    adapter.set_service_status("caddy", ServiceStatus::Running);
    assert_eq!(
        adapter
            .query_service_status("caddy")
            .expect("query service"),
        ServiceStatus::Running
    );
}

#[test]
fn test_process_info_serde() {
    let info = ProcessInfo {
        pid: 1234,
        name: "caddy".to_string(),
        exe_path: Some("C:\\bin\\caddy.exe".to_string()),
    };
    let json = serde_json::to_string(&info).expect("serialize");
    let deserialized: ProcessInfo = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(info, deserialized);
}
