use std::net::TcpListener;

use locops_core::domain::{PlatformKind, ServiceStatus};
use locops_core::ports::{
    PlatformInfoPort, PortInspectorPort, ProcessInspectorPort, ServiceManagerPort,
};
use locops_platform::{NativePlatformAdapter, NativePortInspector};

#[test]
fn test_native_port_inspector_live_socket_probe() {
    let inspector = NativePortInspector::new();

    // Bind a temporary listener on ephemeral port (port 0 lets OS assign a free port)
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let assigned_port = listener.local_addr().expect("local addr").port();

    // While listener is held open, inspector MUST report Bound
    let status = inspector
        .check_tcp_port(assigned_port)
        .expect("check held port");
    assert!(
        status.is_bound(),
        "Held port {assigned_port} must be reported as bound, got: {status:?}"
    );

    // Drop listener to release port back to OS
    drop(listener);

    // After dropping, inspector should detect port as Available
    let status_after = inspector
        .check_tcp_port(assigned_port)
        .expect("check released port");
    assert!(
        status_after.is_available(),
        "Released port {assigned_port} should be available, got: {status_after:?}"
    );
}

#[test]
fn test_native_platform_adapter_capabilities() {
    let adapter = NativePlatformAdapter::new();
    let platform = adapter.current_platform();

    #[cfg(target_os = "windows")]
    assert_eq!(platform, PlatformKind::Windows);

    #[cfg(target_os = "linux")]
    assert_eq!(platform, PlatformKind::Linux);

    let caps = adapter.get_capabilities();
    assert_eq!(caps.platform, platform);
    assert!(!caps.os_version.is_empty());
    assert!(!caps.os_arch.is_empty());
    assert!(caps.supports_system_services);
}

#[test]
fn test_native_platform_adapter_process_and_executable_lookup() {
    let adapter = NativePlatformAdapter::new();

    #[cfg(target_os = "windows")]
    {
        // "cmd" should be found in system PATH on Windows
        let cmd_path = adapter.find_executable_in_path("cmd");
        assert!(cmd_path.is_some(), "cmd should be found in PATH on Windows");

        // "cargo" or "explorer" should be running during test execution
        let has_explorer = adapter.is_process_running("explorer");
        let has_cargo = adapter.is_process_running("cargo");
        assert!(
            has_explorer || has_cargo,
            "Expected either explorer or cargo process to be running"
        );
    }

    // A completely absurd process name should never be running
    assert!(!adapter.is_process_running("locops_nonexistent_process_xyz_9999"));

    // An executable that doesn't exist shouldn't be found
    assert!(adapter
        .find_executable_in_path("nonexistent_binary_xyz_9999")
        .is_none());
}

#[test]
fn test_native_platform_adapter_service_status_unprivileged() {
    let adapter = NativePlatformAdapter::new();

    // Query non-existent service
    let status = adapter
        .query_service_status("locops-nonexistent-svc-xyz-1234")
        .expect("unprivileged query should not error");
    assert!(
        status == ServiceStatus::NotFound || status == ServiceStatus::Stopped,
        "Expected NotFound or Stopped, got: {status:?}"
    );

    // Query with invalid characters should fail validation
    let err = adapter.query_service_status("svc with spaces; rm -rf");
    assert!(
        err.is_err(),
        "Service name with invalid chars must be rejected"
    );
}

#[test]
fn test_ca_trust_pem_matches_der_thumbprint_single_and_bundle() {
    use locops_platform::ca_trust::{pem_matches_der_thumbprint, NativeCaTrustAdapter};

    const SAMPLE_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDKzCCAhOgAwIBAgIQS0Vi5GnxTYFBj1cMYKy0jzANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQD
DAp0ZXN0LmxvY2FsMB4XDTI2MTExNTAzMDMzOVoXDTI3MTExNTAzMjMzOVowFTETMBEGA1UEAwwK
dGVzdC5sb2NhbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKk8DtCpbCfpARiVCWf5
Vx5xYyHS7TIgd7m36ARHuwve4P951hNzaoZPcIVGUPhsxpdCyiHAv8m2AXD+XNRQzXXMnJdk+Fkm
YSWBNtjzFu6WvxVA5SDPC5Lu8xhV9XH97fhHKFDvy0LGWv/vF6EnYWOlF1TA/sVnVj2AKAzBcWXO
Yl5MUCCLOPxNc3xKmOAJEfyfBWB0atE9DFCZw8q4Jpny3eQM35iCgp3+I1VD28aNgVJwLrem8QSw
IGimqtzAH1iTRn9tacUgXaELmSxOijyapwqeBWX3+iOroFgDjjZM4ByOLPb5FO45QPJevaqESPuJ
BQBMzHG4vaav2mlJjSUCAwEAAaN3MHUwDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUF
BwMCBggrBgEFBQcDATAlBgNVHREEHjAcggp0ZXN0LmxvY2Fsgg5hcGkudGVzdC5sb2NhbDAdBgNV
HQ4EFgQUarxATnRAfHS0ozK4wGrem5rdE7wwDQYJKoZIhvcNAQELBQADggEBAIaZLdmAfm09HMfr
UWd1ZWwYrPHI6urmVAkNSkhVxHO6k0DzQjOtAy6Dh2VqbfAd6YWpRVTBLn318LqQF4FnZc6Rf7E4
iSKImNYgX4c6DFsMf6Nbj1yMWyUhvRLA6LSjPfZKdn9ti+RMyldUUkUBzGfAbS63RG/hdl28jF2N
wY/TYRKrDe9hyqh5FqGtG9VRhSl010gtHQ5hnNQhxfkVhOO122znSwmun7cJLXadsUZTN2TjtbO0
rhpjRtkLttHCztnU3t1dOLWSfLf32ZTretksSP+XGnKTD/pmdNm2TAmv341fjQF5zn8sWGN+6UHA
tvY2zD5GD2/JeLmx87azdx4=
-----END CERTIFICATE-----"#;

    let der_fp = NativeCaTrustAdapter::compute_der_sha256(SAMPLE_PEM)
        .expect("DER SHA-256 must parse sample cert");
    let clean_der_fp = der_fp.replace(':', "");

    assert!(pem_matches_der_thumbprint(SAMPLE_PEM, &clean_der_fp));
    assert!(pem_matches_der_thumbprint(SAMPLE_PEM, &der_fp));

    // Bundle with non-matching prefix text + valid certificate block must still match
    let bundle = format!("# system bundle\n\n{SAMPLE_PEM}\n");
    assert!(pem_matches_der_thumbprint(&bundle, &clean_der_fp));

    // Arbitrary SHA-256 mismatch (or raw PEM hash instead of DER hash) must fail
    assert!(!pem_matches_der_thumbprint(
        SAMPLE_PEM,
        "0000000000000000000000000000000000000000000000000000000000000000"
    ));
}

#[test]
fn test_dns_local_and_reserved_domain_detection() {
    use locops_platform::dns::resolver_adapter::is_local_or_reserved_domain;

    assert!(is_local_or_reserved_domain("localhost"));
    assert!(is_local_or_reserved_domain("app.localhost"));
    assert!(is_local_or_reserved_domain("app.localhost."));
    assert!(is_local_or_reserved_domain("printer.local"));
    assert!(is_local_or_reserved_domain("svc.internal"));
    assert!(is_local_or_reserved_domain("nas.lan"));
    assert!(is_local_or_reserved_domain("singlelabel"));

    assert!(!is_local_or_reserved_domain("example.com"));
    assert!(!is_local_or_reserved_domain("api.github.com"));
}
