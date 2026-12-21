//! Application layer containing use cases, orchestration services, and test doubles.

pub mod diagnostics_service;
pub mod dns_service;
pub mod firewall_service;
pub mod in_memory;
pub mod services;

pub use diagnostics_service::{
    build_redacted_route_summary, redact_route_headers_for_bundle,
    synthesize_network_diagnostic_report, InMemoryNetworkProbeAdapter,
    NetworkDiagnosticObservations,
};
pub use dns_service::{
    DnsDiagnosticService, DomainRegistryService, DEFAULT_LOOPBACK_IPV4, DEFAULT_LOOPBACK_IPV6,
};
pub use firewall_service::FirewallService;

pub use in_memory::{
    InMemoryCaTrustAdapter, InMemoryCertificateRepository, InMemoryDomainRepository,
    InMemoryFirewallDiscovery, InMemoryFirewallManager, InMemoryPlatformAdapter,
    InMemoryPrivilegedHelperAdapter, InMemoryProjectRepository, InMemoryRouteRepository,
    MockDnsResolver, MockGatewayProvider, MockHostsFileReader,
};
pub use services::{
    CertificateService, OperationalChangeCoordinator, ProjectService, RegisterRouteCommand,
    RouteService, UpdateRouteCommand,
};
