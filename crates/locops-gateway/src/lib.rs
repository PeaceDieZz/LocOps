//! LocOps Gateway Provider module.
//!
//! Provides normalized gateway abstractions, capability declarations,
//! configuration validation pipelines, and provider adapters (Caddy, mock).

pub mod caddy;
pub mod contract_tests;
pub mod in_memory;

pub use caddy::{
    parse_caddy_version_output, CaddyAdminClientPort, CaddyConfigGenerator, CaddyConfigParser,
    CaddyConfigService, CaddyConfigValidator, CaddyDiscoveryService, CaddyGatewayProvider,
    CaddyLifecycleService, CustomTlsPemPair, LoopbackCaddyAdminClient, MockCaddyAdminClient,
    DEFAULT_ADMIN_ENDPOINT,
};
pub use in_memory::InMemoryGatewayProvider;
