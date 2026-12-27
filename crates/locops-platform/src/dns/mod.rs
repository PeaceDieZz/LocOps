//! Platform DNS resolution and hosts file inspection facilities (LOC-0040).

pub mod doh_client;
pub mod hosts_manager;
pub mod hosts_reader;
pub mod resolver_adapter;
pub mod wire_client;

pub use doh_client::{execute_doh_query, parse_doh_json_response, DOH_ENDPOINTS};
pub use hosts_manager::ManagedHostsManager;
pub use hosts_reader::{default_hosts_path, NativeHostsFileReader};
pub use resolver_adapter::NativeDnsResolver;
pub use wire_client::{build_dns_query, encode_qname, parse_dns_response, parse_name};
