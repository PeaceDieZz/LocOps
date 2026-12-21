//! Platform DNS resolution and hosts file inspection facilities (LOC-0040).

pub mod hosts_reader;
pub mod resolver_adapter;
pub mod wire_client;

pub use hosts_reader::{default_hosts_path, NativeHostsFileReader};
pub use resolver_adapter::NativeDnsResolver;
pub use wire_client::{build_dns_query, encode_qname, parse_dns_response, parse_name};
