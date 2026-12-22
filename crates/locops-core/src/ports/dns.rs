//! Port interfaces for DNS resolution, hosts file inspection, and Domain Registry storage.

use std::net::IpAddr;
use std::path::Path;

use crate::domain::app_error::AppError;
use crate::domain::dns::{
    DnsDiagnosticResult, DnsRecord, DnsRecordType, DomainRegistryEntry, HostsFileEntry,
    HostsFileInspection,
};
use crate::domain::models::DomainName;

/// Port for low-level DNS resolution and system address lookup.
pub trait DnsResolverPort: Send + Sync {
    /// Queries specific DNS Resource Records (A, AAAA, CNAME) via wire query.
    fn query_records(
        &self,
        domain: &DomainName,
        record_type: DnsRecordType,
    ) -> Result<Vec<DnsRecord>, AppError>;

    /// Queries public DNS Resource Records over encrypted DNS-over-HTTPS (DoH).
    /// Used as a fallback for public domains when local UDP/53 is intercepted by a TUN Fake-IP
    /// resolver or fails to respond.
    fn query_records_doh(
        &self,
        _domain: &DomainName,
        _record_type: DnsRecordType,
    ) -> Result<Vec<DnsRecord>, AppError> {
        Ok(Vec::new())
    }

    /// Resolves IP addresses using the OS native resolver (`getaddrinfo` / `ToSocketAddrs`).
    /// This reflects what browsers, curl, and local tools actually experience.
    fn resolve_system(&self, domain: &DomainName) -> Result<Vec<IpAddr>, AppError>;
}

/// Port for reading and inspecting the local OS `hosts` file.
pub trait HostsFilePort: Send + Sync {
    /// Returns the absolute path to the system hosts file.
    fn hosts_file_path(&self) -> &Path;

    /// Reads and parses all active mapping entries from the hosts file.
    fn read_all_entries(&self) -> Result<Vec<HostsFileEntry>, AppError>;

    /// Inspects whether a specific domain is mapped in the hosts file.
    fn inspect_domain(&self, domain: &DomainName) -> Result<HostsFileInspection, AppError>;
}

/// Port for Domain Registry persistent storage.
pub trait DomainRepositoryPort: Send + Sync {
    /// Saves or updates a domain registry entry.
    fn save(&self, entry: &DomainRegistryEntry) -> Result<(), AppError>;

    /// Retrieves an entry by its unique domain name.
    fn get_by_domain(&self, domain: &DomainName) -> Result<Option<DomainRegistryEntry>, AppError>;

    /// Lists all registered domains in the registry.
    fn list_all(&self) -> Result<Vec<DomainRegistryEntry>, AppError>;

    /// Deletes a domain from the registry by its domain name.
    fn delete(&self, domain: &DomainName) -> Result<bool, AppError>;

    /// Updates the cached diagnostic result for a registered domain.
    fn update_diagnostic(
        &self,
        domain: &DomainName,
        result: &DnsDiagnosticResult,
    ) -> Result<(), AppError>;
}
