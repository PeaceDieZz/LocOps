//! Certificate and CA trust port definitions for LocOps (LOC-0042).

use crate::domain::app_error::AppError;
use crate::domain::certificates::{CaTrustStatus, CertificateMetadata};

/// Abstract repository port for persistent storage and querying of custom TLS certificates.
pub trait CertificateRepositoryPort: Send + Sync {
    /// Saves or updates a certificate metadata record.
    fn save(&self, cert: &CertificateMetadata) -> Result<(), AppError>;

    /// Retrieves a certificate by its unique ID.
    fn get_by_id(&self, id: &str) -> Result<Option<CertificateMetadata>, AppError>;

    /// Retrieves a certificate by its uppercase SHA-256 fingerprint.
    fn get_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<Option<CertificateMetadata>, AppError>;

    /// Lists all persisted custom certificate records.
    fn list_all(&self) -> Result<Vec<CertificateMetadata>, AppError>;

    /// Deletes a certificate record by ID.
    fn delete(&self, id: &str) -> Result<bool, AppError>;
}

/// Abstract platform port for inspecting and managing local CA trust in operating system trust stores.
pub trait CaTrustPort: Send + Sync {
    /// Checks if a root certificate is trusted in the operating system certificate store.
    fn check_ca_trust(&self, ca_root_pem: &str, thumbprint_sha256: &str) -> Result<bool, AppError>;

    /// Installs a root certificate into the local trust store.
    fn install_ca_trust(&self, ca_root_pem: &str) -> Result<(), AppError>;

    /// Removes a root certificate from the local trust store.
    fn uninstall_ca_trust(&self, ca_root_pem: &str) -> Result<(), AppError>;
}

/// Abstract gateway provider port for discovering live Caddy PKI CA and active certificates.
pub trait GatewayCertificateDiscoveryPort: Send + Sync {
    /// Retrieves current Caddy Local Authority information and root certificate PEM.
    fn get_ca_status(&self) -> Result<CaTrustStatus, AppError>;

    /// Scans gateway storage for active issued certificates.
    fn list_active_certificates(&self) -> Result<Vec<CertificateMetadata>, AppError>;
}
