//! Domain entities, value objects, and repository ports for TLS certificates and HTTPS workflows (LOC-0042).

use serde::{Deserialize, Serialize};
use std::fmt;

/// Origin and provisioning source of a TLS certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateSource {
    /// Caddy local internal Certificate Authority (auto-issued for .localhost, .local, or tls internal).
    CaddyInternalCa,
    /// Automated ACME certificate managed by Caddy (e.g. Let's Encrypt / ZeroSSL).
    CaddyAcme,
    /// User-imported custom certificate and private key.
    CustomImported,
    /// Standalone self-signed certificate.
    SelfSigned,
}

impl fmt::Display for CertificateSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CaddyInternalCa => write!(f, "caddy_internal_ca"),
            Self::CaddyAcme => write!(f, "caddy_acme"),
            Self::CustomImported => write!(f, "custom_imported"),
            Self::SelfSigned => write!(f, "self_signed"),
        }
    }
}

/// Operational validity and health status of a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateStatus {
    /// Certificate is valid, active, and within safe validity window.
    Valid,
    /// Certificate is valid but expires soon (e.g. within 14 days).
    ExpiringSoon,
    /// Certificate has passed its `not_after` expiration timestamp.
    Expired,
    /// Certificate has been revoked by its issuer.
    Revoked,
    /// Root CA or intermediate chain is not trusted by the host operating system.
    UntrustedRoot,
}

impl fmt::Display for CertificateStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Valid => write!(f, "valid"),
            Self::ExpiringSoon => write!(f, "expiring_soon"),
            Self::Expired => write!(f, "expired"),
            Self::Revoked => write!(f, "revoked"),
            Self::UntrustedRoot => write!(f, "untrusted_root"),
        }
    }
}

/// Normalized public metadata of an X.509 certificate.
///
/// Note: Contains zero private key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateMetadata {
    /// Unique identifier for this certificate record (UUID or hex thumbprint).
    pub id: String,
    /// Provisioning source.
    pub source: CertificateSource,
    /// Primary Subject Common Name (e.g. `*.localhost`, `api.locops.internal`).
    pub subject_cn: String,
    /// Subject Alternative Names (DNS hostnames and IP addresses).
    pub sans: Vec<String>,
    /// Organization or Common Name of issuing authority.
    pub issuer: String,
    /// Validity start epoch timestamp (seconds).
    pub not_before_epoch_s: i64,
    /// Validity expiration epoch timestamp (seconds).
    pub not_after_epoch_s: i64,
    /// Hex-formatted certificate serial number.
    pub serial_number: String,
    /// Uppercase hex SHA-256 fingerprint/thumbprint (e.g. `AA:BB:CC:...`).
    pub fingerprint_sha256: String,
    /// Public key algorithm and size description (e.g. `ECDSA P-256`, `RSA 2048`).
    pub key_algorithm: String,
    /// Whether this certificate is a root Certificate Authority.
    pub is_root_ca: bool,
    /// Evaluated operational health status.
    pub status: CertificateStatus,
    /// Days remaining until expiration (negative if already expired).
    pub days_until_expiry: i64,
    /// Route IDs / domains currently utilizing or covered by this certificate.
    pub in_use_by_routes: Vec<String>,
    /// Filesystem path to public certificate file (if stored on disk).
    pub cert_path: Option<String>,
    /// Secret reference identifier for the associated private key (e.g. `locops-secret://tls/...`).
    pub key_ref: Option<String>,
    /// Timestamp when this metadata record was imported or indexed in LocOps.
    pub created_at_epoch_s: i64,
}

impl CertificateMetadata {
    /// Evaluates certificate expiration status and days remaining relative to a given epoch timestamp.
    #[must_use]
    pub fn evaluate_expiry(
        not_before: i64,
        not_after: i64,
        now: i64,
        is_trusted: bool,
    ) -> (CertificateStatus, i64) {
        let seconds_remaining = not_after - now;
        let days_remaining = seconds_remaining / 86400;

        if now >= not_after {
            return (CertificateStatus::Expired, days_remaining.min(0));
        }

        if now < not_before {
            return if !is_trusted {
                (CertificateStatus::UntrustedRoot, days_remaining)
            } else {
                (CertificateStatus::Valid, days_remaining)
            };
        }

        if !is_trusted {
            return (CertificateStatus::UntrustedRoot, days_remaining);
        }

        let lifetime_s = not_after.saturating_sub(not_before);
        if lifetime_s > 0 && lifetime_s <= 48 * 3600 {
            // Short-lived certs (e.g. Caddy's 12h internal leaf certs) should only warn near renewal.
            if seconds_remaining <= lifetime_s / 4 {
                (CertificateStatus::ExpiringSoon, days_remaining)
            } else {
                (CertificateStatus::Valid, days_remaining)
            }
        } else if days_remaining <= 14 {
            (CertificateStatus::ExpiringSoon, days_remaining)
        } else {
            (CertificateStatus::Valid, days_remaining)
        }
    }

    /// Checks if a domain name matches this certificate's Subject CN or any SAN.
    #[must_use]
    pub fn matches_domain(&self, domain: &str) -> bool {
        let clean = domain.trim().to_ascii_lowercase();

        if self.subject_cn.to_ascii_lowercase() == clean {
            return true;
        }

        for san in &self.sans {
            let san_clean = san.to_ascii_lowercase();
            if san_clean == clean {
                return true;
            }
            // Check RFC 6125 single-level wildcard matching: e.g. *.localhost matches app.localhost
            if let Some(suffix) = san_clean.strip_prefix("*.") {
                if let Some(prefix) = clean.strip_suffix(suffix) {
                    if let Some(prefix_without_dot) = prefix.strip_suffix('.') {
                        if !prefix_without_dot.is_empty() && !prefix_without_dot.contains('.') {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }
}

/// Status of the local Certificate Authority (e.g. Caddy Local Authority).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaTrustStatus {
    /// Authority identifier (typically `local`).
    pub ca_id: String,
    /// Friendly authority name (e.g. `Caddy Local Authority`).
    pub ca_name: String,
    /// Root certificate Common Name (e.g. `Caddy Local Authority - 2026 ECC Root`).
    pub root_common_name: String,
    /// Whether the root certificate is trusted by the operating system trust store.
    pub is_system_trusted: bool,
    /// Raw PEM content of the root certificate.
    pub root_cert_pem: Option<String>,
    /// Path to root certificate file if stored on disk.
    pub root_cert_path: Option<String>,
    /// OS trust store examined (e.g. `Cert:\CurrentUser\Root`, `/etc/ssl/certs`).
    pub trust_store_name: Option<String>,
    /// SHA-256 thumbprint of the root certificate.
    pub thumbprint_sha256: String,
    /// Actionable instructions if the certificate is not trusted.
    pub remediation_hint: Option<String>,
}

/// Parameters for importing an external custom certificate and private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCertificateCommand {
    /// PEM-encoded certificate chain string.
    pub cert_pem: String,
    /// PEM-encoded private key string (zeroized upon processing).
    pub key_pem: String,
    /// Optional user description / notes for this certificate.
    pub description: Option<String>,
}
