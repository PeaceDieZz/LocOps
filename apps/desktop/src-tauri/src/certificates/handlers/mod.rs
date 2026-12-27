//! TLS Certificate inventory, CA trust lifecycle, and HTTPS workflows (LOC-0042).

mod ca;
mod discovery;
mod keys;

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub use ca::{
    cached_caddy_root_ca_path, handle_export_ca_root, handle_get_ca_status, handle_trust_ca,
    handle_untrust_ca, validate_ca_export_path,
};
pub use discovery::{handle_get_certificate, handle_list_certificates};
pub use keys::{
    cleanup_runtime_tls_dir, expected_runtime_key_path, handle_delete_certificate,
    handle_import_certificate, materialize_private_key, migrate_legacy_private_keys,
};

/// Payload for importing a user-provided custom certificate and private key.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportCertificatePayload {
    pub certificate_pem: String,
    pub private_key_pem: String,
    pub description: Option<String>,
}

impl fmt::Debug for ImportCertificatePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportCertificatePayload")
            .field("certificate_pem_len", &self.certificate_pem.len())
            .field("private_key_pem", &"[REDACTED]")
            .field("description", &self.description)
            .finish()
    }
}

impl Drop for ImportCertificatePayload {
    fn drop(&mut self) {
        self.private_key_pem.zeroize();
    }
}

pub(super) fn current_epoch_s() -> i64 {
    locops_core::current_epoch_s_i64()
}

#[cfg(test)]
#[allow(unused_imports)]
use crate::paths::AppPaths;
#[cfg(test)]
#[allow(unused_imports)]
use discovery::{
    classify_live_certificate_source, correlate_certificates_with_routes,
    should_skip_stale_disk_cert,
};
#[cfg(test)]
#[allow(unused_imports)]
use locops_core::domain::{
    CertificateMetadata, CertificateSource, CertificateStatus, Route, RouteStatus, SecretRef,
    TlsMode, SECRET_URI_SCHEME,
};
#[cfg(test)]
#[allow(unused_imports)]
use locops_core::ports::{CertificateRepositoryPort, SecretStorePort};
#[cfg(test)]
#[allow(unused_imports)]
use locops_gateway::CaddyGatewayProvider;
#[cfg(test)]
#[allow(unused_imports)]
use locops_platform::{parse_pem_certificate, NativeCaTrustAdapter};
#[cfg(test)]
#[allow(unused_imports)]
use locops_storage::SqliteStorage;
#[cfg(test)]
#[allow(unused_imports)]
use std::collections::HashSet;
#[cfg(test)]
#[allow(unused_imports)]
use std::path::{Path, PathBuf};

#[cfg(test)]
#[path = "../tests.rs"]
mod tests;
