//! Domain models for opaque secret references, zeroized secret values, and health state.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::errors::DomainError;

/// URI scheme prefix identifying LocOps secret references.
pub const SECRET_URI_SCHEME: &str = "locops-secret://";

/// Opaque reference to a secret stored securely in a platform vault.
///
/// This reference contains strictly non-sensitive metadata (namespace, key, timestamp)
/// and may be safely serialized, persisted in SQLite database tables, or logged.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretRef {
    /// Logical namespace isolating secret groups (e.g. "tls", "dns", "upstream_auth", "system").
    pub namespace: String,
    /// Unique secret key within the given namespace (e.g. "cloudflare_api_token", "wildcard_cert_key").
    pub key: String,
    /// Optional human-readable description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Creation timestamp in seconds since Unix epoch.
    pub created_at_epoch_s: u64,
}

impl SecretRef {
    /// Creates a new secret reference with the current timestamp.
    #[must_use]
    pub fn new(namespace: impl Into<String>, key: impl Into<String>) -> Self {
        let created_at_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Self {
            namespace: namespace.into(),
            key: key.into(),
            description: None,
            created_at_epoch_s,
        }
    }

    /// Attaches an optional description to the secret reference.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Converts this reference to a canonical URI string (`locops-secret://{namespace}/{key}`).
    #[must_use]
    pub fn to_uri(&self) -> String {
        format!("{SECRET_URI_SCHEME}{}/{}", self.namespace, self.key)
    }

    /// Parses a canonical URI string into a `SecretRef`.
    pub fn from_uri(uri: &str) -> Result<Self, DomainError> {
        let path = uri.strip_prefix(SECRET_URI_SCHEME).ok_or_else(|| {
            DomainError::Validation(format!(
                "Invalid secret URI '{uri}': missing scheme prefix '{SECRET_URI_SCHEME}'"
            ))
        })?;

        let parts: Vec<&str> = path.splitn(2, '/').collect();
        if parts.len() != 2 || parts[0].trim().is_empty() || parts[1].trim().is_empty() {
            return Err(DomainError::Validation(format!(
                "Invalid secret URI '{uri}': must be formatted as 'locops-secret://{{namespace}}/{{key}}'"
            )));
        }

        Ok(Self::new(parts[0], parts[1]))
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretRef({}{}/{})",
            SECRET_URI_SCHEME, self.namespace, self.key
        )
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_uri())
    }
}

/// Zeroized container for sensitive secret payloads.
///
/// Memory allocated for `SecretValue` is explicitly scrubbed on `Drop` via `zeroize`.
/// `Debug` and `Display` implementations print `"[SECRET REDACTED]"` to prevent
/// inadvertent secret leakage into logs, console output, or panic traces.
/// `Serialize` is deliberately NOT implemented to prevent serialization into open payloads.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretValue {
    bytes: Vec<u8>,
}

impl SecretValue {
    /// Creates a secret value from raw bytes.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Creates a secret value from a string slice.
    #[must_use]
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(val: &str) -> Self {
        Self {
            bytes: val.as_bytes().to_vec(),
        }
    }

    /// Exposes a reference to the decrypted secret bytes.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Exposes the secret as a UTF-8 string reference if valid.
    pub fn expose_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.bytes)
    }

    /// Returns the length of the secret payload in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns whether the secret payload is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl std::str::FromStr for SecretValue {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_bytes(s.as_bytes().to_vec()))
    }
}

impl From<&str> for SecretValue {
    fn from(val: &str) -> Self {
        Self::from_bytes(val.as_bytes().to_vec())
    }
}

impl From<String> for SecretValue {
    fn from(val: String) -> Self {
        Self::from_bytes(val.into_bytes())
    }
}

impl From<Vec<u8>> for SecretValue {
    fn from(bytes: Vec<u8>) -> Self {
        Self::from_bytes(bytes)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[SECRET REDACTED]")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[SECRET REDACTED]")
    }
}

/// Diagnostic health status reported by a SecretStore provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretStoreHealth {
    /// Active provider name (e.g. "windows_credential_manager", "linux_secret_service", "encrypted_vault").
    pub provider_name: String,
    /// Whether the store is currently accessible and functioning.
    pub is_available: bool,
    /// Whether the store is backed by an operating-system credential vault (e.g. DPAPI, Secret Service).
    pub is_system_vault: bool,
    /// Diagnostic details or notes.
    pub details: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_ref_uri_roundtrip() {
        let sref = SecretRef::new("tls", "cloudflare_token").with_description("DNS API key");
        let uri = sref.to_uri();
        assert_eq!(uri, "locops-secret://tls/cloudflare_token");

        let parsed = SecretRef::from_uri(&uri).expect("URI should parse successfully");
        assert_eq!(parsed.namespace, "tls");
        assert_eq!(parsed.key, "cloudflare_token");
        assert_eq!(parsed.to_uri(), uri);
    }

    #[test]
    fn test_secret_ref_from_invalid_uri() {
        assert!(SecretRef::from_uri("https://example.com").is_err());
        assert!(SecretRef::from_uri("locops-secret://tls").is_err());
        assert!(SecretRef::from_uri("locops-secret://").is_err());
    }

    #[test]
    fn test_secret_value_redaction() {
        let secret = SecretValue::from_str("super-secret-password-123");
        assert_eq!(format!("{secret:?}"), "[SECRET REDACTED]");
        assert_eq!(format!("{secret}"), "[SECRET REDACTED]");
        assert_eq!(
            secret.expose_str().expect("valid utf8"),
            "super-secret-password-123"
        );
        assert_eq!(secret.expose_bytes(), b"super-secret-password-123");
        assert_eq!(secret.len(), 25);
        assert!(!secret.is_empty());
    }
}
