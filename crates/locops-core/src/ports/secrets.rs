//! Port definition for secure credential and secret storage.

use crate::domain::app_error::AppError;
use crate::domain::secrets::{SecretRef, SecretStoreHealth, SecretValue};

/// Port defining operations for managing encrypted secrets across platform vaults.
pub trait SecretStorePort: Send + Sync {
    /// Returns the active backend provider name.
    fn provider_name(&self) -> &'static str;

    /// Stores or updates a secret under the specified reference.
    fn set_secret(&self, secret_ref: &SecretRef, value: &SecretValue) -> Result<(), AppError>;

    /// Retrieves the secret payload for the given reference.
    fn get_secret(&self, secret_ref: &SecretRef) -> Result<Option<SecretValue>, AppError>;

    /// Deletes a secret from the store. Returns true if the secret existed and was deleted.
    fn delete_secret(&self, secret_ref: &SecretRef) -> Result<bool, AppError>;

    /// Lists all secret references within a given namespace.
    fn list_secrets(&self, namespace: &str) -> Result<Vec<SecretRef>, AppError>;

    /// Checks the health and availability of the underlying secret store.
    fn check_health(&self) -> Result<SecretStoreHealth, AppError>;
}
