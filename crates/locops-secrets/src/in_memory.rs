//! In-memory SecretStore test double for deterministic unit and integration testing.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use locops_core::domain::app_error::AppError;
use locops_core::domain::secrets::{SecretRef, SecretStoreHealth, SecretValue};
use locops_core::ports::secrets::SecretStorePort;

type SecretMap = HashMap<(String, String), (SecretRef, SecretValue)>;

/// Thread-safe in-memory SecretStore test double keyed by `(namespace, key)`.
#[derive(Debug, Clone, Default)]
pub struct InMemorySecretStore {
    storage: Arc<RwLock<SecretMap>>,
}

impl InMemorySecretStore {
    /// Creates a new empty in-memory secret store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            storage: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns the number of secrets currently stored.
    #[must_use]
    pub fn count(&self) -> usize {
        self.storage.read().map(|s| s.len()).unwrap_or(0)
    }

    /// Clears all stored secrets.
    pub fn clear(&self) {
        if let Ok(mut storage) = self.storage.write() {
            storage.clear();
        }
    }

    fn key_for(secret_ref: &SecretRef) -> (String, String) {
        (secret_ref.namespace.clone(), secret_ref.key.clone())
    }
}

impl SecretStorePort for InMemorySecretStore {
    fn provider_name(&self) -> &'static str {
        "in_memory"
    }

    fn set_secret(&self, secret_ref: &SecretRef, value: &SecretValue) -> Result<(), AppError> {
        let mut storage = self
            .storage
            .write()
            .map_err(|e| AppError::platform(format!("Lock acquisition error: {e}")))?;
        storage.insert(
            Self::key_for(secret_ref),
            (secret_ref.clone(), value.clone()),
        );
        Ok(())
    }

    fn get_secret(&self, secret_ref: &SecretRef) -> Result<Option<SecretValue>, AppError> {
        let storage = self
            .storage
            .read()
            .map_err(|e| AppError::platform(format!("Lock acquisition error: {e}")))?;
        Ok(storage
            .get(&Self::key_for(secret_ref))
            .map(|(_, val)| val.clone()))
    }

    fn delete_secret(&self, secret_ref: &SecretRef) -> Result<bool, AppError> {
        let mut storage = self
            .storage
            .write()
            .map_err(|e| AppError::platform(format!("Lock acquisition error: {e}")))?;
        Ok(storage.remove(&Self::key_for(secret_ref)).is_some())
    }

    fn list_secrets(&self, namespace: &str) -> Result<Vec<SecretRef>, AppError> {
        let storage = self
            .storage
            .read()
            .map_err(|e| AppError::platform(format!("Lock acquisition error: {e}")))?;
        let refs = storage
            .values()
            .filter(|(r, _)| r.namespace == namespace)
            .map(|(r, _)| r.clone())
            .collect();
        Ok(refs)
    }

    fn check_health(&self) -> Result<SecretStoreHealth, AppError> {
        Ok(SecretStoreHealth {
            provider_name: self.provider_name().to_string(),
            is_available: true,
            is_system_vault: false,
            details: Some("Ephemeral in-memory secret store for testing".to_string()),
        })
    }
}
