//! High-level coordinator delivering credentials from a SecretStore to background services via PrivilegedHelper.

use std::sync::Arc;

use locops_core::domain::app_error::AppError;
use locops_core::domain::helper::{
    DeliveredSecretSnapshot, PrivilegedOperation, PrivilegedRequest,
};
use locops_core::domain::secrets::SecretRef;
use locops_core::ports::helper::PrivilegedHelperPort;
use locops_core::ports::secrets::SecretStorePort;

/// Coordinates delivery and lifecycle of background service credentials.
#[derive(Clone)]
pub struct ServiceSecretDeliveryService {
    secret_store: Arc<dyn SecretStorePort>,
    privileged_helper: Arc<dyn PrivilegedHelperPort>,
    session_token: String,
}

impl ServiceSecretDeliveryService {
    /// Creates a new delivery coordinator.
    #[must_use]
    pub fn new(
        secret_store: Arc<dyn SecretStorePort>,
        privileged_helper: Arc<dyn PrivilegedHelperPort>,
        session_token: impl Into<String>,
    ) -> Self {
        Self {
            secret_store,
            privileged_helper,
            session_token: session_token.into(),
        }
    }

    /// Delivers an encrypted secret from the user vault to the isolated background service store.
    pub fn deliver_service_secret(
        &self,
        service_name: &str,
        secret_ref: &SecretRef,
        env_var_name: Option<&str>,
    ) -> Result<DeliveredSecretSnapshot, AppError> {
        let secret_value = self.secret_store.get_secret(secret_ref)?.ok_or_else(|| {
            AppError::not_found(format!(
                "Secret '{}' not found in vault",
                secret_ref.to_uri()
            ))
        })?;

        let request = PrivilegedRequest::new(
            PrivilegedOperation::ServiceSecretDeliver {
                service_name: service_name.to_string(),
                secret_id: secret_ref.key.clone(),
                env_var_name: env_var_name.map(str::to_string),
                payload: secret_value.expose_bytes().to_vec(),
            },
            std::process::id(),
            &self.session_token,
        );

        let response = self.privileged_helper.execute(&request)?;
        if !response.success {
            let msg = response
                .error
                .map(|e| e.message)
                .unwrap_or_else(|| "Delivery operation failed".to_string());
            return Err(AppError::platform(msg));
        }

        let snapshot: DeliveredSecretSnapshot = response
            .after_state
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| {
                AppError::platform("Missing or invalid delivery snapshot in helper response")
            })?;

        Ok(snapshot)
    }

    /// Revokes and scrubs a delivered service secret from the host filesystem.
    pub fn revoke_service_secret(
        &self,
        service_name: &str,
        secret_id: &str,
    ) -> Result<bool, AppError> {
        let request = PrivilegedRequest::new(
            PrivilegedOperation::ServiceSecretRevoke {
                service_name: service_name.to_string(),
                secret_id: secret_id.to_string(),
            },
            std::process::id(),
            &self.session_token,
        );

        let response = self.privileged_helper.execute(&request)?;
        if !response.success {
            let msg = response
                .error
                .map(|e| e.message)
                .unwrap_or_else(|| "Revoke operation failed".to_string());
            return Err(AppError::platform(msg));
        }

        let revoked = response
            .after_state
            .and_then(|v| v.get("revoked").and_then(|r| r.as_bool()))
            .unwrap_or(false);

        Ok(revoked)
    }

    /// Queries delivery status and SHA-256 integrity hash of a service secret.
    pub fn query_service_secret(
        &self,
        service_name: &str,
        secret_id: &str,
    ) -> Result<DeliveredSecretSnapshot, AppError> {
        let request = PrivilegedRequest::new(
            PrivilegedOperation::ServiceSecretQuery {
                service_name: service_name.to_string(),
                secret_id: secret_id.to_string(),
            },
            std::process::id(),
            &self.session_token,
        );

        let response = self.privileged_helper.execute(&request)?;
        if !response.success {
            let msg = response
                .error
                .map(|e| e.message)
                .unwrap_or_else(|| "Query operation failed".to_string());
            return Err(AppError::platform(msg));
        }

        let snapshot: DeliveredSecretSnapshot = response
            .after_state
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| {
                AppError::platform("Missing or invalid query snapshot in helper response")
            })?;

        Ok(snapshot)
    }
}
