//! Runtime factory for selecting and instantiating the default platform SecretStore.

use std::path::Path;
use std::sync::Arc;

use locops_core::ports::secrets::SecretStorePort;

#[cfg(target_os = "windows")]
use crate::windows::WindowsCredentialStore;

#[cfg(target_os = "linux")]
use crate::linux::LinuxSecretStore;

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
use crate::fallback_vault::EncryptedFileVault;

/// Creates the default SecretStore provider suited for the current operating system and environment.
#[must_use]
pub fn create_default_secret_store(vault_dir: &Path) -> Arc<dyn SecretStorePort> {
    #[cfg(target_os = "windows")]
    {
        let _ = vault_dir;
        Arc::new(WindowsCredentialStore::new())
    }

    #[cfg(target_os = "linux")]
    {
        Arc::new(LinuxSecretStore::new(vault_dir.join("vault.enc")))
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Arc::new(EncryptedFileVault::new_with_machine_key(
            vault_dir.join("vault.enc"),
        ))
    }
}
