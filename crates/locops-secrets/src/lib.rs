//! LocOps SecretStore abstraction, platform vault adapters, and authenticated encrypted storage.

pub mod backup_crypto;
pub mod delivery_service;
pub mod factory;
pub mod fallback_vault;
pub mod in_memory;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

pub use backup_crypto::{
    compute_canonical_payload_sha256, decrypt_backup_secrets, encrypt_backup_secrets,
    generate_backup_session_id, validate_backup_passphrase, BackupRouteHeaderSecret,
    BackupSecretsPayload, BackupTlsKeySecret, BACKUP_SECRETS_ALGORITHM,
    BACKUP_SECRETS_FORMAT_VERSION,
};

pub use delivery_service::ServiceSecretDeliveryService;
pub use factory::create_default_secret_store;
pub use fallback_vault::{EncryptedFileVault, VAULT_MAGIC_V1, VAULT_MAGIC_V2};
pub use in_memory::InMemorySecretStore;

#[cfg(target_os = "windows")]
pub use windows::WindowsCredentialStore;

#[cfg(target_os = "linux")]
pub use linux::LinuxSecretStore;
