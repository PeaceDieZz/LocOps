//! Linux SecretStore provider using FreeDesktop Secret Service D-Bus (`org.freedesktop.secrets`)
//! with automatic fallback to `EncryptedFileVault` (Argon2id + AES-256-GCM) when headless or locked.

use std::path::{Path, PathBuf};

use locops_core::domain::app_error::AppError;
use locops_core::domain::secrets::{SecretRef, SecretStoreHealth, SecretValue};
use locops_core::ports::secrets::SecretStorePort;

use crate::fallback_vault::EncryptedFileVault;

#[cfg(target_os = "linux")]
mod dbus_secret_service {
    use std::collections::HashMap;
    use std::fmt;

    use locops_core::domain::secrets::{SecretRef, SecretValue};
    use zbus::blocking::{Connection, Proxy};
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Type, Value};
    use zeroize::Zeroize;

    const SERVICE_BUS_NAME: &str = "org.freedesktop.secrets";
    const SERVICE_OBJ_PATH: &str = "/org/freedesktop/secrets";
    const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
    const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
    const ITEM_IFACE: &str = "org.freedesktop.Secret.Item";
    const SESSION_IFACE: &str = "org.freedesktop.Secret.Session";

    #[derive(serde::Serialize, serde::Deserialize, Type, Clone)]
    struct DbusSecret {
        session: OwnedObjectPath,
        parameters: Vec<u8>,
        value: Vec<u8>,
        content_type: String,
    }

    impl fmt::Debug for DbusSecret {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("DbusSecret")
                .field("session", &self.session)
                .field("content_type", &self.content_type)
                .field("value", &"[REDACTED]")
                .finish()
        }
    }

    impl Drop for DbusSecret {
        fn drop(&mut self) {
            self.value.zeroize();
        }
    }

    struct SecretServiceSession {
        conn: Connection,
        service: Proxy<'static>,
        session_path: OwnedObjectPath,
        collection_path: OwnedObjectPath,
    }

    impl SecretServiceSession {
        fn connect_unlocked() -> Result<Self, String> {
            let conn =
                Connection::session().map_err(|e| format!("D-Bus session unavailable: {e}"))?;
            let service = Proxy::new(&conn, SERVICE_BUS_NAME, SERVICE_OBJ_PATH, SERVICE_IFACE)
                .map_err(|e| format!("Secret Service proxy init failed: {e}"))?;

            let collection_path: OwnedObjectPath = service
                .call("ReadAlias", &("default",))
                .map_err(|e| format!("ReadAlias(default) failed: {e}"))?;
            if collection_path.as_str() == "/" {
                return Err("No default FreeDesktop keyring collection registered".to_string());
            }

            {
                let col_proxy = Proxy::new(
                    &conn,
                    SERVICE_BUS_NAME,
                    collection_path.as_str(),
                    COLLECTION_IFACE,
                )
                .map_err(|e| format!("Collection proxy failed: {e}"))?;
                let locked: bool = col_proxy
                    .get_property("Locked")
                    .map_err(|e| format!("Failed reading collection Locked property: {e}"))?;
                if locked {
                    return Err("Default FreeDesktop keyring collection is locked".to_string());
                }
            }

            let empty_input = Value::from("");
            let (_, session_path): (OwnedValue, OwnedObjectPath) = service
                .call("OpenSession", &("plain", &empty_input))
                .map_err(|e| format!("OpenSession failed: {e}"))?;

            Ok(Self {
                conn,
                service,
                session_path,
                collection_path,
            })
        }

        fn build_attrs(secret_ref: &SecretRef) -> HashMap<&'static str, &str> {
            let mut attrs = HashMap::new();
            attrs.insert("application", "locops");
            attrs.insert("namespace", secret_ref.namespace.as_str());
            attrs.insert("key", secret_ref.key.as_str());
            attrs
        }

        fn set_secret(&self, secret_ref: &SecretRef, value: &SecretValue) -> Result<(), String> {
            let col_proxy = Proxy::new(
                &self.conn,
                SERVICE_BUS_NAME,
                self.collection_path.as_str(),
                COLLECTION_IFACE,
            )
            .map_err(|e| format!("Collection proxy failed: {e}"))?;

            let attrs = Self::build_attrs(secret_ref);
            let label = secret_ref
                .description
                .clone()
                .unwrap_or_else(|| format!("LocOps {}/{}", secret_ref.namespace, secret_ref.key));

            let mut props: HashMap<&str, Value<'_>> = HashMap::new();
            props.insert("org.freedesktop.Secret.Item.Label", Value::from(label));
            props.insert("org.freedesktop.Secret.Item.Attributes", Value::from(attrs));

            let secret = DbusSecret {
                session: self.session_path.clone(),
                parameters: Vec::new(),
                value: value.expose_bytes().to_vec(),
                content_type: "application/octet-stream".to_string(),
            };

            let (_item, prompt): (OwnedObjectPath, OwnedObjectPath) = col_proxy
                .call("CreateItem", &(props, secret, true))
                .map_err(|e| format!("Secret Service CreateItem failed: {e}"))?;
            if prompt.as_str() != "/" {
                return Err(
                    "Linux Secret Service requires interactive keyring unlock prompt".to_string(),
                );
            }
            Ok(())
        }

        fn get_secret(&self, secret_ref: &SecretRef) -> Result<Option<SecretValue>, String> {
            let attrs = Self::build_attrs(secret_ref);
            let (unlocked, _locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = self
                .service
                .call("SearchItems", &(attrs,))
                .map_err(|e| format!("Secret Service SearchItems failed: {e}"))?;

            let Some(item_path) = unlocked.into_iter().next() else {
                return Ok(None);
            };

            let item_proxy =
                Proxy::new(&self.conn, SERVICE_BUS_NAME, item_path.as_str(), ITEM_IFACE)
                    .map_err(|e| format!("Item proxy failed: {e}"))?;
            let mut secret: DbusSecret = item_proxy
                .call("GetSecret", &(&self.session_path,))
                .map_err(|e| format!("Secret Service GetSecret failed: {e}"))?;

            Ok(Some(SecretValue::from_bytes(std::mem::take(
                &mut secret.value,
            ))))
        }

        fn delete_secret(&self, secret_ref: &SecretRef) -> Result<bool, String> {
            let attrs = Self::build_attrs(secret_ref);
            let (unlocked, _locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = self
                .service
                .call("SearchItems", &(attrs,))
                .map_err(|e| format!("Secret Service SearchItems failed: {e}"))?;

            let Some(item_path) = unlocked.into_iter().next() else {
                return Ok(false);
            };

            let item_proxy =
                Proxy::new(&self.conn, SERVICE_BUS_NAME, item_path.as_str(), ITEM_IFACE)
                    .map_err(|e| format!("Item proxy failed: {e}"))?;
            let prompt: OwnedObjectPath = item_proxy
                .call("Delete", &())
                .map_err(|e| format!("Secret Service Delete failed: {e}"))?;
            if prompt.as_str() != "/" {
                return Err(
                    "Linux Secret Service requires interactive keyring unlock prompt".to_string(),
                );
            }
            Ok(true)
        }

        fn list_secrets(&self, namespace: &str) -> Result<Vec<SecretRef>, String> {
            let mut attrs = HashMap::new();
            attrs.insert("application", "locops");
            attrs.insert("namespace", namespace);

            let (unlocked, _locked): (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) = self
                .service
                .call("SearchItems", &(attrs,))
                .map_err(|e| format!("Secret Service SearchItems failed: {e}"))?;

            let mut results = Vec::new();
            for item_path in unlocked {
                if let Ok(item_proxy) =
                    Proxy::new(&self.conn, SERVICE_BUS_NAME, item_path.as_str(), ITEM_IFACE)
                {
                    if let Ok(item_attrs) =
                        item_proxy.get_property::<HashMap<String, String>>("Attributes")
                    {
                        if let Some(key) = item_attrs.get("key") {
                            let mut sref = SecretRef::new(namespace, key);
                            if let Ok(label) = item_proxy.get_property::<String>("Label") {
                                sref.description = Some(label);
                            }
                            results.push(sref);
                        }
                    }
                }
            }
            Ok(results)
        }
    }

    impl Drop for SecretServiceSession {
        fn drop(&mut self) {
            if let Ok(session_proxy) = Proxy::new(
                &self.conn,
                SERVICE_BUS_NAME,
                self.session_path.as_str(),
                SESSION_IFACE,
            ) {
                let _: Result<(), _> = session_proxy.call("Close", &());
            }
        }
    }

    pub fn is_unlocked() -> bool {
        SecretServiceSession::connect_unlocked().is_ok()
    }

    pub fn set_secret(sref: &SecretRef, val: &SecretValue) -> Result<(), String> {
        let session = SecretServiceSession::connect_unlocked()?;
        session.set_secret(sref, val)
    }

    pub fn get_secret(sref: &SecretRef) -> Result<Option<SecretValue>, String> {
        let session = SecretServiceSession::connect_unlocked()?;
        session.get_secret(sref)
    }

    pub fn delete_secret(sref: &SecretRef) -> Result<bool, String> {
        let session = SecretServiceSession::connect_unlocked()?;
        session.delete_secret(sref)
    }

    pub fn list_secrets(namespace: &str) -> Result<Vec<SecretRef>, String> {
        let session = SecretServiceSession::connect_unlocked()?;
        session.list_secrets(namespace)
    }
}

/// Linux SecretStore provider supporting FreeDesktop Secret Service D-Bus with Argon2id encrypted file fallback.
#[derive(Debug, Clone)]
pub struct LinuxSecretStore {
    use_dbus: bool,
    fallback_vault: Result<EncryptedFileVault, String>,
}

impl LinuxSecretStore {
    /// Creates a new Linux secret store locking in D-Bus vs. local keyfile-backed encrypted vault
    /// at initialization time to prevent silent split-brain secret storage.
    #[must_use]
    pub fn new(vault_path: PathBuf) -> Self {
        let use_dbus = Self::is_secret_service_available();
        let fallback_vault = EncryptedFileVault::new_with_local_keyfile(vault_path).map_err(|e| {
            tracing::error!(
                error = %e,
                "Failed initializing local keyfile vault; refusing silent fallback to legacy machine-key vault"
            );
            format!("Failed initializing local keyfile vault: {e}")
        });
        Self {
            use_dbus,
            fallback_vault,
        }
    }

    fn vault(&self) -> Result<&EncryptedFileVault, AppError> {
        self.fallback_vault
            .as_ref()
            .map_err(|msg| AppError::platform(msg.clone()))
    }

    /// Checks if a D-Bus session bus socket exists and exposes an unlocked FreeDesktop Secret Service collection.
    #[must_use]
    pub fn is_secret_service_available() -> bool {
        let has_bus = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            .map(|a| !a.is_empty())
            .unwrap_or(false)
            || {
                #[cfg(target_os = "linux")]
                {
                    // SAFETY: `libc::getuid()` takes no pointers and always succeeds returning the real UID.
                    let uid = unsafe { libc::getuid() };
                    Path::new(&format!("/run/user/{uid}/bus")).exists()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    false
                }
            };

        if !has_bus {
            return false;
        }

        #[cfg(target_os = "linux")]
        {
            dbus_secret_service::is_unlocked()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

impl SecretStorePort for LinuxSecretStore {
    fn provider_name(&self) -> &'static str {
        if self.use_dbus {
            "linux_secret_service"
        } else {
            "linux_encrypted_vault"
        }
    }

    fn set_secret(&self, secret_ref: &SecretRef, value: &SecretValue) -> Result<(), AppError> {
        #[cfg(target_os = "linux")]
        if self.use_dbus {
            return dbus_secret_service::set_secret(secret_ref, value)
                .map_err(AppError::permission_denied);
        }
        self.vault()?.set_secret(secret_ref, value)
    }

    fn get_secret(&self, secret_ref: &SecretRef) -> Result<Option<SecretValue>, AppError> {
        #[cfg(target_os = "linux")]
        if self.use_dbus {
            return dbus_secret_service::get_secret(secret_ref)
                .map_err(AppError::permission_denied);
        }
        self.vault()?.get_secret(secret_ref)
    }

    fn delete_secret(&self, secret_ref: &SecretRef) -> Result<bool, AppError> {
        #[cfg(target_os = "linux")]
        if self.use_dbus {
            return dbus_secret_service::delete_secret(secret_ref)
                .map_err(AppError::permission_denied);
        }
        self.vault()?.delete_secret(secret_ref)
    }

    fn list_secrets(&self, namespace: &str) -> Result<Vec<SecretRef>, AppError> {
        #[cfg(target_os = "linux")]
        if self.use_dbus {
            return dbus_secret_service::list_secrets(namespace)
                .map_err(AppError::permission_denied);
        }
        self.vault()?.list_secrets(namespace)
    }

    fn check_health(&self) -> Result<SecretStoreHealth, AppError> {
        let (is_available, details) = if self.use_dbus {
            (
                true,
                "FreeDesktop Secret Service D-Bus session active & unlocked".to_string(),
            )
        } else if let Err(ref err) = self.fallback_vault {
            (false, err.clone())
        } else {
            (
                true,
                "Headless / locked keyring Linux mode: Argon2id + AES-256-GCM encrypted vault active"
                    .to_string(),
            )
        };

        Ok(SecretStoreHealth {
            provider_name: self.provider_name().to_string(),
            is_available,
            is_system_vault: self.use_dbus,
            details: Some(details),
        })
    }
}
