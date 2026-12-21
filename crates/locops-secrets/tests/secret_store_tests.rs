use std::fs;

use locops_core::domain::secrets::{SecretRef, SecretValue};
use locops_core::ports::secrets::SecretStorePort;
use locops_secrets::{EncryptedFileVault, InMemorySecretStore};
use tempfile::tempdir;

#[test]
fn test_in_memory_secret_store_crud() {
    let store = InMemorySecretStore::new();

    let ref_tls = SecretRef::new("tls", "cloudflare_token").with_description("DNS challenge token");
    let ref_dns = SecretRef::new("dns", "duckdns_token");

    let val_tls = SecretValue::from_str("sk_live_1234567890abcdef");
    let val_dns = SecretValue::from_str("duckdns_secret_token_999");

    // Initially absent
    assert_eq!(store.get_secret(&ref_tls).unwrap(), None);

    // Store secrets
    store.set_secret(&ref_tls, &val_tls).unwrap();
    store.set_secret(&ref_dns, &val_dns).unwrap();

    // Retrieve and verify
    let retrieved = store.get_secret(&ref_tls).unwrap().expect("should exist");
    assert_eq!(retrieved.expose_str().unwrap(), "sk_live_1234567890abcdef");

    // List by namespace
    let tls_list = store.list_secrets("tls").unwrap();
    assert_eq!(tls_list.len(), 1);
    assert_eq!(tls_list[0].key, "cloudflare_token");

    let dns_list = store.list_secrets("dns").unwrap();
    assert_eq!(dns_list.len(), 1);
    assert_eq!(dns_list[0].key, "duckdns_token");

    let other_list = store.list_secrets("unknown").unwrap();
    assert!(other_list.is_empty());

    // Health check
    let health = store.check_health().unwrap();
    assert!(health.is_available);
    assert_eq!(health.provider_name, "in_memory");

    // Delete
    assert!(store.delete_secret(&ref_tls).unwrap());
    assert!(!store.delete_secret(&ref_tls).unwrap());
    assert_eq!(store.get_secret(&ref_tls).unwrap(), None);
}

#[test]
fn test_fallback_vault_encryption_and_tamper_detection() {
    let temp = tempdir().expect("create temp dir");
    let vault_path = temp.path().join("secrets.vault");

    let test_key = [42u8; 32];
    let vault = EncryptedFileVault::new(vault_path.clone(), test_key);

    let sref = SecretRef::new("auth", "upstream_bearer").with_description("Proxy auth header");
    let sensitive_payload = "super-secret-auth-token-xyz-123456";
    let val = SecretValue::from_str(sensitive_payload);

    // Write secret to vault
    vault.set_secret(&sref, &val).unwrap();

    // Verify raw file on disk does NOT contain plaintext
    let raw_file = fs::read(&vault_path).expect("vault file must exist");
    let raw_text = String::from_utf8_lossy(&raw_file);
    assert!(
        !raw_text.contains(sensitive_payload),
        "Plaintext secret must never appear in raw disk storage!"
    );

    // Verify retrieval succeeds
    let loaded = vault.get_secret(&sref).unwrap().expect("secret must load");
    assert_eq!(loaded.expose_str().unwrap(), sensitive_payload);

    // List secrets
    let list = vault.list_secrets("auth").unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].key, "upstream_bearer");

    // Health check
    let health = vault.check_health().unwrap();
    assert!(health.is_available);
    assert_eq!(health.provider_name, "encrypted_file_vault");

    // Tamper test: flip a byte in the ciphertext payload
    let mut tampered_file = raw_file.clone();
    let last_idx = tampered_file.len() - 1;
    tampered_file[last_idx] ^= 0xFF;
    fs::write(&vault_path, &tampered_file).expect("write tampered file");

    let tamper_res = vault.get_secret(&sref);
    assert!(
        tamper_res.is_err(),
        "Tampered ciphertext must fail authenticated AEAD decryption!"
    );
}

#[cfg(target_os = "windows")]
struct CredCleanupGuard<'a> {
    store: &'a locops_secrets::WindowsCredentialStore,
    sref: SecretRef,
}

#[cfg(target_os = "windows")]
impl Drop for CredCleanupGuard<'_> {
    fn drop(&mut self) {
        let _ = self.store.delete_secret(&self.sref);
    }
}

#[cfg(target_os = "windows")]
#[test]
fn test_windows_credential_store_crud() {
    use locops_secrets::WindowsCredentialStore;

    let store = WindowsCredentialStore::new();
    let sref = SecretRef::new("locops_test", "win_cred_probe");
    let _guard = CredCleanupGuard {
        store: &store,
        sref: sref.clone(),
    };
    let sval = SecretValue::from_str("windows-credential-test-payload-123");

    // Set secret in Windows Credential Manager
    store
        .set_secret(&sref, &sval)
        .expect("CredWriteW should succeed");

    // Read back
    let read_back = store.get_secret(&sref).expect("CredReadW should succeed");
    assert!(read_back.is_some());
    assert_eq!(
        read_back.unwrap().expose_str().unwrap(),
        "windows-credential-test-payload-123"
    );

    // List
    let list = store
        .list_secrets("locops_test")
        .expect("CredEnumerateW should succeed");
    assert!(list.iter().any(|r| r.key == "win_cred_probe"));

    // Health check
    let health = store.check_health().expect("health check should succeed");
    assert!(health.is_available);
    assert!(health.is_system_vault);

    // Delete
    let deleted = store
        .delete_secret(&sref)
        .expect("CredDeleteW should succeed");
    assert!(deleted);

    // Confirm deletion
    let after_delete = store.get_secret(&sref).expect("CredReadW after delete");
    assert_eq!(after_delete, None);
}

#[cfg(target_os = "windows")]
#[test]
fn test_windows_credential_store_large_chunked_secret() {
    use locops_secrets::WindowsCredentialStore;

    let store = WindowsCredentialStore::new();
    let sref = SecretRef::new("locops_test", "win_large_rsa4096");
    let _guard = CredCleanupGuard {
        store: &store,
        sref: sref.clone(),
    };
    let large_payload = "MIIJ_RSA4096_CHUNK_TEST_".repeat(145); // > 2560 bytes (~3480 B)
    let sval = SecretValue::from_str(&large_payload);

    store
        .set_secret(&sref, &sval)
        .expect("Chunked CredWriteW should succeed for >2560 B secrets");

    let loaded = store
        .get_secret(&sref)
        .expect("Chunked CredReadW")
        .expect("must exist");
    assert_eq!(loaded.expose_str().unwrap(), large_payload);

    // Logical listing must expose the key once without exposing internal #chunk- entries
    let listed = store.list_secrets("locops_test").expect("list");
    assert_eq!(
        listed
            .iter()
            .filter(|r| r.key == "win_large_rsa4096")
            .count(),
        1
    );
    assert!(!listed.iter().any(|r| r.key.contains("#chunk-")));

    assert!(store.delete_secret(&sref).expect("delete chunked"));
    assert_eq!(store.get_secret(&sref).expect("after delete"), None);
}

#[cfg(target_os = "windows")]
#[test]
fn test_windows_credential_store_overwrite_shrink_cleans_chunks_and_enforces_max_size() {
    use locops_secrets::WindowsCredentialStore;

    let store = WindowsCredentialStore::new();
    let sref = SecretRef::new("locops_test", "win_shrink_chunk_probe");
    let _guard = CredCleanupGuard {
        store: &store,
        sref: sref.clone(),
    };

    // 1. Store a >2560 B chunked secret first
    let big = "A".repeat(3200);
    store
        .set_secret(&sref, &SecretValue::from_str(&big))
        .expect("store chunked secret");

    // 2. Overwrite with a small unchunked secret and verify stale chunks were purged
    store
        .set_secret(&sref, &SecretValue::from_str("tiny-secret"))
        .expect("overwrite with short secret");
    let loaded = store
        .get_secret(&sref)
        .expect("read back")
        .expect("must exist");
    assert_eq!(loaded.expose_str().unwrap(), "tiny-secret");

    let listed = store.list_secrets("locops_test").expect("list");
    assert!(!listed.iter().any(|r| r.key.contains("#chunk-")));

    // 3. Reject oversized (> 64 KiB) secret fail-closed
    let oversized = vec![b'X'; 65_537];
    assert!(store
        .set_secret(&sref, &SecretValue::from_bytes(oversized))
        .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_secret_store_crud() {
    use locops_secrets::LinuxSecretStore;

    let temp = tempdir().expect("create temp dir");
    let vault_path = temp.path().join("linux_test_vault.enc");

    let store = LinuxSecretStore::new(vault_path);
    let sref = SecretRef::new("locops_test", "linux_probe");
    let sval = SecretValue::from_str("linux-secret-test-payload-456");

    // Set secret
    store
        .set_secret(&sref, &sval)
        .expect("Linux store set should succeed");

    // Read back
    let read_back = store
        .get_secret(&sref)
        .expect("Linux store get should succeed");
    assert!(read_back.is_some());
    assert_eq!(
        read_back.unwrap().expose_str().unwrap(),
        "linux-secret-test-payload-456"
    );

    // List
    let list = store
        .list_secrets("locops_test")
        .expect("Linux store list should succeed");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].key, "linux_probe");

    // Health check
    let health = store.check_health().expect("health check should succeed");
    assert!(health.is_available);

    // Delete
    assert!(store.delete_secret(&sref).expect("delete should succeed"));
    assert_eq!(store.get_secret(&sref).expect("get after delete"), None);
}

#[test]
fn test_service_secret_delivery_service_workflow() {
    use locops_core::domain::app_error::AppError;
    use locops_core::domain::helper::{
        DeliveredSecretSnapshot, PrivilegedOperation, PrivilegedRequest, PrivilegedResponse,
        HELPER_PROTOCOL_VERSION,
    };
    use locops_core::domain::platform::PlatformKind;
    use locops_core::ports::helper::{HelperHealth, PrivilegedHelperPort};
    use locops_secrets::ServiceSecretDeliveryService;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    struct TestHelperDouble {
        store: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl PrivilegedHelperPort for TestHelperDouble {
        fn execute(&self, request: &PrivilegedRequest) -> Result<PrivilegedResponse, AppError> {
            match &request.operation {
                PrivilegedOperation::ServiceSecretDeliver {
                    service_name,
                    secret_id,
                    env_var_name,
                    payload,
                } => {
                    let mut lock = self.store.lock().unwrap();
                    let key = format!("{service_name}/{secret_id}");
                    lock.insert(key, payload.clone());

                    let snapshot = DeliveredSecretSnapshot {
                        service_name: service_name.clone(),
                        secret_id: secret_id.clone(),
                        target_path: format!("/secrets/{service_name}/{secret_id}"),
                        exists: true,
                        payload_sha256: Some("testhash123".to_string()),
                        env_var_name: env_var_name.clone(),
                    };

                    Ok(PrivilegedResponse::success(
                        request.id,
                        None,
                        Some(serde_json::to_value(snapshot).unwrap()),
                    ))
                }
                PrivilegedOperation::ServiceSecretRevoke {
                    service_name,
                    secret_id,
                } => {
                    let mut lock = self.store.lock().unwrap();
                    let key = format!("{service_name}/{secret_id}");
                    let removed = lock.remove(&key).is_some();

                    Ok(PrivilegedResponse::success(
                        request.id,
                        None,
                        Some(serde_json::json!({ "revoked": removed })),
                    ))
                }
                PrivilegedOperation::ServiceSecretQuery {
                    service_name,
                    secret_id,
                } => {
                    let lock = self.store.lock().unwrap();
                    let key = format!("{service_name}/{secret_id}");
                    let exists = lock.contains_key(&key);

                    let snapshot = DeliveredSecretSnapshot {
                        service_name: service_name.clone(),
                        secret_id: secret_id.clone(),
                        target_path: format!("/secrets/{service_name}/{secret_id}"),
                        exists,
                        payload_sha256: if exists {
                            Some("testhash123".to_string())
                        } else {
                            None
                        },
                        env_var_name: None,
                    };

                    Ok(PrivilegedResponse::success(
                        request.id,
                        None,
                        Some(serde_json::to_value(snapshot).unwrap()),
                    ))
                }
                _ => Ok(PrivilegedResponse::success(request.id, None, None)),
            }
        }

        fn check_health(&self) -> Result<HelperHealth, AppError> {
            Ok(HelperHealth {
                protocol_version: HELPER_PROTOCOL_VERSION,
                is_elevated: true,
                platform: PlatformKind::Windows,
            })
        }
    }

    let secret_store = Arc::new(InMemorySecretStore::new());
    let helper = Arc::new(TestHelperDouble {
        store: Mutex::new(HashMap::new()),
    });

    let sref = SecretRef::new("tls", "wildcard_token");
    let sval = SecretValue::from_str("cf_api_secret_key_9999");
    secret_store.set_secret(&sref, &sval).unwrap();

    let delivery_service =
        ServiceSecretDeliveryService::new(secret_store, helper, "test-session-token");

    // Deliver
    let snapshot = delivery_service
        .deliver_service_secret("caddy", &sref, Some("CLOUDFLARE_API_TOKEN"))
        .expect("delivery should succeed");
    assert!(snapshot.exists);
    assert_eq!(snapshot.secret_id, "wildcard_token");
    assert_eq!(
        snapshot.env_var_name.as_deref(),
        Some("CLOUDFLARE_API_TOKEN")
    );

    // Query
    let queried = delivery_service
        .query_service_secret("caddy", "wildcard_token")
        .expect("query should succeed");
    assert!(queried.exists);

    // Revoke
    let revoked = delivery_service
        .revoke_service_secret("caddy", "wildcard_token")
        .expect("revoke should succeed");
    assert!(revoked);

    // Query after revoke
    let queried_after = delivery_service
        .query_service_secret("caddy", "wildcard_token")
        .expect("query after revoke should succeed");
    assert!(!queried_after.exists);
}

#[test]
fn test_vault_v2_argon2id_passphrase_magic_and_permissions() {
    use locops_secrets::VAULT_MAGIC_V2;

    let temp = tempdir().expect("create temp dir");
    let vault_path = temp.path().join("vault_v2.enc");

    let vault = EncryptedFileVault::new_with_passphrase(
        vault_path.clone(),
        b"correct-horse-battery-staple",
    );
    let sref = SecretRef::new("tls", "cert_v2");
    vault
        .set_secret(&sref, &SecretValue::from_str("argon2id-protected-key"))
        .expect("set secret v2");

    let raw = fs::read(&vault_path).expect("vault v2 bytes");
    assert!(
        raw.starts_with(VAULT_MAGIC_V2),
        "Vault must use V2 magic header"
    );

    // Wrong passphrase must fail decryption
    let wrong = EncryptedFileVault::new_with_passphrase(vault_path.clone(), b"wrong-passphrase");
    assert!(wrong.get_secret(&sref).is_err());

    // Correct passphrase succeeds
    let loaded = vault
        .get_secret(&sref)
        .expect("get v2")
        .expect("secret present");
    assert_eq!(loaded.expose_str().unwrap(), "argon2id-protected-key");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&vault_path)
            .expect("vault metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "Vault file mode must be 0o600 on Unix");
    }
}
