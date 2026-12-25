//! Encrypted file-based SecretStore vault using Argon2id KDF (V2) and AES-256-GCM.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use locops_core::domain::app_error::AppError;
use locops_core::domain::secrets::{SecretRef, SecretStoreHealth, SecretValue};
use locops_core::ports::secrets::SecretStorePort;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const VAULT_MAGIC_V1: &[u8; 16] = b"LOCOPS_VAULT_V1\0";
pub const VAULT_MAGIC_V2: &[u8; 16] = b"LOCOPS_VAULT_V2\0";
const SALT_SIZE: usize = 16;
const NONCE_SIZE: usize = 12;
const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

#[derive(Clone)]
enum KeyMaterial {
    /// Direct 256-bit key (used for V2 Argon2id KDF and legacy V1 fallback read compatibility).
    Raw32(Arc<Zeroizing<[u8; 32]>>),
    /// User/system passphrase material processed strictly via V2 Argon2id KDF.
    Passphrase(Arc<Zeroizing<Vec<u8>>>),
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Raw32(_) => f.write_str("KeyMaterial::Raw32([REDACTED])"),
            Self::Passphrase(_) => f.write_str("KeyMaterial::Passphrase([REDACTED])"),
        }
    }
}

impl KeyMaterial {
    fn as_kdf_input(&self) -> &[u8] {
        match self {
            Self::Raw32(k) => &k[..],
            Self::Passphrase(p) => &p[..],
        }
    }

    fn legacy_v1_key(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Raw32(k) => Some(k),
            Self::Passphrase(_) => None,
        }
    }
}

/// Serializable record stored within the encrypted file payload.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredRecord {
    namespace: String,
    key: String,
    description: Option<String>,
    created_at_epoch_s: u64,
    payload: Vec<u8>,
}

impl std::fmt::Debug for StoredRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredRecord")
            .field("namespace", &self.namespace)
            .field("key", &self.key)
            .field("payload", &"[REDACTED]")
            .finish()
    }
}

/// Fallback file-based secret vault protected by Argon2id + AES-256-GCM authenticated encryption.
#[derive(Clone)]
pub struct EncryptedFileVault {
    vault_path: PathBuf,
    key_material: KeyMaterial,
    lock: Arc<RwLock<()>>,
}

impl std::fmt::Debug for EncryptedFileVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedFileVault")
            .field("vault_path", &self.vault_path)
            .field("key_material", &self.key_material)
            .finish()
    }
}

impl EncryptedFileVault {
    /// Creates a new encrypted vault at `vault_path` using a 256-bit key seed (writes V2 Argon2id,
    /// and transparently reads legacy V1 vaults for seamless migration).
    #[must_use]
    pub fn new(vault_path: PathBuf, key: [u8; 32]) -> Self {
        Self {
            vault_path,
            key_material: KeyMaterial::Raw32(Arc::new(Zeroizing::new(key))),
            lock: Arc::new(RwLock::new(())),
        }
    }

    /// Creates a new encrypted vault backed by a passphrase stretched via Argon2id + random 16-byte salt.
    #[must_use]
    pub fn new_with_passphrase(vault_path: PathBuf, passphrase: &[u8]) -> Self {
        Self {
            vault_path,
            key_material: KeyMaterial::Passphrase(Arc::new(Zeroizing::new(passphrase.to_vec()))),
            lock: Arc::new(RwLock::new(())),
        }
    }

    /// Creates a new encrypted vault backed by a high-entropy random 256-bit local keyfile
    /// stored adjacent to `vault_path` (`.key`) with `0o600` / restricted ACL permissions.
    pub fn new_with_local_keyfile(vault_path: PathBuf) -> Result<Self, AppError> {
        let key_path = vault_path.with_extension("key");
        let mut key = Zeroizing::new([0u8; 32]);

        if let Ok(meta) = fs::symlink_metadata(&key_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(AppError::permission_denied(format!(
                    "Vault keyfile '{}' must be a regular non-symlink file",
                    key_path.display()
                )));
            }
            let raw = Zeroizing::new(Self::read_restricted_file(&key_path)?);
            if raw.len() != 32 {
                return Err(AppError::platform(format!(
                    "Invalid vault keyfile length at '{}' (expected 32 bytes, got {})",
                    key_path.display(),
                    raw.len()
                )));
            }
            key.copy_from_slice(&raw);
        } else {
            if let Some(parent) = key_path.parent() {
                if !parent.exists() {
                    fs::create_dir_all(parent).map_err(|e| {
                        AppError::platform(format!(
                            "Failed creating vault key directory '{}': {e}",
                            parent.display()
                        ))
                    })?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                }
            }
            OsRng.fill_bytes(&mut key[..]);
            let tmp_key_path = Self::unique_temp_path(&key_path, "keytmp");
            Self::write_restricted_file(&tmp_key_path, &key[..])?;
            fs::rename(&tmp_key_path, &key_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_key_path);
                AppError::platform(format!(
                    "Failed committing vault keyfile '{}': {e}",
                    key_path.display()
                ))
            })?;
        }

        Ok(Self::new(vault_path, *key))
    }

    /// Creates a legacy machine-bound encrypted vault (low entropy; retained only for test/legacy migration).
    #[must_use]
    pub fn new_with_machine_key(vault_path: PathBuf) -> Self {
        tracing::warn!(
            vault = %vault_path.display(),
            "Using machine-bound fallback vault key derivation; prefer OS SecretStore or new_with_local_keyfile"
        );
        let key = Self::derive_machine_key();
        Self::new(vault_path, key)
    }

    /// Derives a 256-bit master key seed bound to the local machine and user context.
    #[must_use]
    pub fn derive_machine_key() -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"locops-vault-machine-key-v1:");

        #[cfg(target_os = "windows")]
        {
            let username = std::env::var("USERNAME").unwrap_or_else(|_| "default_user".to_string());
            let computer =
                std::env::var("COMPUTERNAME").unwrap_or_else(|_| "default_host".to_string());
            hasher.update(username.as_bytes());
            hasher.update(b":");
            hasher.update(computer.as_bytes());
        }

        #[cfg(not(target_os = "windows"))]
        {
            let machine_id = fs::read_to_string("/etc/machine-id")
                .or_else(|_| fs::read_to_string("/var/lib/dbus/machine-id"))
                .unwrap_or_else(|_| "generic_linux_machine".to_string());
            let user = std::env::var("USER").unwrap_or_else(|_| "default_user".to_string());
            hasher.update(machine_id.trim().as_bytes());
            hasher.update(b":");
            hasher.update(user.as_bytes());
        }

        let result = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&result);
        key
    }

    fn unique_temp_path(base: &Path, suffix: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let parent = base.parent().unwrap_or_else(|| Path::new("."));
        let stem = base.file_name().and_then(|n| n.to_str()).unwrap_or("vault");
        parent.join(format!(".{stem}.{hex}.{suffix}"))
    }

    fn read_restricted_file(path: &Path) -> Result<Vec<u8>, AppError> {
        const MAX_VAULT_FILE_BYTES: u64 = 4 * 1024 * 1024;

        let meta = fs::symlink_metadata(path).map_err(|e| {
            AppError::platform(format!("Failed inspecting file {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(AppError::platform(format!(
                "Refusing non-regular or symlink vault file {}",
                path.display()
            )));
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(AppError::platform(format!(
                    "Refusing reparse-point vault file {}",
                    path.display()
                )));
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(path).map_err(|e| {
            AppError::platform(format!("Failed reading file {}: {e}", path.display()))
        })?;
        let mut out = Vec::new();
        let mut limited = std::io::Read::take(file, MAX_VAULT_FILE_BYTES + 1);
        std::io::Read::read_to_end(&mut limited, &mut out).map_err(|e| {
            AppError::platform(format!("Failed reading bytes from {}: {e}", path.display()))
        })?;
        if (out.len() as u64) > MAX_VAULT_FILE_BYTES {
            return Err(AppError::platform(format!(
                "Vault file {} exceeds maximum allowed size ({MAX_VAULT_FILE_BYTES} bytes)",
                path.display()
            )));
        }
        Ok(out)
    }

    fn derive_v2_key(input: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, AppError> {
        let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(32))
            .map_err(|e| AppError::platform(format!("Invalid Argon2id parameters: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(input, salt, &mut out[..])
            .map_err(|e| AppError::platform(format!("Argon2id key derivation failed: {e}")))?;
        Ok(out)
    }

    /// Decrypts and reads all stored records from disk (supporting V2 Argon2id + AAD and legacy V1 migration).
    fn load_records(&self) -> Result<HashMap<String, StoredRecord>, AppError> {
        if !self.vault_path.exists() {
            return Ok(HashMap::new());
        }

        let raw_data = Self::read_restricted_file(&self.vault_path)?;

        if raw_data.len() < VAULT_MAGIC_V1.len() + NONCE_SIZE {
            return Err(AppError::platform("Corrupt vault file: invalid file size"));
        }

        let magic = &raw_data[..16];
        let mut decrypted = if magic == VAULT_MAGIC_V2 {
            let min_len = VAULT_MAGIC_V2.len() + SALT_SIZE + NONCE_SIZE;
            if raw_data.len() < min_len {
                return Err(AppError::platform(
                    "Corrupt V2 vault file: truncated header",
                ));
            }
            let header = &raw_data[..VAULT_MAGIC_V2.len() + SALT_SIZE];
            let salt = &raw_data[VAULT_MAGIC_V2.len()..VAULT_MAGIC_V2.len() + SALT_SIZE];
            let nonce_bytes = &raw_data
                [VAULT_MAGIC_V2.len() + SALT_SIZE..VAULT_MAGIC_V2.len() + SALT_SIZE + NONCE_SIZE];
            let ciphertext = &raw_data[min_len..];
            let aes_key = Self::derive_v2_key(self.key_material.as_kdf_input(), salt)?;
            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key[..]));
            let nonce = Nonce::from_slice(nonce_bytes);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext,
                        aad: header,
                    },
                )
                .map_err(|_| {
                    AppError::permission_denied(
                        "Vault decryption failed: authentication tag mismatch or wrong key",
                    )
                })?
        } else if magic == VAULT_MAGIC_V1 {
            let raw_key = self.key_material.legacy_v1_key().ok_or_else(|| {
                AppError::permission_denied(
                    "Legacy V1 vault cannot be opened with V2 passphrase-only handle",
                )
            })?;
            let nonce_bytes = &raw_data[VAULT_MAGIC_V1.len()..VAULT_MAGIC_V1.len() + NONCE_SIZE];
            let ciphertext = &raw_data[VAULT_MAGIC_V1.len() + NONCE_SIZE..];
            let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&raw_key[..]));
            let nonce = Nonce::from_slice(nonce_bytes);
            cipher.decrypt(nonce, ciphertext).map_err(|_| {
                AppError::permission_denied(
                    "Vault decryption failed: authentication tag mismatch or wrong key",
                )
            })?
        } else {
            return Err(AppError::platform("Invalid vault file magic header"));
        };

        let records: HashMap<String, StoredRecord> =
            serde_json::from_slice(&decrypted).map_err(|e| {
                decrypted.zeroize();
                AppError::platform(format!("Failed to parse decrypted vault payload: {e}"))
            })?;

        decrypted.zeroize();
        Ok(records)
    }

    /// Encrypts and writes all records to disk atomically in V2 Argon2id + AAD format (`0o600` on Unix).
    fn save_records(&self, records: &HashMap<String, StoredRecord>) -> Result<(), AppError> {
        let parent = self.vault_path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| {
                AppError::platform(format!(
                    "Failed to create vault directory {}: {e}",
                    parent.display()
                ))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let mut json_bytes = serde_json::to_vec(records)
            .map_err(|e| AppError::platform(format!("Failed to serialize vault records: {e}")))?;

        let mut salt = [0u8; SALT_SIZE];
        OsRng.fill_bytes(&mut salt);

        let mut nonce_bytes = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce_bytes);

        let mut header = [0u8; 16 + SALT_SIZE];
        header[..16].copy_from_slice(VAULT_MAGIC_V2);
        header[16..].copy_from_slice(&salt);

        let aes_key = Self::derive_v2_key(self.key_material.as_kdf_input(), &salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key[..]));
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: json_bytes.as_ref(),
                    aad: &header,
                },
            )
            .map_err(|e| {
                json_bytes.zeroize();
                AppError::platform(format!("Vault encryption error: {e}"))
            })?;

        json_bytes.zeroize();

        let mut file_payload = Vec::with_capacity(header.len() + NONCE_SIZE + ciphertext.len());
        file_payload.extend_from_slice(&header);
        file_payload.extend_from_slice(&nonce_bytes);
        file_payload.extend_from_slice(&ciphertext);

        let temp_path = Self::unique_temp_path(&self.vault_path, "tmp");
        Self::write_restricted_file(&temp_path, &file_payload)?;
        file_payload.zeroize();

        fs::rename(&temp_path, &self.vault_path).map_err(|e| {
            let _ = fs::remove_file(&temp_path);
            AppError::platform(format!(
                "Failed to atomically commit vault file {}: {e}",
                self.vault_path.display()
            ))
        })?;

        Ok(())
    }

    fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            #[cfg(target_os = "linux")]
            opts.custom_flags(libc::O_NOFOLLOW);

            let mut file = opts.open(path).map_err(|e| {
                AppError::platform(format!(
                    "Failed to create vault file {}: {e}",
                    path.display()
                ))
            })?;
            file.write_all(bytes).map_err(|e| {
                AppError::platform(format!("Failed writing vault file {}: {e}", path.display()))
            })?;
            file.sync_all().map_err(|e| {
                AppError::platform(format!("Failed syncing vault file {}: {e}", path.display()))
            })?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                AppError::platform(format!(
                    "Failed enforcing 0600 permissions on {}: {e}",
                    path.display()
                ))
            })?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            #[cfg(target_os = "windows")]
            {
                Self::write_restricted_file_windows(path, bytes)
            }
            #[cfg(not(target_os = "windows"))]
            {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|e| {
                        AppError::platform(format!(
                            "Failed to create vault file {}: {e}",
                            path.display()
                        ))
                    })?;
                file.write_all(bytes).map_err(|e| {
                    AppError::platform(format!("Failed writing vault file {}: {e}", path.display()))
                })?;
                file.sync_all().map_err(|e| {
                    AppError::platform(format!("Failed syncing vault file {}: {e}", path.display()))
                })?;
                Ok(())
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn write_restricted_file_windows(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::MetadataExt;
        use std::os::windows::io::{FromRawHandle, RawHandle};
        use windows_sys::Win32::Foundation::{
            CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, GENERIC_WRITE, HANDLE,
            INVALID_HANDLE_VALUE,
        };
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
            TOKEN_USER,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_OPEN_REPARSE_POINT,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(ancestor) {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(AppError::validation(format!(
                        "Refusing reparse point/symlink path '{}'",
                        ancestor.display()
                    )));
                }
            }
        }

        let user_sid = {
            let mut token: HANDLE = std::ptr::null_mut();
            // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
                || token.is_null()
            {
                return Err(AppError::platform(format!(
                    "OpenProcessToken failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let mut needed = 0u32;
            // SAFETY: Probing `TOKEN_USER` buffer size.
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            }
            // SAFETY: Safe thread-local last error read.
            let err = unsafe { GetLastError() };
            if err != ERROR_INSUFFICIENT_BUFFER || needed == 0 {
                // SAFETY: Close valid token handle.
                unsafe { CloseHandle(token) };
                return Err(AppError::platform(format!(
                    "GetTokenInformation size probe failed: Win32 error {err}"
                )));
            }
            let mut buf = vec![0u8; needed as usize];
            // SAFETY: `buf` holds `needed` bytes for `TOKEN_USER`.
            let ok = unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buf.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            };
            // SAFETY: Always close token handle.
            unsafe { CloseHandle(token) };
            if ok == 0 {
                return Err(AppError::platform(format!(
                    "GetTokenInformation failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            // SAFETY: `buf` holds initialized `TOKEN_USER`.
            let tu = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
            let mut sid_pwstr: *mut u16 = std::ptr::null_mut();
            // SAFETY: `tu.User.Sid` points inside `buf`; `sid_pwstr` freed with `LocalFree`.
            if unsafe { ConvertSidToStringSidW(tu.User.Sid, &mut sid_pwstr) } == 0
                || sid_pwstr.is_null()
            {
                return Err(AppError::platform(format!(
                    "ConvertSidToStringSidW failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let mut len = 0usize;
            // SAFETY: `sid_pwstr` is NUL-terminated UTF-16.
            while unsafe { *sid_pwstr.add(len) } != 0 {
                len += 1;
            }
            // SAFETY: Slice stops before NUL terminator.
            let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_pwstr, len) });
            // SAFETY: Matches `ConvertSidToStringSidW` allocation.
            unsafe { LocalFree(sid_pwstr.cast()) };
            s
        };

        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})");
        let sddl_w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let path_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();

        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated UTF-16; `sd` freed via `LocalFree` after `CreateFileW`.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
            || sd.is_null()
        {
            return Err(AppError::platform(format!(
                "Failed converting vault SDDL: {}",
                std::io::Error::last_os_error()
            )));
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        // SAFETY: `path_w` and `sa` are valid; `share_mode = 0` prevents concurrent external reads/writes.
        let handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: Free `sd` immediately.
        unsafe { LocalFree(sd) };

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(AppError::platform(format!(
                "Failed creating restricted vault file {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }

        // SAFETY: `handle` is an exclusive valid Win32 file handle owned by `file`.
        let mut file = unsafe { fs::File::from_raw_handle(handle as RawHandle) };
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(AppError::platform(format!(
                "Failed writing vault file {}: {e}",
                path.display()
            )));
        }
        Ok(())
    }

    fn record_key(namespace: &str, key: &str) -> String {
        format!("{namespace}/{key}")
    }
}

impl SecretStorePort for EncryptedFileVault {
    fn provider_name(&self) -> &'static str {
        "encrypted_file_vault"
    }

    fn set_secret(&self, secret_ref: &SecretRef, value: &SecretValue) -> Result<(), AppError> {
        let _guard = self
            .lock
            .write()
            .map_err(|e| AppError::platform(format!("Vault write lock failed: {e}")))?;

        let mut records = self.load_records()?;
        let composite_key = Self::record_key(&secret_ref.namespace, &secret_ref.key);

        records.insert(
            composite_key,
            StoredRecord {
                namespace: secret_ref.namespace.clone(),
                key: secret_ref.key.clone(),
                description: secret_ref.description.clone(),
                created_at_epoch_s: secret_ref.created_at_epoch_s,
                payload: value.expose_bytes().to_vec(),
            },
        );

        self.save_records(&records)
    }

    fn get_secret(&self, secret_ref: &SecretRef) -> Result<Option<SecretValue>, AppError> {
        let _guard = self
            .lock
            .read()
            .map_err(|e| AppError::platform(format!("Vault read lock failed: {e}")))?;

        let records = self.load_records()?;
        let composite_key = Self::record_key(&secret_ref.namespace, &secret_ref.key);

        if let Some(record) = records.get(&composite_key) {
            Ok(Some(SecretValue::from_bytes(record.payload.clone())))
        } else {
            Ok(None)
        }
    }

    fn delete_secret(&self, secret_ref: &SecretRef) -> Result<bool, AppError> {
        let _guard = self
            .lock
            .write()
            .map_err(|e| AppError::platform(format!("Vault write lock failed: {e}")))?;

        let mut records = self.load_records()?;
        let composite_key = Self::record_key(&secret_ref.namespace, &secret_ref.key);

        if records.remove(&composite_key).is_some() {
            self.save_records(&records)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn list_secrets(&self, namespace: &str) -> Result<Vec<SecretRef>, AppError> {
        let _guard = self
            .lock
            .read()
            .map_err(|e| AppError::platform(format!("Vault read lock failed: {e}")))?;

        let records = self.load_records()?;
        let results = records
            .values()
            .filter(|r| r.namespace == namespace)
            .map(|r| {
                let mut sref = SecretRef::new(&r.namespace, &r.key);
                sref.description = r.description.clone();
                sref.created_at_epoch_s = r.created_at_epoch_s;
                sref
            })
            .collect();

        Ok(results)
    }

    fn check_health(&self) -> Result<SecretStoreHealth, AppError> {
        let is_available = self.load_records().is_ok();

        Ok(SecretStoreHealth {
            provider_name: self.provider_name().to_string(),
            is_available,
            is_system_vault: false,
            details: Some(format!(
                "Argon2id + AES-256-GCM encrypted file vault at {}",
                self.vault_path.display()
            )),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_v1_vault_seamless_migration_to_v2() {
        let dir = tempdir().expect("tempdir");
        let vault_path = dir.path().join("legacy.vault");
        let key = [7u8; 32];

        // Synthesize a legacy V1 vault payload directly
        let mut records = HashMap::new();
        records.insert(
            "tls/legacy_key".to_string(),
            StoredRecord {
                namespace: "tls".to_string(),
                key: "legacy_key".to_string(),
                description: None,
                created_at_epoch_s: 1_700_000_000,
                payload: b"legacy-pem-secret".to_vec(),
            },
        );
        let json_bytes = serde_json::to_vec(&records).expect("serialize");
        let nonce_bytes = [3u8; NONCE_SIZE];
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), json_bytes.as_ref())
            .expect("encrypt v1");

        let mut v1_blob = Vec::new();
        v1_blob.extend_from_slice(VAULT_MAGIC_V1);
        v1_blob.extend_from_slice(&nonce_bytes);
        v1_blob.extend_from_slice(&ciphertext);
        fs::write(&vault_path, &v1_blob).expect("write v1 vault");

        // Open with EncryptedFileVault and verify legacy secret is readable
        let vault = EncryptedFileVault::new(vault_path.clone(), key);
        let loaded = vault
            .get_secret(&SecretRef::new("tls", "legacy_key"))
            .expect("load v1")
            .expect("must exist");
        assert_eq!(loaded.expose_str().unwrap(), "legacy-pem-secret");

        // Save another secret and verify file upgrades to V2 Argon2id while keeping both secrets
        vault
            .set_secret(
                &SecretRef::new("tls", "new_key"),
                &SecretValue::from_str("v2-pem-secret"),
            )
            .expect("save v2");

        let upgraded = fs::read(&vault_path).expect("read upgraded vault");
        assert!(upgraded.starts_with(VAULT_MAGIC_V2));
        assert_eq!(
            vault
                .get_secret(&SecretRef::new("tls", "legacy_key"))
                .unwrap()
                .unwrap()
                .expose_str()
                .unwrap(),
            "legacy-pem-secret"
        );
        assert_eq!(
            vault
                .get_secret(&SecretRef::new("tls", "new_key"))
                .unwrap()
                .unwrap()
                .expose_str()
                .unwrap(),
            "v2-pem-secret"
        );

        // Tampering with V2 salt/header must fail AEAD AAD check
        let mut tampered = upgraded;
        tampered[VAULT_MAGIC_V2.len()] ^= 0x01;
        fs::write(&vault_path, &tampered).expect("write header tampered");
        assert!(
            vault.get_secret(&SecretRef::new("tls", "new_key")).is_err(),
            "Tampered V2 AAD header/salt must fail decryption"
        );
    }

    #[test]
    fn test_local_keyfile_vault_persistence_and_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let vault_path = dir.path().join("local_key_vault.enc");

        let vault1 =
            EncryptedFileVault::new_with_local_keyfile(vault_path.clone()).expect("init vault 1");
        let sref = SecretRef::new("tls", "local_key");
        vault1
            .set_secret(&sref, &SecretValue::from_str("random-keyfile-secret"))
            .expect("set secret");

        let key_path = vault_path.with_extension("key");
        assert!(key_path.exists());

        // Re-opening must reload the same generated keyfile cleanly
        let vault2 =
            EncryptedFileVault::new_with_local_keyfile(vault_path).expect("reload vault 2");
        assert_eq!(
            vault2
                .get_secret(&sref)
                .unwrap()
                .unwrap()
                .expose_str()
                .unwrap(),
            "random-keyfile-secret"
        );
    }

    #[test]
    fn test_local_keyfile_rejects_bad_length_and_symlink() {
        let dir = tempdir().expect("tempdir");
        let vault_path = dir.path().join("bad_len_vault.enc");
        let key_path = vault_path.with_extension("key");
        fs::write(&key_path, vec![0xAB; 16]).expect("write short key");

        let err = EncryptedFileVault::new_with_local_keyfile(vault_path)
            .expect_err("16-byte keyfile must fail");
        assert!(err.to_string().contains("expected 32 bytes"));

        #[cfg(unix)]
        {
            let vault_sym = dir.path().join("sym_vault.enc");
            let sym_key = vault_sym.with_extension("key");
            let real_key = dir.path().join("real.key");
            fs::write(&real_key, [0x42u8; 32]).unwrap();
            std::os::unix::fs::symlink(&real_key, &sym_key).unwrap();
            let sym_err = EncryptedFileVault::new_with_local_keyfile(vault_sym)
                .expect_err("symlink keyfile must fail");
            assert!(sym_err.to_string().contains("non-symlink"));
        }
    }

    #[test]
    fn test_vault_debug_redacts_key_material_and_passphrase() {
        let vault = EncryptedFileVault::new_with_passphrase(
            PathBuf::from("dummy.enc"),
            b"super-secret-passphrase-abc",
        );
        let dbg = format!("{vault:?}");
        assert!(!dbg.contains("super-secret-passphrase-abc"));
        assert!(dbg.contains("[REDACTED]"));

        let record = StoredRecord {
            namespace: "tls".into(),
            key: "k1".into(),
            description: None,
            created_at_epoch_s: 1,
            payload: b"PRIVATE_KEY_MATERIAL".to_vec(),
        };
        let rec_dbg = format!("{record:?}");
        assert!(!rec_dbg.contains("PRIVATE_KEY_MATERIAL"));
        assert!(rec_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn test_vault_rejects_oversized_file() {
        let dir = tempdir().expect("tempdir");
        let vault_path = dir.path().join("huge.enc");
        fs::write(&vault_path, vec![b'X'; (4 * 1024 * 1024) + 128]).unwrap();
        let vault = EncryptedFileVault::new_with_passphrase(vault_path, b"test-passphrase-12345");
        let err = vault
            .get_secret(&SecretRef::new("ns", "k"))
            .expect_err("oversized vault must be rejected");
        assert!(err.to_string().contains("exceeds maximum allowed size"));
    }
}
