//! Native Windows Credential Manager SecretStore provider.

use locops_core::domain::app_error::AppError;
use locops_core::domain::secrets::{SecretRef, SecretStoreHealth, SecretValue};
use locops_core::ports::secrets::SecretStorePort;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredEnumerateW, CredFree, CredReadW, CredWriteW, CREDENTIALW,
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
};
use zeroize::Zeroizing;

/// Helper to convert a string to a null-terminated UTF-16 wide string.
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Helper to convert a null-terminated UTF-16 wide pointer to a Rust String.
///
/// # Safety
/// `ptr` must be either null or point to a valid NUL-terminated UTF-16 buffer that remains
/// readable until the terminating NUL element.
unsafe fn wide_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: Caller guarantees `ptr` is non-null and NUL-terminated.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` stops before the NUL terminator, so `ptr..ptr+len` is initialized and readable.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

const CRED_MAX_BLOB: usize = 2560;
const CHUNK_SIZE: usize = 2400;
const MAX_SECRET_BYTES: usize = 65_536;
const MAX_CHUNKS: usize = MAX_SECRET_BYTES.div_ceil(CHUNK_SIZE);
const CHUNK_MANIFEST_PREFIX: &[u8] = b"LOCOPS_CHUNKED_V1:";
const CHUNK_KEY_MARKER: &str = "#chunk-";

/// Windows native Credential Manager store backed by OS DPAPI.
#[derive(Debug, Clone, Default)]
pub struct WindowsCredentialStore;

impl WindowsCredentialStore {
    /// Creates a new Windows Credential Manager store.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// Builds the target credential name with the standard LocOps prefix.
    #[must_use]
    pub fn target_name(namespace: &str, key: &str) -> String {
        format!("LocOps:{namespace}/{key}")
    }

    fn write_raw_cred(target_name: &str, bytes: &[u8]) -> Result<(), AppError> {
        if bytes.len() > CRED_MAX_BLOB {
            return Err(AppError::validation(format!(
                "Credential blob '{}' exceeds Windows limit of {CRED_MAX_BLOB} bytes",
                target_name
            )));
        }

        let mut target_name_w = to_wide_null(target_name);
        let mut user_name_w = to_wide_null("LocOps");

        // SAFETY: `CREDENTIALW` is a C ABI POD struct of integers and pointers; all-zero is a valid initial state.
        let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = target_name_w.as_mut_ptr();
        cred.CredentialBlobSize = bytes.len() as u32;
        cred.CredentialBlob = if bytes.is_empty() {
            std::ptr::null_mut()
        } else {
            bytes.as_ptr() as *mut u8
        };
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        cred.UserName = user_name_w.as_mut_ptr();

        // SAFETY: `cred` and its wide-string/blob buffers live across the synchronous `CredWriteW` call.
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            // SAFETY: Safe to read calling thread's Win32 last error immediately after failed Win32 API call.
            let err = unsafe { GetLastError() };
            return Err(AppError::platform(format!(
                "Failed to write credential '{target_name}' to Windows Credential Manager: error code {err}"
            )));
        }
        Ok(())
    }

    fn read_raw_cred(target_name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, AppError> {
        let target_name_w = to_wide_null(target_name);

        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
        // SAFETY: `target_name_w` is NUL-terminated UTF-16 and `cred_ptr` receives the allocated `CREDENTIALW`.
        let ok = unsafe { CredReadW(target_name_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };

        if ok == 0 {
            // SAFETY: Safe to read calling thread's Win32 last error immediately after failed Win32 API call.
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(AppError::platform(format!(
                "Failed to read credential '{target_name}' from Windows Credential Manager: error code {err}"
            )));
        }

        if cred_ptr.is_null() {
            return Ok(None);
        }

        // SAFETY: `CredReadW` succeeded and returned a non-null `cred_ptr`; we guard zero-length or
        // null `CredentialBlob` before forming a slice, zeroize the native blob buffer, and free `cred_ptr` with `CredFree`.
        let bytes = unsafe {
            let size = (*cred_ptr).CredentialBlobSize as usize;
            let blob_ptr = (*cred_ptr).CredentialBlob;
            let bytes = if size == 0 || blob_ptr.is_null() {
                Zeroizing::new(Vec::new())
            } else {
                let copy = Zeroizing::new(std::slice::from_raw_parts(blob_ptr, size).to_vec());
                std::ptr::write_bytes(blob_ptr, 0, size);
                copy
            };
            CredFree(cred_ptr as *mut _);
            bytes
        };

        Ok(Some(bytes))
    }

    fn delete_raw_cred(target_name: &str) -> Result<bool, AppError> {
        let target_name_w = to_wide_null(target_name);

        // SAFETY: `target_name_w` is a NUL-terminated UTF-16 pointer passed synchronously to `CredDeleteW`.
        let ok = unsafe { CredDeleteW(target_name_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            // SAFETY: Safe to read calling thread's Win32 last error immediately after failed Win32 API call.
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(false);
            }
            return Err(AppError::platform(format!(
                "Failed to delete credential '{target_name}' from Windows Credential Manager: error code {err}"
            )));
        }

        Ok(true)
    }

    fn cleanup_chunks(base_target: &str, max_expected: usize) {
        let mut idx = 0usize;
        while idx < max_expected || idx < 64 {
            let chunk_target = format!("{base_target}{CHUNK_KEY_MARKER}{idx}");
            match Self::delete_raw_cred(&chunk_target) {
                Ok(true) => {}
                _ if idx >= max_expected => break,
                _ => {}
            }
            idx += 1;
        }
    }
}

impl SecretStorePort for WindowsCredentialStore {
    fn provider_name(&self) -> &'static str {
        "windows_credential_manager"
    }

    fn set_secret(&self, secret_ref: &SecretRef, value: &SecretValue) -> Result<(), AppError> {
        let target_name = Self::target_name(&secret_ref.namespace, &secret_ref.key);
        let bytes = value.expose_bytes();
        if bytes.len() > MAX_SECRET_BYTES {
            return Err(AppError::validation(format!(
                "Secret '{}' exceeds maximum supported size of {MAX_SECRET_BYTES} bytes",
                secret_ref.to_uri()
            )));
        }

        // Determine if an older chunked secret existed so stale chunks get cleaned up
        let previous_chunk_count = Self::read_raw_cred(&target_name)
            .ok()
            .flatten()
            .and_then(|raw| {
                raw.strip_prefix(CHUNK_MANIFEST_PREFIX)
                    .and_then(|rest| std::str::from_utf8(rest).ok())
                    .and_then(|s| s.parse::<usize>().ok())
            })
            .unwrap_or(0);

        if bytes.len() <= CRED_MAX_BLOB && !bytes.starts_with(CHUNK_MANIFEST_PREFIX) {
            Self::write_raw_cred(&target_name, bytes)?;
            if previous_chunk_count > 0 {
                Self::cleanup_chunks(&target_name, previous_chunk_count);
            }
            return Ok(());
        }

        let chunks: Vec<&[u8]> = bytes.chunks(CHUNK_SIZE).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let chunk_target = format!("{target_name}{CHUNK_KEY_MARKER}{idx}");
            if let Err(err) = Self::write_raw_cred(&chunk_target, chunk) {
                Self::cleanup_chunks(&target_name, idx);
                return Err(err);
            }
        }

        let manifest = format!("LOCOPS_CHUNKED_V1:{}", chunks.len());
        Self::write_raw_cred(&target_name, manifest.as_bytes())?;

        if previous_chunk_count > chunks.len() {
            for idx in chunks.len()..previous_chunk_count {
                let _ = Self::delete_raw_cred(&format!("{target_name}{CHUNK_KEY_MARKER}{idx}"));
            }
        }

        Ok(())
    }

    fn get_secret(&self, secret_ref: &SecretRef) -> Result<Option<SecretValue>, AppError> {
        let target_name = Self::target_name(&secret_ref.namespace, &secret_ref.key);
        let Some(raw) = Self::read_raw_cred(&target_name)? else {
            return Ok(None);
        };

        if let Some(count_bytes) = raw.strip_prefix(CHUNK_MANIFEST_PREFIX) {
            let count_str = std::str::from_utf8(count_bytes).map_err(|_| {
                AppError::platform(format!(
                    "Corrupt chunk manifest encoding for '{target_name}'"
                ))
            })?;
            let count: usize = count_str.parse().map_err(|_| {
                AppError::platform(format!(
                    "Invalid chunk count in manifest for '{target_name}'"
                ))
            })?;
            if count == 0 || count > MAX_CHUNKS {
                return Err(AppError::platform(format!(
                    "Out-of-bounds chunk count {count} in manifest for '{target_name}'"
                )));
            }
            let mut combined = Zeroizing::new(Vec::new());
            for idx in 0..count {
                let chunk_target = format!("{target_name}{CHUNK_KEY_MARKER}{idx}");
                let chunk = Self::read_raw_cred(&chunk_target)?.ok_or_else(|| {
                    AppError::platform(format!(
                        "Missing credential chunk {idx}/{count} for '{target_name}'"
                    ))
                })?;
                combined.extend_from_slice(&chunk);
            }
            return Ok(Some(SecretValue::from_bytes(std::mem::take(
                &mut *combined,
            ))));
        }

        Ok(Some(SecretValue::from_bytes(raw.to_vec())))
    }

    fn delete_secret(&self, secret_ref: &SecretRef) -> Result<bool, AppError> {
        let target_name = Self::target_name(&secret_ref.namespace, &secret_ref.key);
        let chunk_count = Self::read_raw_cred(&target_name)
            .ok()
            .flatten()
            .and_then(|raw| {
                raw.strip_prefix(CHUNK_MANIFEST_PREFIX)
                    .and_then(|rest| std::str::from_utf8(rest).ok())
                    .and_then(|s| s.parse::<usize>().ok())
            })
            .unwrap_or(0);

        let deleted = Self::delete_raw_cred(&target_name)?;
        if chunk_count > 0 {
            Self::cleanup_chunks(&target_name, chunk_count);
        }
        Ok(deleted)
    }

    fn list_secrets(&self, namespace: &str) -> Result<Vec<SecretRef>, AppError> {
        let filter = format!("LocOps:{namespace}/*");
        let filter_w = to_wide_null(&filter);

        let mut count: u32 = 0;
        let mut creds_ptr: *mut *mut CREDENTIALW = std::ptr::null_mut();

        // SAFETY: `filter_w` is NUL-terminated UTF-16; `CredEnumerateW` populates `count` and `creds_ptr`.
        let ok = unsafe { CredEnumerateW(filter_w.as_ptr(), 0, &mut count, &mut creds_ptr) };
        if ok == 0 {
            // SAFETY: Safe to read calling thread's Win32 last error immediately after failed Win32 API call.
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(Vec::new());
            }
            return Err(AppError::platform(format!(
                "Failed to enumerate credentials for namespace '{namespace}': error code {err}"
            )));
        }

        let mut results = Vec::with_capacity(count as usize);
        if !creds_ptr.is_null() {
            // SAFETY: `CredEnumerateW` returned `count` valid pointers at `creds_ptr`; we scrub
            // each native `CredentialBlob` buffer before freeing the enumeration once via `CredFree`.
            unsafe {
                for i in 0..count as usize {
                    let cred = *creds_ptr.add(i);
                    if !cred.is_null() {
                        let size = (*cred).CredentialBlobSize as usize;
                        let blob_ptr = (*cred).CredentialBlob;
                        if size > 0 && !blob_ptr.is_null() {
                            std::ptr::write_bytes(blob_ptr, 0, size);
                        }
                        let target_name = wide_to_string((*cred).TargetName);
                        if let Some(rest) = target_name.strip_prefix("LocOps:") {
                            if let Some((ns, key)) = rest.split_once('/') {
                                if ns == namespace && !key.contains(CHUNK_KEY_MARKER) {
                                    results.push(SecretRef::new(ns, key));
                                }
                            }
                        }
                    }
                }
                CredFree(creds_ptr as *mut _);
            }
        }

        Ok(results)
    }

    fn check_health(&self) -> Result<SecretStoreHealth, AppError> {
        Ok(SecretStoreHealth {
            provider_name: self.provider_name().to_string(),
            is_available: true,
            is_system_vault: true,
            details: Some("Windows Credential Manager with DPAPI protection active".to_string()),
        })
    }
}
