//! Authenticated Argon2id + AES-256-GCM encryption and SHA-256 integrity helpers
//! for opted-in encrypted secret exports in LocOps backups (LOC-0071).

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use locops_core::domain::app_error::AppError;
use locops_core::domain::backup::{
    BackupPayload, EncryptedSecretsEnvelope, MIN_BACKUP_PASSPHRASE_LEN,
};
use locops_core::domain::models::HeaderDirection;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Supported format version for `EncryptedSecretsEnvelope`.
pub const BACKUP_SECRETS_FORMAT_VERSION: u32 = 1;
/// Algorithm identifier stored in encrypted backup envelopes.
pub const BACKUP_SECRETS_ALGORITHM: &str = "argon2id-aes256gcm-v1";

const ARGON2_M_COST_KIB: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;

// Bounds to guard against untrusted KDF DoS parameters upon import decryption.
const MIN_KDF_MEMORY_KIB: u32 = 4_096;
const MAX_KDF_MEMORY_KIB: u32 = 262_144;
const MIN_KDF_ITERATIONS: u32 = 1;
const MAX_KDF_ITERATIONS: u32 = 10;
const MIN_KDF_PARALLELISM: u32 = 1;
const MAX_KDF_PARALLELISM: u32 = 8;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// Decrypted private key entry for a custom imported TLS certificate.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BackupTlsKeySecret {
    pub cert_id: String,
    pub fingerprint_sha256: String,
    pub private_key_pem: String,
}

impl fmt::Debug for BackupTlsKeySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupTlsKeySecret")
            .field("cert_id", &self.cert_id)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("private_key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Decrypted sensitive custom route header value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BackupRouteHeaderSecret {
    pub route_id: String,
    pub header_name: String,
    #[zeroize(skip)]
    pub direction: HeaderDirection,
    pub value: String,
}

impl fmt::Debug for BackupRouteHeaderSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupRouteHeaderSecret")
            .field("route_id", &self.route_id)
            .field("header_name", &self.header_name)
            .field("direction", &self.direction)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Inner secret payload protected inside `EncryptedSecretsEnvelope`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BackupSecretsPayload {
    pub tls_private_keys: Vec<BackupTlsKeySecret>,
    pub sensitive_route_headers: Vec<BackupRouteHeaderSecret>,
}

impl fmt::Debug for BackupSecretsPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupSecretsPayload")
            .field("tls_private_keys_count", &self.tls_private_keys.len())
            .field(
                "sensitive_route_headers_count",
                &self.sensitive_route_headers.len(),
            )
            .finish()
    }
}

/// Generates a cryptographically random 128-bit lowercase hex session ID using `OsRng`.
#[must_use]
pub fn generate_backup_session_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes_to_lower_hex(&bytes)
}

/// Validates user-supplied passphrase complexity for encrypted secret backup export.
pub fn validate_backup_passphrase(passphrase: &str) -> Result<(), AppError> {
    if passphrase.trim().is_empty() || passphrase.chars().count() < MIN_BACKUP_PASSPHRASE_LEN {
        return Err(AppError::validation(format!(
            "Backup encryption passphrase must contain at least {MIN_BACKUP_PASSPHRASE_LEN} characters"
        )));
    }
    Ok(())
}

/// Computes deterministic lowercase hex SHA-256 checksum over canonical JSON of `BackupPayload`.
pub fn compute_canonical_payload_sha256(payload: &BackupPayload) -> Result<String, AppError> {
    let bytes = serde_json::to_vec(payload)
        .map_err(|e| AppError::internal(format!("Failed serializing backup payload hash: {e}")))?;
    let digest = Sha256::digest(&bytes);
    Ok(bytes_to_lower_hex(&digest))
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, AppError> {
    let bytes = input.trim().as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(AppError::validation(
            "Malformed Base64 data in backup secret envelope",
        ));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let pad_len = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad_len > 2 || (pad_len > 0 && !is_last) {
            return Err(AppError::validation(
                "Invalid Base64 padding in backup secret envelope",
            ));
        }

        let v0 = decode_b64_char(chunk[0])
            .ok_or_else(|| AppError::validation("Invalid Base64 character in secret envelope"))?
            as u32;
        let v1 = decode_b64_char(chunk[1])
            .ok_or_else(|| AppError::validation("Invalid Base64 character in secret envelope"))?
            as u32;
        let v2 = if chunk[2] == b'=' {
            0
        } else {
            decode_b64_char(chunk[2]).ok_or_else(|| {
                AppError::validation("Invalid Base64 character in secret envelope")
            })? as u32
        };
        let v3 = if chunk[3] == b'=' {
            0
        } else {
            decode_b64_char(chunk[3]).ok_or_else(|| {
                AppError::validation("Invalid Base64 character in secret envelope")
            })? as u32
        };

        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
    }

    Ok(out)
}

/// Builds domain-separated Authenticated Associated Data (AAD) binding the encrypted envelope
/// to its parent bundle's schema version and creation timestamp.
#[must_use]
pub fn build_backup_secrets_aad(schema_version: u32, created_at_epoch_s: u64) -> Vec<u8> {
    format!("locops-backup-secrets-v1|schema={schema_version}|created={created_at_epoch_s}")
        .into_bytes()
}

fn derive_backup_key(
    passphrase: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>, AppError> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|e| AppError::internal(format!("Invalid Argon2id KDF parameters: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| AppError::internal(format!("Argon2id key derivation failed: {e}")))?;
    Ok(key)
}

/// Encrypts `BackupSecretsPayload` with a caller passphrase using Argon2id + AES-256-GCM + AAD binding.
pub fn encrypt_backup_secrets(
    payload: &BackupSecretsPayload,
    passphrase: &str,
    schema_version: u32,
    created_at_epoch_s: u64,
) -> Result<EncryptedSecretsEnvelope, AppError> {
    validate_backup_passphrase(passphrase)?;

    let plaintext = Zeroizing::new(serde_json::to_vec(payload).map_err(|e| {
        AppError::internal(format!("Failed serializing backup secrets payload: {e}"))
    })?);

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key_bytes = derive_backup_key(
        passphrase.as_bytes(),
        &salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key_bytes));
    let aad = build_backup_secrets_aad(schema_version, created_at_epoch_s);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext[..],
                aad: &aad,
            },
        )
        .map_err(|e| AppError::internal(format!("Failed encrypting backup secrets: {e}")))?;

    Ok(EncryptedSecretsEnvelope {
        format_version: BACKUP_SECRETS_FORMAT_VERSION,
        algorithm: BACKUP_SECRETS_ALGORITHM.to_string(),
        kdf_memory_kib: ARGON2_M_COST_KIB,
        kdf_iterations: ARGON2_T_COST,
        kdf_parallelism: ARGON2_P_COST,
        salt_b64: base64_encode(&salt),
        nonce_b64: base64_encode(&nonce_bytes),
        ciphertext_b64: base64_encode(&ciphertext),
        tls_key_count: payload.tls_private_keys.len(),
        sensitive_header_count: payload.sensitive_route_headers.len(),
    })
}

/// Decrypts and authenticates an `EncryptedSecretsEnvelope` using the caller passphrase and AAD.
pub fn decrypt_backup_secrets(
    envelope: &EncryptedSecretsEnvelope,
    passphrase: &str,
    schema_version: u32,
    created_at_epoch_s: u64,
) -> Result<BackupSecretsPayload, AppError> {
    if passphrase.trim().is_empty() {
        return Err(AppError::validation(
            "Passphrase is required to unlock encrypted secrets",
        ));
    }
    if envelope.format_version != BACKUP_SECRETS_FORMAT_VERSION {
        return Err(AppError::validation(format!(
            "Unsupported encrypted secrets format version {}",
            envelope.format_version
        )));
    }
    if envelope.algorithm != BACKUP_SECRETS_ALGORITHM {
        return Err(AppError::validation(format!(
            "Unsupported encrypted secrets algorithm '{}'",
            envelope.algorithm
        )));
    }
    if !(MIN_KDF_MEMORY_KIB..=MAX_KDF_MEMORY_KIB).contains(&envelope.kdf_memory_kib)
        || !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&envelope.kdf_iterations)
        || !(MIN_KDF_PARALLELISM..=MAX_KDF_PARALLELISM).contains(&envelope.kdf_parallelism)
    {
        return Err(AppError::validation(
            "Encrypted secrets KDF parameters fall outside safe bounds",
        ));
    }

    let salt = base64_decode(&envelope.salt_b64)?;
    if salt.len() != SALT_LEN {
        return Err(AppError::validation(
            "Invalid Argon2 salt length in secret envelope",
        ));
    }
    let nonce_bytes = base64_decode(&envelope.nonce_b64)?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(AppError::validation(
            "Invalid AES-GCM nonce length in secret envelope",
        ));
    }
    let ciphertext = base64_decode(&envelope.ciphertext_b64)?;
    if ciphertext.len() < 16 {
        return Err(AppError::validation(
            "Truncated AES-GCM ciphertext in secret envelope",
        ));
    }

    let key_bytes = derive_backup_key(
        passphrase.as_bytes(),
        &salt,
        envelope.kdf_memory_kib,
        envelope.kdf_iterations,
        envelope.kdf_parallelism,
    )?;

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*key_bytes));
    let aad = build_backup_secrets_aad(schema_version, created_at_epoch_s);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                AppError::validation("Incorrect passphrase or tampered encrypted secrets envelope")
            })?,
    );

    let parsed: BackupSecretsPayload = serde_json::from_slice(&plaintext).map_err(|e| {
        AppError::validation(format!("Malformed decrypted backup secrets payload: {e}"))
    })?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_secrets() -> BackupSecretsPayload {
        BackupSecretsPayload {
            tls_private_keys: vec![BackupTlsKeySecret {
                cert_id: "cert-1".to_string(),
                fingerprint_sha256: "AA:BB:CC".to_string(),
                private_key_pem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"
                    .to_string(),
            }],
            sensitive_route_headers: vec![BackupRouteHeaderSecret {
                route_id: "route-1".to_string(),
                header_name: "Authorization".to_string(),
                direction: HeaderDirection::Request,
                value: "Bearer super-secret-token".to_string(),
            }],
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_aad_binding() {
        let secrets = sample_secrets();
        let passphrase = "correct-horse-battery-staple-99";
        let envelope = encrypt_backup_secrets(&secrets, passphrase, 1, 1_700_000_123).unwrap();
        assert_eq!(envelope.tls_key_count, 1);
        assert_eq!(envelope.sensitive_header_count, 1);

        let serialized = serde_json::to_string(&envelope).unwrap();
        assert!(!serialized.contains("SECRET"));
        assert!(!serialized.contains("super-secret-token"));

        let decrypted = decrypt_backup_secrets(&envelope, passphrase, 1, 1_700_000_123).unwrap();
        assert_eq!(decrypted, secrets);

        // Wrong passphrase must fail
        assert!(
            decrypt_backup_secrets(&envelope, "wrong-passphrase-1234", 1, 1_700_000_123).is_err()
        );

        // Modified timestamp or schema_version (AAD mismatch) must fail
        assert!(decrypt_backup_secrets(&envelope, passphrase, 1, 1_700_000_999).is_err());
        assert!(decrypt_backup_secrets(&envelope, passphrase, 2, 1_700_000_123).is_err());
    }

    #[test]
    fn rejects_short_passphrase_and_out_of_bounds_kdf() {
        let secrets = sample_secrets();
        assert!(encrypt_backup_secrets(&secrets, "short123", 1, 100).is_err());

        let base = encrypt_backup_secrets(&secrets, "valid-passphrase-1234", 1, 100).unwrap();

        let mut high_mem = base.clone();
        high_mem.kdf_memory_kib = 999_999; // Exceeds MAX_KDF_MEMORY_KIB
        assert!(decrypt_backup_secrets(&high_mem, "valid-passphrase-1234", 1, 100).is_err());

        let mut high_iter = base.clone();
        high_iter.kdf_iterations = MAX_KDF_ITERATIONS + 1;
        assert!(decrypt_backup_secrets(&high_iter, "valid-passphrase-1234", 1, 100).is_err());

        let mut zero_par = base.clone();
        zero_par.kdf_parallelism = 0;
        assert!(decrypt_backup_secrets(&zero_par, "valid-passphrase-1234", 1, 100).is_err());

        let mut bad_b64 = base.clone();
        bad_b64.ciphertext_b64 = "not!valid!b64".to_string();
        assert!(decrypt_backup_secrets(&bad_b64, "valid-passphrase-1234", 1, 100).is_err());

        let mut short_ct = base;
        short_ct.ciphertext_b64 = base64_encode(&[1, 2, 3]);
        assert!(decrypt_backup_secrets(&short_ct, "valid-passphrase-1234", 1, 100).is_err());
    }

    #[test]
    fn detects_tampered_ciphertext() {
        let secrets = sample_secrets();
        let passphrase = "valid-passphrase-1234";
        let mut envelope = encrypt_backup_secrets(&secrets, passphrase, 1, 500).unwrap();
        let mut bytes = base64_decode(&envelope.ciphertext_b64).unwrap();
        bytes[0] ^= 0xFF;
        envelope.ciphertext_b64 = base64_encode(&bytes);

        assert!(decrypt_backup_secrets(&envelope, passphrase, 1, 500).is_err());
    }
}
