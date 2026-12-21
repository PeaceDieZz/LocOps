//! Caller authorization and session token verification for privileged helper IPC.

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

/// Generates a cryptographically strong 256-bit (`OsRng`) session token
/// encoded as 64 lowercase hexadecimal characters.
#[must_use]
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    bytes.zeroize();
    hex
}

/// Constant-time string equality check to defend against timing attacks on token verification.
#[must_use]
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verifies whether the presented session token matches the expected authorization token.
#[must_use]
pub fn verify_session_token(expected: &str, presented: &str) -> bool {
    if expected.is_empty() || presented.is_empty() {
        return false;
    }
    constant_time_eq(expected, presented)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_session_token_uniqueness() {
        let t1 = generate_session_token();
        let t2 = generate_session_token();
        assert_ne!(t1, t2);
        assert_eq!(t1.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq("secret_token_123", "secret_token_123"));
        assert!(!constant_time_eq("secret_token_123", "secret_token_456"));
        assert!(!constant_time_eq("short", "longer_token"));
    }

    #[test]
    fn test_verify_session_token() {
        let token = generate_session_token();
        assert!(verify_session_token(&token, &token));
        assert!(!verify_session_token(&token, "wrong_token"));
        assert!(!verify_session_token("", ""));
    }
}
