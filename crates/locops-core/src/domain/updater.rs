//! Pure domain contracts and validators for signed in-app application updates (LOC-0082).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::domain::app_error::AppError;

/// Maximum allowed length for a configured updater endpoint URL or public key.
pub const MAX_UPDATER_CONFIG_VALUE_LEN: usize = 1024;

/// Installation / distribution mechanism of the running LocOps executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistributionMode {
    InstalledNsis,
    InstalledCustom,
    InstalledDeb,
    InstalledAppImage,
    Portable,
    DevBuild,
    Unknown,
}

impl DistributionMode {
    /// Returns `true` only for package formats supported by safe signed in-place updates.
    #[must_use]
    pub fn supports_in_place_update(&self) -> bool {
        matches!(
            self,
            Self::InstalledNsis
                | Self::InstalledCustom
                | Self::InstalledDeb
                | Self::InstalledAppImage
        )
    }
}

/// High-level state reported by the updater subsystem to the desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdaterStateKind {
    NotConfigured,
    Idle,
    UpdateAvailable,
    UpToDate,
    UnsupportedDistribution,
}

/// Sanitized metadata describing a cryptographically verifiable available update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AvailableUpdateInfo {
    pub version: String,
    pub current_version: String,
    pub pub_date: Option<String>,
    pub notes: Option<String>,
    pub target: String,
}

/// Complete updater status snapshot returned by `updater_get_status` and `updater_check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdaterStatusInfo {
    pub current_version: String,
    pub distribution_mode: DistributionMode,
    pub in_place_supported: bool,
    pub configured: bool,
    pub endpoint_display: Option<String>,
    pub check_on_startup: bool,
    pub last_checked_at: Option<String>,
    pub state: UpdaterStateKind,
    pub pending_update: Option<AvailableUpdateInfo>,
}

/// Incremental payload emitted on `updater://progress` while downloading an update package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDownloadProgress {
    pub event: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

fn is_forbidden_prod_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 0b0100_0000)
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

fn is_non_canonical_numeric_ipv4(unbracketed: &str) -> bool {
    if unbracketed.is_empty() || unbracketed.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    let last_label = unbracketed.rsplit('.').next().unwrap_or("");
    is_numeric_or_hex_label(last_label)
}

fn is_forbidden_prod_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_prod_ipv4(mapped);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

fn is_loopback_host(host_lower: &str) -> bool {
    if host_lower == "localhost" {
        return true;
    }
    let stripped = host_lower.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|m| m.is_loopback())
            }
        };
    }
    false
}

fn extract_authority_and_host(rest: &str) -> Result<(&str, &str), AppError> {
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(AppError::validation(
            "Updater endpoint URL is missing a host",
        ));
    }
    if authority.contains('@') {
        return Err(AppError::validation(
            "Updater endpoint URL cannot contain embedded credentials",
        ));
    }

    let host_only = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(AppError::validation(
                "Updater endpoint URL contains malformed IPv6 host",
            ));
        };
        let port_part = &authority[end_bracket + 1..];
        if !port_part.is_empty()
            && (!port_part.starts_with(':')
                || port_part[1..].is_empty()
                || port_part[1..].parse::<u16>().is_err())
        {
            return Err(AppError::validation(
                "Updater endpoint URL contains invalid port number",
            ));
        }
        &authority[..=end_bracket]
    } else if let Some(colon_idx) = authority.rfind(':') {
        let port_str = &authority[colon_idx + 1..];
        if port_str.is_empty() || port_str.parse::<u16>().is_err() {
            return Err(AppError::validation(
                "Updater endpoint URL contains invalid port number",
            ));
        }
        &authority[..colon_idx]
    } else {
        authority
    };

    if host_only.is_empty() {
        return Err(AppError::validation(
            "Updater endpoint URL is missing a host",
        ));
    }

    Ok((authority, host_only))
}

/// Validates a configured updater manifest URL, enforcing strict HTTPS and anti-SSRF host rules
/// in production while optionally allowing loopback (`127.0.0.1`/`localhost`) in debug/test runs.
pub fn validate_updater_endpoint_url(
    raw: &str,
    allow_http_loopback: bool,
) -> Result<String, AppError> {
    if raw.chars().any(char::is_control) {
        return Err(AppError::validation(
            "Updater endpoint URL cannot contain control characters",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("Updater endpoint URL cannot be empty"));
    }
    if trimmed.len() > MAX_UPDATER_CONFIG_VALUE_LEN || trimmed.chars().any(char::is_whitespace) {
        return Err(AppError::validation(
            "Updater endpoint URL exceeds length limit or contains invalid characters",
        ));
    }

    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        if !allow_http_loopback {
            return Err(AppError::validation(
                "Updater endpoint URL must use HTTPS in production builds",
            ));
        }
        ("http", r)
    } else {
        return Err(AppError::validation(
            "Updater endpoint URL must start with https://",
        ));
    };

    let (_authority, host_only) = extract_authority_and_host(rest)?;
    let host_lower = host_only.to_ascii_lowercase();
    let normalized_host = host_lower.trim_end_matches('.');
    let unbracketed = normalized_host
        .trim_start_matches('[')
        .trim_end_matches(']');

    if normalized_host.is_empty() || is_non_canonical_numeric_ipv4(unbracketed) {
        return Err(AppError::validation(
            "Updater endpoint URL cannot use non-canonical numeric IPv4 hostnames",
        ));
    }

    if scheme == "http" && !is_loopback_host(normalized_host) {
        return Err(AppError::validation(
            "Insecure HTTP updater endpoints are only permitted for loopback hosts during debug/tests",
        ));
    }

    if !allow_http_loopback {
        if normalized_host == "localhost" || normalized_host.ends_with(".localhost") {
            return Err(AppError::validation(
                "Updater endpoint URL cannot target localhost in production",
            ));
        }
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            let forbidden = match ip {
                IpAddr::V4(v4) => is_forbidden_prod_ipv4(v4),
                IpAddr::V6(v6) => is_forbidden_prod_ipv6(v6),
            };
            if forbidden {
                return Err(AppError::validation(
                    "Updater endpoint URL cannot target private, loopback, or unspecified IP addresses",
                ));
            }
        }
    }

    Ok(trimmed.to_string())
}

/// Extracts a privacy-safe `scheme://host[:port]` origin from an updater endpoint URL for UI display.
#[must_use]
pub fn sanitize_endpoint_display(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        let r = trimmed.strip_prefix("http://")?;
        ("http", r)
    };

    let (authority, _host) = extract_authority_and_host(rest).ok()?;
    Some(format!("{scheme}://{authority}"))
}

fn decode_standard_base64(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }

    let (chunks, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

/// Validates a Tauri minisign public key string (base64-wrapped `.pub` payload or raw 2-line minisign `.pub`),
/// rejecting empty values, invalid encoding, and secret/private key material.
pub fn validate_updater_pubkey(raw: &str) -> Result<(), AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::validation("Updater public key cannot be empty"));
    }
    if trimmed.len() > MAX_UPDATER_CONFIG_VALUE_LEN {
        return Err(AppError::validation(
            "Updater public key exceeds maximum length",
        ));
    }

    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY") || upper.contains("SECRET KEY") || upper.contains("ENCRYPTED")
    {
        return Err(AppError::validation(
            "Updater public key must not contain private or secret key material",
        ));
    }

    // Standard Tauri config stores base64(untrusted comment: ...\nRW...); also support raw 2-line minisign text
    let decoded_text = if trimmed.starts_with("untrusted comment:") {
        trimmed.to_string()
    } else {
        let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = decode_standard_base64(&cleaned).ok_or_else(|| {
            AppError::validation("Updater public key is not valid base64 minisign data")
        })?;
        String::from_utf8(bytes).map_err(|_| {
            AppError::validation("Updater public key payload is not valid UTF-8 minisign text")
        })?
    };

    let decoded_upper = decoded_text.to_ascii_uppercase();
    if decoded_upper.contains("SECRET KEY")
        || decoded_upper.contains("PRIVATE KEY")
        || decoded_upper.contains("ENCRYPTED")
    {
        return Err(AppError::validation(
            "Refusing secret or encrypted key in updater public key slot",
        ));
    }

    let mut lines = decoded_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty());
    let header = lines.next().unwrap_or("");
    let key_line = lines.next().unwrap_or("");

    if !header.starts_with("untrusted comment:") {
        return Err(AppError::validation(
            "Updater public key is missing minisign 'untrusted comment:' header",
        ));
    }
    if !key_line.starts_with("RW") || key_line.len() < 44 || lines.next().is_some() {
        return Err(AppError::validation(
            "Updater public key payload does not match Ed25519 minisign public key format",
        ));
    }
    let key_bytes = decode_standard_base64(key_line)
        .ok_or_else(|| AppError::validation("Updater public key inner line is not valid base64"))?;
    // Standard Ed25519 minisign public key: 2-byte alg ("Ed") + 8-byte key ID + 32-byte key = 42 bytes
    if key_bytes.len() != 42 || &key_bytes[..2] != b"Ed" {
        return Err(AppError::validation(
            "Updater public key inner binary payload must be a 42-byte Ed25519 minisign key",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TAURI_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IEUwNDRGMjkwRjg2MDhCRDAKUldUUWkyRDRrUEpFNEQ4SmdwcU5PaXl6R2ZRUUNvUnhIaVkwVUltV0NMaEx6VTkrWVhpT0ZqeEEK";

    #[test]
    fn distribution_mode_in_place_update_matrix() {
        assert!(DistributionMode::InstalledNsis.supports_in_place_update());
        assert!(DistributionMode::InstalledCustom.supports_in_place_update());
        assert!(DistributionMode::InstalledDeb.supports_in_place_update());
        assert!(DistributionMode::InstalledAppImage.supports_in_place_update());
        assert!(!DistributionMode::Portable.supports_in_place_update());
        assert!(!DistributionMode::DevBuild.supports_in_place_update());
        assert!(!DistributionMode::Unknown.supports_in_place_update());
    }

    #[test]
    fn endpoint_validation_enforces_https_and_blocks_ssrf_in_prod() {
        assert!(validate_updater_endpoint_url(
            "https://github.com/example/locops/releases/latest/download/latest.json",
            false
        )
        .is_ok());

        for bad in [
            "",
            "   ",
            "http://github.com/latest.json",
            "http://127.0.0.1:8080/latest.json",
            "https://localhost/latest.json",
            "https://localhost./latest.json",
            "https://127.0.0.1/latest.json",
            "https://2130706433/latest.json",
            "https://0x7f000001/latest.json",
            "https://0177.0.0.1/latest.json",
            "https://127.1/latest.json",
            "https://0.1.2.3/latest.json",
            "https://192.168.1.50/latest.json",
            "https://10.0.0.1/latest.json",
            "https://[::1]/latest.json",
            "https://user:pass@github.com/latest.json",
            "https://github.com/latest.json\n",
        ] {
            assert!(
                validate_updater_endpoint_url(bad, false).is_err(),
                "production mode must reject endpoint '{bad}'"
            );
        }

        // Loopback HTTP allowed only when explicitly enabled for debug/tests
        assert!(validate_updater_endpoint_url("http://127.0.0.1:3007/latest.json", true).is_ok());
        assert!(validate_updater_endpoint_url("http://localhost:8443/latest.json", true).is_ok());
        assert!(validate_updater_endpoint_url("http://example.com/latest.json", true).is_err());
    }

    #[test]
    fn endpoint_display_strips_paths_queries_and_credentials() {
        assert_eq!(
            sanitize_endpoint_display(
                "https://releases.locops.dev:8443/v1/windows-x86_64/latest.json?token=secret#frag"
            ),
            Some("https://releases.locops.dev:8443".to_string())
        );
        assert_eq!(
            sanitize_endpoint_display("https://user:secret@releases.locops.dev/latest.json"),
            None
        );
    }

    #[test]
    fn pubkey_validation_accepts_valid_minisign_key_and_rejects_secret_or_junk() {
        assert!(validate_updater_pubkey(SAMPLE_TAURI_PUBKEY).is_ok());

        // Secret key comment base64-encoded: "untrusted comment: minisign encrypted secret key\nRWRTY..."
        let fake_secret =
            "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIGVuY3J5cHRlZCBzZWNyZXQga2V5ClJXU1RUVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVQo=";
        for bad in [
            "",
            "not-a-key",
            "-----BEGIN PRIVATE KEY-----",
            fake_secret,
            "RWQ1234567890",
        ] {
            assert!(
                validate_updater_pubkey(bad).is_err(),
                "pubkey validator must reject '{bad}'"
            );
        }
    }
}
