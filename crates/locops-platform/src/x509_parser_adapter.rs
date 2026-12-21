//! Zero-copy X.509 PEM certificate parser and validator using `x509-parser` (LOC-0042).

use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::extensions::{GeneralName, ParsedExtension};

use locops_core::domain::app_error::AppError;
use locops_core::domain::certificates::{CertificateMetadata, CertificateSource};

/// Parses a PEM-encoded X.509 certificate and extracts its normalized public metadata.
///
/// Returns an error if the certificate PEM is malformed or contains no valid certificate block.
pub fn parse_pem_certificate(
    cert_pem: &str,
    source: CertificateSource,
) -> Result<CertificateMetadata, AppError> {
    let clean_pem = cert_pem.trim();
    if clean_pem.is_empty() {
        return Err(AppError::validation("certificate PEM cannot be empty"));
    }

    // Parse the first PEM block containing CERTIFICATE
    let (_rem, pem) = x509_parser::pem::parse_x509_pem(clean_pem.as_bytes()).map_err(|e| {
        AppError::validation(format!("failed to parse certificate PEM framing: {e}"))
    })?;

    if pem.label != "CERTIFICATE" {
        return Err(AppError::validation(format!(
            "expected 'CERTIFICATE' PEM block, got '{}'",
            pem.label
        )));
    }

    parse_der_certificate(&pem.contents, source)
}

/// Parses a DER-encoded X.509 certificate and extracts its normalized public metadata.
pub fn parse_der_certificate(
    der_bytes: &[u8],
    source: CertificateSource,
) -> Result<CertificateMetadata, AppError> {
    if der_bytes.is_empty() {
        return Err(AppError::validation(
            "certificate DER bytes cannot be empty",
        ));
    }

    // Compute SHA-256 fingerprint from the raw DER bytes
    let mut hasher = Sha256::new();
    hasher.update(der_bytes);
    let hash = hasher.finalize();
    let fingerprint_sha256 = hash
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<String>>()
        .join(":");

    // Parse X.509 certificate structure
    let (_rem, x509) = x509_parser::parse_x509_certificate(der_bytes)
        .map_err(|e| AppError::validation(format!("invalid X.509 certificate structure: {e}")))?;

    // 1. Subject Common Name
    let mut subject_cn = String::new();
    for rdn in x509.subject().iter() {
        for attr in rdn.iter() {
            if attr.attr_type() == &x509_parser::oid_registry::OID_X509_COMMON_NAME {
                if let Ok(s) = attr.as_str() {
                    subject_cn = s.to_string();
                }
            }
        }
    }
    if subject_cn.is_empty() {
        subject_cn = x509.subject().to_string();
    }

    // 2. Issuer
    let mut issuer = String::new();
    for rdn in x509.issuer().iter() {
        for attr in rdn.iter() {
            if attr.attr_type() == &x509_parser::oid_registry::OID_X509_COMMON_NAME {
                if let Ok(s) = attr.as_str() {
                    issuer = s.to_string();
                }
            }
        }
    }
    if issuer.is_empty() {
        issuer = x509.issuer().to_string();
    }

    // 3. Subject Alternative Names (SANs)
    let mut sans = Vec::new();
    for ext in x509.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san_ext) = ext.parsed_extension() {
            for general_name in &san_ext.general_names {
                match general_name {
                    GeneralName::DNSName(name) => sans.push(name.to_string()),
                    GeneralName::IPAddress(ip) => {
                        if ip.len() == 4 {
                            sans.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                        } else if ip.len() == 16 {
                            sans.push(format!(
                                "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                                u16::from_be_bytes([ip[0], ip[1]]),
                                u16::from_be_bytes([ip[2], ip[3]]),
                                u16::from_be_bytes([ip[4], ip[5]]),
                                u16::from_be_bytes([ip[6], ip[7]]),
                                u16::from_be_bytes([ip[8], ip[9]]),
                                u16::from_be_bytes([ip[10], ip[11]]),
                                u16::from_be_bytes([ip[12], ip[13]]),
                                u16::from_be_bytes([ip[14], ip[15]]),
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // 4. Validity range
    let not_before_epoch_s = x509.validity().not_before.timestamp();
    let not_after_epoch_s = x509.validity().not_after.timestamp();

    // 5. Serial number
    let serial_number = x509.raw_serial_as_string();

    // 6. Key algorithm
    let key_algorithm = match x509.public_key().algorithm.algorithm {
        ref oid if oid == &x509_parser::oid_registry::OID_PKCS1_RSAENCRYPTION => "RSA".to_string(),
        ref oid if oid == &x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY => {
            "ECDSA".to_string()
        }
        ref oid if oid == &x509_parser::oid_registry::OID_SIG_ED25519 => "Ed25519".to_string(),
        _ => "Unknown".to_string(),
    };

    // 7. Check if Root CA
    let mut is_root_ca = x509.is_ca();
    if !is_root_ca && x509.subject() == x509.issuer() {
        is_root_ca = true;
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let (status, days_until_expiry) =
        CertificateMetadata::evaluate_expiry(not_before_epoch_s, not_after_epoch_s, now, true);

    let id = format!(
        "cert_{}",
        fingerprint_sha256.replace(':', "")[..16].to_ascii_lowercase()
    );

    Ok(CertificateMetadata {
        id,
        source,
        subject_cn,
        sans,
        issuer,
        not_before_epoch_s,
        not_after_epoch_s,
        serial_number,
        fingerprint_sha256,
        key_algorithm,
        is_root_ca,
        status,
        days_until_expiry,
        in_use_by_routes: Vec::new(),
        cert_path: None,
        key_ref: None,
        created_at_epoch_s: now,
    })
}

/// Validates private key PEM structure.
pub fn validate_key_pem(key_pem: &str) -> Result<(), AppError> {
    let clean = key_pem.trim();
    if clean.is_empty() {
        return Err(AppError::validation("private key cannot be empty"));
    }

    if clean.contains("BEGIN PRIVATE KEY")
        || clean.contains("BEGIN RSA PRIVATE KEY")
        || clean.contains("BEGIN EC PRIVATE KEY")
        || clean.contains("BEGIN ENCRYPTED PRIVATE KEY")
    {
        Ok(())
    } else {
        Err(AppError::validation(
            "unsupported or invalid private key format: must be PEM encoded (PKCS#1 or PKCS#8)",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIDKzCCAhOgAwIBAgIQS0Vi5GnxTYFBj1cMYKy0jzANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQD
DAp0ZXN0LmxvY2FsMB4XDTI2MTExNTAzMDMzOVoXDTI3MTExNTAzMjMzOVowFTETMBEGA1UEAwwK
dGVzdC5sb2NhbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKk8DtCpbCfpARiVCWf5
Vx5xYyHS7TIgd7m36ARHuwve4P951hNzaoZPcIVGUPhsxpdCyiHAv8m2AXD+XNRQzXXMnJdk+Fkm
YSWBNtjzFu6WvxVA5SDPC5Lu8xhV9XH97fhHKFDvy0LGWv/vF6EnYWOlF1TA/sVnVj2AKAzBcWXO
Yl5MUCCLOPxNc3xKmOAJEfyfBWB0atE9DFCZw8q4Jpny3eQM35iCgp3+I1VD28aNgVJwLrem8QSw
IGimqtzAH1iTRn9tacUgXaELmSxOijyapwqeBWX3+iOroFgDjjZM4ByOLPb5FO45QPJevaqESPuJ
BQBMzHG4vaav2mlJjSUCAwEAAaN3MHUwDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUF
BwMCBggrBgEFBQcDATAlBgNVHREEHjAcggp0ZXN0LmxvY2Fsgg5hcGkudGVzdC5sb2NhbDAdBgNV
HQ4EFgQUarxATnRAfHS0ozK4wGrem5rdE7wwDQYJKoZIhvcNAQELBQADggEBAIaZLdmAfm09HMfr
UWd1ZWwYrPHI6urmVAkNSkhVxHO6k0DzQjOtAy6Dh2VqbfAd6YWpRVTBLn318LqQF4FnZc6Rf7E4
iSKImNYgX4c6DFsMf6Nbj1yMWyUhvRLA6LSjPfZKdn9ti+RMyldUUkUBzGfAbS63RG/hdl28jF2N
wY/TYRKrDe9hyqh5FqGtG9VRhSl010gtHQ5hnNQhxfkVhOO122znSwmun7cJLXadsUZTN2TjtbO0
rhpjRtkLttHCztnU3t1dOLWSfLf32ZTretksSP+XGnKTD/pmdNm2TAmv341fjQF5zn8sWGN+6UHA
tvY2zD5GD2/JeLmx87azdx4=
-----END CERTIFICATE-----"#;

    #[test]
    fn test_parse_valid_pem_certificate() {
        let meta = parse_pem_certificate(TEST_CERT_PEM, CertificateSource::CustomImported)
            .expect("parse cert");

        assert_eq!(meta.subject_cn, "test.local");
        assert!(meta.sans.contains(&"test.local".to_string()));
        assert!(meta.sans.contains(&"api.test.local".to_string()));
        assert_eq!(meta.key_algorithm, "RSA");
        assert!(!meta.fingerprint_sha256.is_empty());
        assert!(meta.fingerprint_sha256.contains(':'));
        assert!(meta.is_root_ca);
        assert_eq!(meta.source, CertificateSource::CustomImported);
    }

    #[test]
    fn test_parse_invalid_pem_fails() {
        let err = parse_pem_certificate("not a cert", CertificateSource::CustomImported)
            .expect_err("should fail");
        assert!(
            err.message.contains("failed to parse")
                || err.message.contains("no 'CERTIFICATE' block")
        );
    }

    #[test]
    fn test_validate_key_pem() {
        assert!(validate_key_pem(
            "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----"
        )
        .is_ok());
        assert!(validate_key_pem(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
        )
        .is_ok());
        assert!(validate_key_pem("invalid key format").is_err());
        assert!(validate_key_pem("").is_err());
    }
}
