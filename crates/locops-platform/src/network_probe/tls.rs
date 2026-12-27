use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::{ClientConfig, DigitallySignedStruct, ProtocolVersion, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

#[cfg(not(any(windows, target_os = "linux")))]
use crate::ca_trust::NativeCaTrustAdapter;
#[cfg(not(any(windows, target_os = "linux")))]
use locops_core::ports::CaTrustPort;

#[derive(Debug)]
pub(super) struct DiagnosticCertVerifier {
    captured_chain_der: Arc<Mutex<Vec<Vec<u8>>>>,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl DiagnosticCertVerifier {
    fn new(
        captured_chain_der: Arc<Mutex<Vec<Vec<u8>>>>,
        supported_algs: WebPkiSupportedAlgorithms,
    ) -> Self {
        Self {
            captured_chain_der,
            supported_algs,
        }
    }
}

impl ServerCertVerifier for DiagnosticCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut guard) = self.captured_chain_der.lock() {
            guard.clear();
            guard.push(end_entity.as_ref().to_vec());
            for inter in intermediates {
                guard.push(inter.as_ref().to_vec());
            }
        }
        // Scoped solely to this read-only diagnostic socket so LocOps can inspect
        // expired, untrusted Local CA, or SAN-mismatched certificates rather than failing opaquely.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

pub(super) fn format_tls_version(version: Option<ProtocolVersion>) -> Option<String> {
    version.map(|v| match v {
        ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        other => format!("{other:?}"),
    })
}

/// Verifies a TLS certificate chain `[leaf, intermediates...]` against the OS trust store.
#[must_use]
pub fn verify_cert_chain_os_trusted(chain_der: &[Vec<u8>], sni_domain: &str) -> bool {
    if chain_der.is_empty() {
        return false;
    }

    #[cfg(windows)]
    {
        let _ = sni_domain;
        verify_windows_cert_chain(chain_der)
    }

    #[cfg(target_os = "linux")]
    {
        verify_linux_cert_chain(chain_der, sni_domain)
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = sni_domain;
        let ca_trust = NativeCaTrustAdapter::new();
        chain_der.iter().any(|der| {
            let fp = sha256_colon_hex(der);
            ca_trust.check_ca_trust("", &fp).unwrap_or(false)
        })
    }
}

#[cfg(windows)]
fn verify_windows_cert_chain(chain_der: &[Vec<u8>]) -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        CertAddEncodedCertificateToStore, CertCloseStore, CertCreateCertificateContext,
        CertFreeCertificateChain, CertFreeCertificateContext, CertGetCertificateChain,
        CertOpenStore, CERT_CHAIN_CACHE_END_CERT, CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA,
        CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY, CERT_TRUST_INVALID_BASIC_CONSTRAINTS,
        CERT_TRUST_IS_EXPLICIT_DISTRUST, CERT_TRUST_IS_NOT_SIGNATURE_VALID,
        CERT_TRUST_IS_PARTIAL_CHAIN, CERT_TRUST_IS_REVOKED, CERT_TRUST_IS_UNTRUSTED_ROOT,
        X509_ASN_ENCODING,
    };

    const UNTRUSTED_MASK: u32 = CERT_TRUST_IS_UNTRUSTED_ROOT
        | CERT_TRUST_IS_PARTIAL_CHAIN
        | CERT_TRUST_IS_NOT_SIGNATURE_VALID
        | CERT_TRUST_IS_EXPLICIT_DISTRUST
        | CERT_TRUST_IS_REVOKED
        | CERT_TRUST_INVALID_BASIC_CONSTRAINTS;

    let Some(leaf) = chain_der.first() else {
        return false;
    };

    // SAFETY: `leaf` slice remains valid during `CertCreateCertificateContext`; all created
    // CryptoAPI contexts (`leaf_ctx`, `h_store`, `chain_ctx`) are checked for null and released
    // cleanly before returning.
    unsafe {
        let leaf_ctx =
            CertCreateCertificateContext(X509_ASN_ENCODING, leaf.as_ptr(), leaf.len() as u32);
        if leaf_ctx.is_null() {
            return false;
        }

        let h_store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, std::ptr::null());
        if !h_store.is_null() {
            for inter in chain_der.iter().skip(1) {
                let _ = CertAddEncodedCertificateToStore(
                    h_store,
                    X509_ASN_ENCODING,
                    inter.as_ptr(),
                    inter.len() as u32,
                    CERT_STORE_ADD_ALWAYS,
                    std::ptr::null_mut(),
                );
            }
        }

        let mut chain_para: CERT_CHAIN_PARA = std::mem::zeroed();
        chain_para.cbSize = std::mem::size_of::<CERT_CHAIN_PARA>() as u32;

        let mut chain_ctx: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
        let ok = CertGetCertificateChain(
            std::ptr::null_mut(),
            leaf_ctx,
            std::ptr::null(),
            h_store,
            &chain_para,
            CERT_CHAIN_CACHE_END_CERT,
            std::ptr::null(),
            &mut chain_ctx,
        );

        let trusted = ok != 0
            && !chain_ctx.is_null()
            && (*chain_ctx).cChain > 0
            && ((*chain_ctx).TrustStatus.dwErrorStatus & UNTRUSTED_MASK) == 0;

        if !chain_ctx.is_null() {
            CertFreeCertificateChain(chain_ctx);
        }
        if !h_store.is_null() {
            let _ = CertCloseStore(h_store, 0);
        }
        CertFreeCertificateContext(leaf_ctx);

        trusted
    }
}

#[cfg(target_os = "linux")]
fn verify_linux_cert_chain(chain_der: &[Vec<u8>], sni_domain: &str) -> bool {
    let mut root_store = rustls::RootCertStore::empty();

    let add_pem_bytes = |store: &mut rustls::RootCertStore, bytes: &[u8]| {
        for entry in x509_parser::pem::Pem::iter_from_buffer(bytes).flatten() {
            if entry.label == "CERTIFICATE" {
                let _ = store.add(CertificateDer::from(entry.contents));
            }
        }
    };

    for bundle_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ] {
        if let Ok(bytes) = std::fs::read(bundle_path) {
            add_pem_bytes(&mut root_store, &bytes);
        }
    }

    let load_dir = |store: &mut rustls::RootCertStore, dir_path: &str| {
        if let Ok(entries) = std::fs::read_dir(dir_path) {
            for entry in entries.flatten() {
                let path = entry.path();
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                if matches!(ext.as_deref(), Some("pem" | "crt")) {
                    if let Ok(bytes) = std::fs::read(&path) {
                        add_pem_bytes(store, &bytes);
                    }
                }
            }
        }
    };

    load_dir(&mut root_store, "/usr/local/share/ca-certificates");
    if root_store.is_empty() {
        load_dir(&mut root_store, "/etc/ssl/certs");
    }

    if root_store.is_empty() {
        return false;
    }

    let Ok(server_name) = ServerName::try_from(sni_domain.to_string()) else {
        return false;
    };

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(verifier) =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
    else {
        return false;
    };

    let end_entity = CertificateDer::from(chain_der[0].as_slice());
    let intermediates: Vec<CertificateDer<'_>> = chain_der[1..]
        .iter()
        .map(|d| CertificateDer::from(d.as_slice()))
        .collect();

    verifier
        .verify_server_cert(
            &end_entity,
            &intermediates,
            &server_name,
            &[],
            UnixTime::now(),
        )
        .is_ok()
}

pub(super) fn build_diagnostic_tls_config(
    captured_chain: Arc<Mutex<Vec<Vec<u8>>>>,
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(DiagnosticCertVerifier::new(
        captured_chain,
        provider.signature_verification_algorithms,
    ));
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed configuring TLS protocol versions: {e}"))?;
    let mut config = builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
