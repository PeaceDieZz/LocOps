use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use locops_core::ports::NetworkProbePort;
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::*;

#[test]
fn test_ssrf_guard_rejects_non_loopback_across_all_trait_methods() {
    assert!(validate_loopback_connect_host("127.0.0.1").is_ok());
    assert!(validate_loopback_connect_host("::1").is_ok());
    assert!(validate_loopback_connect_host("[::1]").is_ok());
    assert!(validate_loopback_connect_host("localhost").is_ok());
    assert!(validate_loopback_connect_host("192.168.1.10").is_err());
    assert!(validate_loopback_connect_host("169.254.169.254").is_err());
    assert!(validate_loopback_connect_host("0.0.0.0").is_err());
    assert!(validate_loopback_connect_host("8.8.8.8").is_err());
    assert!(validate_loopback_connect_host("example.com").is_err());

    let adapter = NativeNetworkProbeAdapter::new();
    let tcp_res = adapter.probe_tcp("169.254.169.254", 80, 200);
    assert!(!tcp_res.reachable);
    assert!(tcp_res.error.unwrap_or_default().contains("loopback"));

    let http_res = adapter.probe_http_over_gateway("192.168.1.10", 80, "app.localhost", 200);
    assert!(http_res.status_code.is_none());
    assert!(http_res.error.unwrap_or_default().contains("loopback"));

    let (tls_res, tls_http) =
        adapter.probe_tls_and_https("192.168.1.10", 443, "app.localhost", None, None, 200);
    assert!(!tls_res.handshake_ok);
    assert!(tls_http.is_none());
    assert!(tls_res.error.unwrap_or_default().contains("loopback"));
}

#[test]
fn test_header_injection_rejected_across_all_vectors() {
    assert!(validate_header_or_sni_host("app.localhost").is_ok());
    assert!(validate_header_or_sni_host("bad.localhost\r\nX-Injected: 1").is_err());
    assert!(validate_header_or_sni_host("bad\0.localhost").is_err());
    assert!(validate_header_or_sni_host("bad/path").is_err());
    assert!(validate_header_or_sni_host("bad\\path").is_err());
    assert!(validate_header_or_sni_host(&"a".repeat(254)).is_err());
    assert!(validate_header_or_sni_host("bad host").is_err());
    assert!(validate_header_or_sni_host("").is_err());

    let adapter = NativeNetworkProbeAdapter::new();
    let http_inj = adapter.probe_http_over_gateway("127.0.0.1", 80, "evil.local\r\nEvil: 1", 200);
    assert!(http_inj.status_code.is_none());
    assert!(http_inj.error.is_some());

    let (tls_inj, _) =
        adapter.probe_tls_and_https("127.0.0.1", 443, "evil.local/path", None, None, 200);
    assert!(!tls_inj.handshake_ok);
    assert!(tls_inj.error.is_some());
}

#[test]
fn test_http_probe_inspects_request_allowlists_headers_and_caps_response_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured_req = Arc::new(Mutex::new(String::new()));
    let captured_req_clone = Arc::clone(&captured_req);

    let server_thread = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let n = sock.read(&mut buf).unwrap_or(0);
            *captured_req_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).to_string();
            let large_trailer = "X".repeat(32 * 1024);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nServer: Caddy\r\nLocation: https://app.localhost/\r\nSet-Cookie: session=SECRET_SESSION\r\nContent-Type: text/plain\r\n\r\n{large_trailer}"
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });

    let adapter = NativeNetworkProbeAdapter::new();
    let res = adapter.probe_http_over_gateway("127.0.0.1", port, "app.localhost", 1000);
    let _ = server_thread.join();

    let raw_req = captured_req.lock().unwrap().clone();
    assert!(raw_req.starts_with("HEAD / HTTP/1.1\r\n"));
    assert!(raw_req.contains("Host: app.localhost\r\n"));
    assert_eq!(res.status_code, Some(302));
    assert!(res.via_gateway);
    assert_eq!(
        res.redirect_location.as_deref(),
        Some("https://app.localhost/")
    );
    assert!(res.response_headers.iter().all(|(k, _)| k != "set-cookie"));
}

#[test]
fn test_http_probe_retries_get_on_405() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = std::thread::spawn(move || {
        for idx in 0..2 {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = sock.read(&mut buf);
                let resp = if idx == 0 {
                    "HTTP/1.1 405 Method Not Allowed\r\nServer: Caddy\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n"
                };
                let _ = sock.write_all(resp.as_bytes());
            }
        }
    });

    let adapter = NativeNetworkProbeAdapter::new();
    let res = adapter.probe_http_over_gateway("127.0.0.1", port, "app.localhost", 1000);
    let _ = server_thread.join();

    assert_eq!(res.method, "GET");
    assert_eq!(res.status_code, Some(200));
}

#[test]
fn test_tls_probe_real_loopback_server_inspects_cert_and_https() {
    let certified = rcgen::generate_simple_self_signed(vec!["app.localhost".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let expected_fp = sha256_colon_hex(cert_der.as_ref());
    let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der()).unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let conn = ServerConnection::new(server_cfg).unwrap();
            let mut tls = StreamOwned::new(conn, &mut sock);
            let _ = tls.conn.complete_io(&mut tls.sock);
            let mut req_buf = [0u8; 512];
            let _ = tls.read(&mut req_buf);
            let resp = "HTTP/1.1 200 OK\r\nServer: Caddy\r\nSet-Cookie: sid=hidden\r\n\r\n";
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.flush();
        }
    });

    let adapter = NativeNetworkProbeAdapter::new();
    let (tls_details, http_details) = adapter.probe_tls_and_https(
        "127.0.0.1",
        port,
        "app.localhost",
        Some(&expected_fp),
        Some(true),
        2000,
    );
    let _ = server_thread.join();

    assert!(tls_details.handshake_ok);
    assert!(tls_details.tls_version.is_some());
    assert!(tls_details.hostname_matches);
    assert!(!tls_details.is_expired);
    assert!(tls_details.is_caddy_local_ca);
    assert!(tls_details.os_trusted);
    assert_eq!(
        tls_details.cert_fingerprint_sha256.as_deref(),
        Some(expected_fp.as_str())
    );
    assert!(tls_details.cert_sans.contains(&"app.localhost".to_string()));

    let http = http_details.expect("HTTPS probe should run over active TLS stream");
    assert_eq!(http.scheme, "https");
    assert_eq!(http.status_code, Some(200));
    assert!(http.via_gateway);
    assert!(http.response_headers.iter().all(|(k, _)| k != "set-cookie"));
}

#[test]
fn test_tls_probe_fails_gracefully_on_non_tls_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }
    });

    let adapter = NativeNetworkProbeAdapter::new();
    let (tls, http) =
        adapter.probe_tls_and_https("127.0.0.1", port, "app.localhost", None, None, 1000);
    let _ = server_thread.join();

    assert!(!tls.handshake_ok);
    assert!(tls.error.is_some());
    assert!(http.is_none());
}

#[test]
fn test_tls_probe_recognizes_caddy_local_ca_issuer_with_root_thumbprint_and_retries_405() {
    let mut params = rcgen::CertificateParams::new(vec!["app.localhost".to_string()]).unwrap();
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "Caddy Local Authority - ECC Intermediate",
    );
    let kp = rcgen::KeyPair::generate().unwrap();
    let certified = params.self_signed(&kp).unwrap();
    let cert_der = certified.der().clone();
    let key_der = PrivateKeyDer::try_from(kp.serialize_der()).unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = std::thread::spawn(move || {
        for idx in 0..2 {
            if let Ok((mut sock, _)) = listener.accept() {
                let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let mut tls = StreamOwned::new(conn, &mut sock);
                let _ = tls.conn.complete_io(&mut tls.sock);
                let mut req_buf = [0u8; 512];
                let _ = tls.read(&mut req_buf);
                let resp = if idx == 0 {
                    "HTTP/1.1 405 Method Not Allowed\r\nServer: Caddy\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n"
                };
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            }
        }
    });

    let adapter = NativeNetworkProbeAdapter::new();
    // Deliberately pass a root thumbprint that differs from leaf/intermediate fingerprint
    let (tls_details, http_details) = adapter.probe_tls_and_https(
        "127.0.0.1",
        port,
        "app.localhost",
        Some("00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"),
        Some(true),
        2000,
    );
    let _ = server_thread.join();

    assert!(tls_details.handshake_ok);
    assert!(tls_details.is_caddy_local_ca);
    assert!(tls_details.os_trusted);

    let http = http_details.expect("HTTPS probe should retry 405 with GET");
    assert_eq!(http.method, "GET");
    assert_eq!(http.status_code, Some(200));
}

#[test]
fn test_verify_cert_chain_os_trusted_rejects_empty_and_untrusted_self_signed() {
    assert!(!verify_cert_chain_os_trusted(&[], "app.localhost"));

    let certified = rcgen::generate_simple_self_signed(vec!["app.localhost".to_string()]).unwrap();
    let chain = vec![certified.cert.der().as_ref().to_vec()];
    assert!(!verify_cert_chain_os_trusted(&chain, "app.localhost"));
}

#[test]
fn test_tls_probe_marks_untrusted_non_caddy_cert_as_untrusted_and_retries_501() {
    let mut params = rcgen::CertificateParams::new(vec!["app.localhost".to_string()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Custom Self Signed Root");
    let kp = rcgen::KeyPair::generate().unwrap();
    let certified = params.self_signed(&kp).unwrap();
    let cert_der = certified.der().clone();
    let key_der = PrivateKeyDer::try_from(kp.serialize_der()).unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = std::thread::spawn(move || {
        for idx in 0..2 {
            if let Ok((mut sock, _)) = listener.accept() {
                let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let mut tls = StreamOwned::new(conn, &mut sock);
                let _ = tls.conn.complete_io(&mut tls.sock);
                let mut req_buf = [0u8; 512];
                let _ = tls.read(&mut req_buf);
                let resp = if idx == 0 {
                    "HTTP/1.1 501 Not Implemented\r\nServer: Caddy\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nServer: Caddy\r\n\r\n"
                };
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.flush();
            }
        }
    });

    let adapter = NativeNetworkProbeAdapter::new();
    let (tls_details, http_details) =
        adapter.probe_tls_and_https("127.0.0.1", port, "app.localhost", None, None, 2000);
    let _ = server_thread.join();

    assert!(tls_details.handshake_ok);
    assert!(!tls_details.is_caddy_local_ca);
    assert!(!tls_details.os_trusted);

    let http = http_details.expect("HTTPS probe should retry 501 with GET");
    assert_eq!(http.method, "GET");
    assert_eq!(http.status_code, Some(200));
}

#[test]
fn test_probe_loopback_tls_leaf_der_captures_leaf_certificate() {
    let certified = rcgen::generate_simple_self_signed(vec!["leaf.localhost".to_string()]).unwrap();
    let expected_der = certified.cert.der().as_ref().to_vec();
    let key_der = PrivateKeyDer::try_from(certified.key_pair.serialize_der()).unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key_der)
            .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert!(is_loopback_tcp_listening(port, 500));

    let server_thread = std::thread::spawn(move || {
        // Drain the check connection from `is_loopback_tcp_listening` then handle TLS.
        if let Ok((_probe_sock, _)) = listener.accept() {}
        if let Ok((mut sock, _)) = listener.accept() {
            let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, &mut sock);
            let _ = tls.conn.complete_io(&mut tls.sock);
        }
    });

    let captured = probe_loopback_tls_leaf_der(port, "leaf.localhost", 1000)
        .expect("should capture leaf DER certificate");
    let _ = server_thread.join();

    assert_eq!(captured, expected_der);
    assert!(probe_loopback_tls_leaf_der(port, "bad\r\nsni", 200).is_none());
}
