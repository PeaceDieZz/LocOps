use std::path::PathBuf;

use locops_core::domain::{
    HelperErrorCode, PrivilegedOperation, PrivilegedRequest, ServiceAction, HELPER_PROTOCOL_VERSION,
};
use locops_helper::HelperServer;
use locops_platform::helper::{generate_session_token, OutOfProcessHelperClient};

#[test]
fn test_helper_server_enforces_token_pid_version_and_strict_allowlist() {
    let token = generate_session_token();
    let expected_pid = std::process::id();
    let server = HelperServer::new(&token, Some(expected_pid)).expect("server init");

    // 1. Empty session token must fail closed on construction
    assert!(HelperServer::new("", Some(expected_pid)).is_err());

    // 2. Wrong protocol version rejected
    let mut bad_ver = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        expected_pid,
        &token,
    );
    bad_ver.version = HELPER_PROTOCOL_VERSION + 99;
    let resp_ver = server.handle_request(&bad_ver, Some(expected_pid));
    assert!(!resp_ver.success);
    assert_eq!(
        resp_ver.error.unwrap().code,
        HelperErrorCode::InvalidVersion
    );

    // 3. Mismatched OS peer PID rejected even if caller.client_pid claims match
    let spoofed_peer = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        expected_pid,
        &token,
    );
    let resp_peer = server.handle_request(&spoofed_peer, Some(expected_pid + 1));
    assert!(!resp_peer.success);
    assert_eq!(
        resp_peer.error.unwrap().code,
        HelperErrorCode::UnauthorizedCaller
    );

    // 4. Mismatched session token rejected
    let bad_tok = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        expected_pid,
        "wrong-session-token",
    );
    let resp_tok = server.handle_request(&bad_tok, Some(expected_pid));
    assert!(!resp_tok.success);
    assert_eq!(
        resp_tok.error.unwrap().code,
        HelperErrorCode::UnauthorizedCaller
    );

    // 5. Substring/prefix service bypasses rejected
    for svc in ["nginx", "my-gateway", "caddy-evil"] {
        let req_svc = PrivilegedRequest::new(
            PrivilegedOperation::ServiceControl {
                service_name: svc.to_string(),
                action: ServiceAction::Start,
            },
            expected_pid,
            &token,
        );
        let resp = server.handle_request(&req_svc, Some(expected_pid));
        assert!(!resp.success);
        assert_eq!(
            resp.error.unwrap().code,
            HelperErrorCode::DisallowedOperation
        );
    }
}

#[test]
fn test_out_of_process_helper_stdio_ipc_roundtrip() {
    let helper_bin = PathBuf::from(env!("CARGO_BIN_EXE_locops-helper"));
    let client = OutOfProcessHelperClient::new(helper_bin);
    let token = generate_session_token();
    let current_pid = std::process::id();

    // 1. Disallowed service executed over real spawned binary -> correlated DisallowedOperation
    let req_disallowed = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "nginx".to_string(),
            action: ServiceAction::Start,
        },
        current_pid,
        &token,
    );
    let resp_disallowed = client
        .execute_stdio(&token, &req_disallowed)
        .expect("stdio ipc disallowed must succeed transport");
    assert_eq!(resp_disallowed.request_id, req_disallowed.id);
    assert!(!resp_disallowed.success);
    assert_eq!(
        resp_disallowed.error.expect("error expected").code,
        HelperErrorCode::DisallowedOperation
    );

    // 2. Spoofed token rejected by spawned helper binary
    let req_bad_tok = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        current_pid,
        "spoofed-token",
    );
    let resp_tok = client
        .execute_stdio(&token, &req_bad_tok)
        .expect("stdio ipc bad token must succeed transport");
    assert_eq!(resp_tok.request_id, req_bad_tok.id);
    assert!(!resp_tok.success);
    assert_eq!(
        resp_tok.error.expect("error expected").code,
        HelperErrorCode::UnauthorizedCaller
    );

    // 3. Mismatched caller PID rejected by spawned helper binary
    let req_bad_pid = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        current_pid + 1,
        &token,
    );
    let resp_pid = client
        .execute_stdio(&token, &req_bad_pid)
        .expect("stdio ipc bad pid must succeed transport");
    assert_eq!(resp_pid.request_id, req_bad_pid.id);
    assert!(!resp_pid.success);
    assert_eq!(
        resp_pid.error.expect("error expected").code,
        HelperErrorCode::UnauthorizedCaller
    );

    // 4. Valid read-only SecretQuery for nonexistent secret passes validation & reaches adapter
    let req_query = PrivilegedRequest::new(
        PrivilegedOperation::ServiceSecretQuery {
            service_name: "caddy".to_string(),
            secret_id: "nonexistent_test_secret".to_string(),
        },
        current_pid,
        &token,
    );
    let resp_query = client
        .execute_stdio(&token, &req_query)
        .expect("stdio ipc valid query");
    assert_eq!(resp_query.request_id, req_query.id);
    assert!(resp_query.success);
}

#[test]
fn test_read_and_consume_token_rejects_oversized_file() {
    use locops_helper::read_and_consume_token;

    let dir = tempfile::tempdir().expect("tempdir");
    let big_file = dir.path().join("oversized.tok");
    std::fs::write(&big_file, vec![b'a'; 2048]).expect("write oversized token file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&big_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
    }

    let err = read_and_consume_token(Some(&big_file)).expect_err("oversized file must fail");
    assert!(err.contains("exceeds maximum allowed size"));
    assert!(
        big_file.exists(),
        "Oversized rejected token file must NOT be unlinked"
    );
}

#[cfg(target_os = "windows")]
#[test]
fn test_named_pipe_rejects_preexisting_squatted_pipe() {
    use locops_helper::transport::windows_pipe::serve_single_named_pipe;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_WAIT};

    let token = generate_session_token();
    let pid = std::process::id();
    let pipe_name = format!(r"\\.\pipe\locops-helper-squat-{pid}-{}", &token[..12]);
    let pipe_w: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();

    // Pre-create a squatted pipe instance with permissive defaults
    // SAFETY: `pipe_w` is valid NUL-terminated UTF-16; handle is closed cleanly below.
    let squatter = unsafe {
        CreateNamedPipeW(
            pipe_w.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_WAIT,
            10,
            4096,
            4096,
            1000,
            std::ptr::null(),
        )
    };
    assert_ne!(
        squatter, INVALID_HANDLE_VALUE,
        "squatter setup pipe should bind"
    );

    let server = HelperServer::new(&token, Some(pid)).expect("server init");
    let res = serve_single_named_pipe(&pipe_name, &server, Some(pid), None);

    // SAFETY: `squatter` is a valid opened handle.
    unsafe { CloseHandle(squatter) };

    assert!(
        res.is_err(),
        "serve_single_named_pipe must fail closed when pipe already exists"
    );
}

#[cfg(target_os = "windows")]
#[test]
fn test_windows_named_pipe_roundtrip_and_pid_verification() {
    use std::fs::OpenOptions;
    use std::sync::mpsc;
    use std::thread;

    use locops_helper::transport::windows_pipe::serve_single_named_pipe;
    use locops_platform::helper::framing::{read_response, write_request};

    let token = generate_session_token();
    let pid = std::process::id();
    let pipe_name = format!(r"\\.\pipe\locops-helper-test-{pid}-{}", &token[..12]);
    let server = HelperServer::new(&token, Some(pid)).expect("server init");

    let (ready_tx, ready_rx) = mpsc::channel();
    let pipe_for_thread = pipe_name.clone();
    let handle = thread::spawn(move || {
        serve_single_named_pipe(&pipe_for_thread, &server, Some(pid), Some(ready_tx))
    });

    let bound_pipe = ready_rx.recv().expect("named pipe server ready");
    let mut client_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&bound_pipe)
        .expect("connect to restricted named pipe");

    let req = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "custom-gateway-evil".to_string(),
            action: ServiceAction::Stop,
        },
        pid,
        &token,
    );
    write_request(&mut client_file, &req).expect("write pipe request");
    let resp = read_response(&mut client_file)
        .expect("read pipe response")
        .expect("some response");
    drop(client_file);

    handle
        .join()
        .expect("pipe thread join")
        .expect("pipe server ok");

    assert_eq!(resp.request_id, req.id);
    assert!(!resp.success);
    assert_eq!(
        resp.error.expect("error").code,
        HelperErrorCode::DisallowedOperation
    );
}

#[cfg(target_os = "windows")]
#[test]
fn test_windows_session_pipe_serves_multiple_sequential_requests_with_per_request_validation() {
    use std::fs::OpenOptions;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use locops_helper::transport::windows_pipe::serve_windows_named_pipe_session_bounded;
    use locops_platform::helper::framing::{read_response, write_request};

    let token = generate_session_token();
    let pid = std::process::id();
    let pipe_name = format!(r"\\.\pipe\locops-helper-sess-test-{pid}-{}", &token[..12]);
    let server = HelperServer::new(&token, Some(pid)).expect("server init");

    let (ready_tx, ready_rx) = mpsc::channel();
    let pipe_for_thread = pipe_name.clone();
    let handle = thread::spawn(move || {
        serve_windows_named_pipe_session_bounded(
            &pipe_for_thread,
            &server,
            pid,
            60,
            Some(ready_tx),
            Some(2),
            false,
        )
    });

    let bound_pipe = ready_rx.recv().expect("session pipe ready");

    // Helper closure simulating two consecutive requests on the same session pipe
    let send_one = |pipe_path: &str, tok: &str, service_name: &str| {
        let mut client_file = loop {
            match OpenOptions::new().read(true).write(true).open(pipe_path) {
                Ok(f) => break f,
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        };
        let req = PrivilegedRequest::new(
            PrivilegedOperation::ServiceControl {
                service_name: service_name.to_string(),
                action: ServiceAction::Stop,
            },
            pid,
            tok,
        );
        write_request(&mut client_file, &req).expect("write request");
        read_response(&mut client_file)
            .expect("read response")
            .expect("some response")
    };

    // Request 1: wrong token must be rejected without crashing session server
    let resp1 = send_one(&bound_pipe, "wrong-session-token", "caddy");
    assert!(!resp1.success);
    assert_eq!(
        resp1.error.expect("error").code,
        HelperErrorCode::UnauthorizedCaller
    );

    // Request 2: valid token but unallowlisted service still validated on same session pipe
    let resp2 = send_one(&bound_pipe, &token, "evil-arbitrary-service");
    assert!(!resp2.success);
    assert_eq!(
        resp2.error.expect("error").code,
        HelperErrorCode::DisallowedOperation
    );

    handle
        .join()
        .expect("session thread join")
        .expect("session pipe server ok");
}

#[test]
fn test_pipe_name_validation_and_token_file_consumption() {
    use locops_helper::read_and_consume_token;
    use locops_helper::transport::is_valid_locops_pipe_name;

    assert!(is_valid_locops_pipe_name(
        r"\\.\pipe\locops-helper-123-abc_XYZ"
    ));
    assert!(!is_valid_locops_pipe_name(r"\\.\pipe\arbitrary-pipe"));
    assert!(!is_valid_locops_pipe_name(r"\\.\pipe\locops-helper-"));
    assert!(!is_valid_locops_pipe_name(
        r"\\.\pipe\locops-helper-..\evil"
    ));

    let dir = tempfile::tempdir().expect("tempdir");
    let tok_path = dir.path().join("session.tok");
    let secret = generate_session_token();
    std::fs::write(&tok_path, format!("{secret}\n")).expect("write token file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            read_and_consume_token(Some(&tok_path)).is_err(),
            "token file with 0o644 permissions must be rejected"
        );
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let loaded = read_and_consume_token(Some(&tok_path)).expect("consume valid token file");
    assert_eq!(loaded.as_str(), secret);
    assert!(
        !tok_path.exists(),
        "read_and_consume_token must unlink token file immediately after reading"
    );
}

#[cfg(target_os = "windows")]
#[test]
fn test_windows_named_pipe_rejects_mismatched_os_peer_pid() {
    use std::fs::OpenOptions;
    use std::sync::mpsc;
    use std::thread;

    use locops_helper::transport::windows_pipe::serve_single_named_pipe;
    use locops_platform::helper::framing::{read_response, write_request};

    let token = generate_session_token();
    let real_pid = std::process::id();
    let bogus_expected_pid = real_pid.saturating_add(1);
    let pipe_name = format!(
        r"\\.\pipe\locops-helper-pid-reject-{real_pid}-{}",
        &token[..12]
    );
    let server = HelperServer::new(&token, Some(bogus_expected_pid)).expect("server init");

    let (ready_tx, ready_rx) = mpsc::channel();
    let pipe_for_thread = pipe_name.clone();
    let handle = thread::spawn(move || {
        serve_single_named_pipe(&pipe_for_thread, &server, Some(real_pid), Some(ready_tx))
    });

    let bound_pipe = ready_rx.recv().expect("named pipe server ready");
    let mut client_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&bound_pipe)
        .expect("connect to restricted named pipe");

    // Client spoofs expected_pid inside JSON payload, but kernel GetNamedPipeClientProcessId returns real_pid
    let req = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        bogus_expected_pid,
        &token,
    );
    write_request(&mut client_file, &req).expect("write pipe request");
    let resp = read_response(&mut client_file)
        .expect("read pipe response")
        .expect("some response");
    drop(client_file);

    handle
        .join()
        .expect("pipe thread join")
        .expect("pipe server ok");

    assert!(!resp.success);
    assert_eq!(
        resp.error.expect("error").code,
        HelperErrorCode::UnauthorizedCaller
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_unix_socket_roundtrip_0600_and_so_peercred() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::thread;

    use locops_helper::read_and_consume_token;
    use locops_helper::transport::linux_socket::{
        serve_single_unix_socket_with_ready, validate_unix_socket_path,
    };
    use locops_platform::helper::framing::{read_response, write_request};

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 tempdir");
    let sock_path = dir.path().join("locops-helper-test.sock");
    let token = generate_session_token();
    let pid = std::process::id();
    // SAFETY: `libc::geteuid()` takes no pointers and always succeeds.
    let uid = unsafe { libc::geteuid() };

    // Non-allowlisted socket filename or symlink token file must fail closed
    assert!(validate_unix_socket_path(&dir.path().join("arbitrary.sock"), uid).is_err());
    let real_tok = dir.path().join("real.tok");
    let sym_tok = dir.path().join("sym.tok");
    std::fs::write(&real_tok, "tok123").unwrap();
    std::os::unix::fs::symlink(&real_tok, &sym_tok).unwrap();
    assert!(read_and_consume_token(Some(&sym_tok)).is_err());

    let server = HelperServer::new(&token, Some(pid)).expect("server init");
    let (ready_tx, ready_rx) = mpsc::channel();
    let sock_for_thread = sock_path.clone();
    let handle = thread::spawn(move || {
        serve_single_unix_socket_with_ready(&sock_for_thread, &server, uid, Some(ready_tx))
    });

    let bound_sock = ready_rx.recv().expect("unix socket bound");
    assert_eq!(bound_sock, sock_path);

    let mode = std::fs::metadata(&sock_path)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "Unix socket permissions must be 0o600");

    let mut stream = UnixStream::connect(&sock_path).expect("connect to helper unix socket");
    let req = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "custom-gateway-evil".to_string(),
            action: ServiceAction::Stop,
        },
        pid,
        &token,
    );
    write_request(&mut stream, &req).expect("write unix socket request");
    let resp = read_response(&mut stream)
        .expect("read unix socket response")
        .expect("some response");
    drop(stream);

    handle
        .join()
        .expect("unix socket thread join")
        .expect("unix socket server ok");

    assert_eq!(resp.request_id, req.id);
    assert!(!resp.success);
    assert_eq!(
        resp.error.expect("error").code,
        HelperErrorCode::DisallowedOperation
    );
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_unix_socket_rejects_mismatched_pid_and_uid() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc;
    use std::thread;

    use locops_helper::transport::linux_socket::{
        serve_single_unix_socket_with_ready, validate_unix_socket_path, verify_unix_peer_uid,
    };
    use locops_platform::helper::framing::{read_response, write_request};

    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 tempdir");
    let token = generate_session_token();
    let real_pid = std::process::id();
    let bogus_pid = real_pid.saturating_add(1);
    // SAFETY: `libc::geteuid()` takes no pointers and always succeeds.
    let uid = unsafe { libc::geteuid() };

    // 1. Mismatched expected_pid rejected via SO_PEERCRED
    let sock_pid = dir.path().join("locops-helper-badpid.sock");
    let server_bad_pid = HelperServer::new(&token, Some(bogus_pid)).expect("server init");
    let (ready_tx, ready_rx) = mpsc::channel();
    let sock_pid_thread = sock_pid.clone();
    let h1 = thread::spawn(move || {
        serve_single_unix_socket_with_ready(&sock_pid_thread, &server_bad_pid, uid, Some(ready_tx))
    });
    ready_rx.recv().expect("badpid socket bound");

    let mut stream = UnixStream::connect(&sock_pid).expect("connect badpid socket");
    let req = PrivilegedRequest::new(
        PrivilegedOperation::ServiceControl {
            service_name: "caddy".to_string(),
            action: ServiceAction::Start,
        },
        bogus_pid,
        &token,
    );
    write_request(&mut stream, &req).expect("write request");
    let resp = read_response(&mut stream)
        .expect("read response")
        .expect("response");
    drop(stream);
    h1.join().expect("thread join").expect("server exit ok");
    assert!(!resp.success);
    assert_eq!(
        resp.error.expect("error").code,
        HelperErrorCode::UnauthorizedCaller
    );

    // 2. Mismatched expected_uid rejected both by dir ownership guard and kernel SO_PEERCRED check
    let wrong_uid = if uid == 0 {
        65534
    } else {
        uid.saturating_add(1)
    };
    let sock_uid = dir.path().join("locops-helper-baduid.sock");
    let dir_err = validate_unix_socket_path(&sock_uid, wrong_uid)
        .expect_err("non-owner runtime dir must be rejected when uid != dir_owner");
    assert_eq!(dir_err.kind(), std::io::ErrorKind::PermissionDenied);

    let listener = std::os::unix::net::UnixListener::bind(&sock_uid).expect("bind socket");
    let _client = UnixStream::connect(&sock_uid).expect("connect socket");
    let (accepted, _) = listener.accept().expect("accept socket");
    let uid_err =
        verify_unix_peer_uid(&accepted, wrong_uid).expect_err("SO_PEERCRED wrong UID must fail");
    assert_eq!(uid_err.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn test_build_pipe_sddl_includes_medium_integrity_and_caller_sid() {
    use locops_helper::transport::build_pipe_sddl;

    let caller_sid = "S-1-5-21-100-200-300-1001";
    let sddl = build_pipe_sddl(caller_sid);

    assert!(
        sddl.contains("(A;;GRGW;;;S-1-5-21-100-200-300-1001)"),
        "SDDL must grant GRGW only to caller SID: {sddl}"
    );
    assert!(
        sddl.contains("S:(ML;;NW;;;ME)"),
        "SDDL must set Medium Mandatory Integrity Label (No-Write-Up) so Medium-IL desktop client can connect to High-IL helper: {sddl}"
    );
}
