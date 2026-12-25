//! Out-of-process privileged helper CLI entrypoint (`locops-helper`, ADR-0027).

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use locops_helper::transport::serve_stream;
use locops_helper::{read_and_consume_token, HelperServer};

const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 900;
const MIN_IDLE_TIMEOUT_SECS: u64 = 30;
const MAX_IDLE_TIMEOUT_SECS: u64 = 3600;

enum Mode {
    Stdio,
    Pipe(String),
    SessionPipe(String),
    Socket(PathBuf),
}

struct CliConfig {
    mode: Mode,
    expected_pid: u32,
    expected_uid: Option<u32>,
    token_file: Option<PathBuf>,
    idle_timeout_secs: u64,
}

fn parse_args_from<I>(args: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter();
    let mut mode: Option<Mode> = None;
    let mut expected_pid: Option<u32> = None;
    let mut expected_uid: Option<u32> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut idle_timeout_secs = DEFAULT_IDLE_TIMEOUT_SECS;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--stdio" => mode = Some(Mode::Stdio),
            "--pipe" => {
                let val = args.next().ok_or("--pipe requires a pipe name")?;
                mode = Some(Mode::Pipe(val));
            }
            "--session-pipe" => {
                let val = args.next().ok_or("--session-pipe requires a pipe name")?;
                mode = Some(Mode::SessionPipe(val));
            }
            "--idle-timeout-secs" => {
                let val = args
                    .next()
                    .ok_or("--idle-timeout-secs requires a duration in seconds")?;
                let parsed = val
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid --idle-timeout-secs '{val}': {e}"))?;
                idle_timeout_secs = parsed.clamp(MIN_IDLE_TIMEOUT_SECS, MAX_IDLE_TIMEOUT_SECS);
            }
            "--socket" => {
                let val = args.next().ok_or("--socket requires a path")?;
                mode = Some(Mode::Socket(PathBuf::from(val)));
            }
            "--expected-pid" => {
                let val = args.next().ok_or("--expected-pid requires a PID")?;
                let pid = val
                    .parse::<u32>()
                    .map_err(|e| format!("Invalid --expected-pid '{val}': {e}"))?;
                if pid == 0 {
                    return Err("--expected-pid cannot be 0".to_string());
                }
                expected_pid = Some(pid);
            }
            "--expected-uid" => {
                let val = args.next().ok_or("--expected-uid requires a UID")?;
                let uid = val
                    .parse::<u32>()
                    .map_err(|e| format!("Invalid --expected-uid '{val}': {e}"))?;
                expected_uid = Some(uid);
            }
            "--token-file" => {
                let val = args.next().ok_or("--token-file requires a path")?;
                token_file = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!("Unknown locops-helper flag: '{other}'"));
            }
        }
    }

    let mode =
        mode.ok_or("One of --stdio, --pipe, --session-pipe, or --socket must be specified")?;
    let expected_pid = expected_pid.ok_or("--expected-pid is required")?;
    if matches!(mode, Mode::Socket(_)) && expected_uid.is_none() {
        return Err("--expected-uid is required when using --socket".to_string());
    }

    Ok(CliConfig {
        mode,
        expected_pid,
        expected_uid,
        token_file,
        idle_timeout_secs,
    })
}

fn parse_args() -> Result<CliConfig, String> {
    parse_args_from(std::env::args().skip(1))
}

fn verify_expected_caller_image(expected_pid: u32) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let helper_exe = std::env::current_exe()
            .map_err(|e| format!("Failed resolving current helper binary path: {e}"))?;
        let caller_exe = locops_platform::windows::security::query_process_image_path(expected_pid)
            .map_err(|e| {
                format!("Failed resolving caller image path for PID {expected_pid}: {e}")
            })?;
        let helper_canon = std::fs::canonicalize(&helper_exe).unwrap_or(helper_exe);
        let caller_canon = std::fs::canonicalize(&caller_exe).unwrap_or(caller_exe);
        if !locops_helper::is_allowed_caller_image_path(
            &caller_canon,
            &helper_canon,
            cfg!(debug_assertions),
        ) {
            return Err(format!(
                "Caller binary '{}' is not authorized to invoke elevated locops-helper '{}'",
                caller_canon.display(),
                helper_canon.display()
            ));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = expected_pid;
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let cfg = parse_args()?;
    if matches!(cfg.mode, Mode::Pipe(_) | Mode::SessionPipe(_)) {
        verify_expected_caller_image(cfg.expected_pid)?;
    }
    let token = read_and_consume_token(cfg.token_file.as_deref())?;
    let server = HelperServer::new(token.as_str(), Some(cfg.expected_pid))
        .map_err(|e| format!("Failed initializing HelperServer: {}", e.message))?;

    match cfg.mode {
        Mode::Stdio => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut reader = stdin.lock();
            let mut writer = stdout.lock();
            serve_stream(&mut reader, &mut writer, &server, None)
                .map_err(|e| format!("stdio IPC error: {e}"))
        }
        Mode::Pipe(pipe_name) => {
            #[cfg(target_os = "windows")]
            {
                use std::sync::{
                    atomic::{AtomicBool, Ordering},
                    Arc,
                };
                use std::time::Duration;

                let finished = Arc::new(AtomicBool::new(false));
                let finished_watchdog = Arc::clone(&finished);
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        if finished_watchdog.load(Ordering::Relaxed) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    if !finished_watchdog.load(Ordering::Relaxed) {
                        eprintln!(
                            "locops-helper error: timed out waiting for client pipe transaction"
                        );
                        std::process::exit(2);
                    }
                });

                let res = locops_helper::transport::windows_pipe::serve_single_named_pipe(
                    &pipe_name,
                    &server,
                    Some(cfg.expected_pid),
                    None,
                )
                .map_err(|e| format!("Named pipe IPC error: {e}"));
                finished.store(true, Ordering::Relaxed);
                res
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = pipe_name;
                Err("--pipe mode is only supported on Windows".to_string())
            }
        }
        Mode::SessionPipe(pipe_name) => {
            #[cfg(target_os = "windows")]
            {
                locops_helper::transport::windows_pipe::serve_windows_named_pipe_session(
                    &pipe_name,
                    &server,
                    cfg.expected_pid,
                    cfg.idle_timeout_secs,
                    None,
                )
                .map_err(|e| format!("Session named pipe IPC error: {e}"))
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (pipe_name, cfg.idle_timeout_secs);
                Err("--session-pipe mode is only supported on Windows".to_string())
            }
        }
        Mode::Socket(socket_path) => {
            #[cfg(target_os = "linux")]
            {
                let expected_uid = cfg
                    .expected_uid
                    .ok_or("--expected-uid is required when using --socket")?;
                locops_helper::transport::linux_socket::serve_single_unix_socket(
                    &socket_path,
                    &server,
                    expected_uid,
                )
                .map_err(|e| format!("Unix socket IPC error: {e}"))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (socket_path, cfg.expected_uid);
                Err("--socket mode is only supported on Linux".to_string())
            }
        }
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "windows")]
    locops_platform::windows::security::harden_dll_search_path();

    if let Err(err) = run() {
        eprintln!("locops-helper error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_session_pipe_args_and_clamps() {
        let cfg = parse_args_from([
            "--session-pipe".to_string(),
            r"\\.\pipe\locops-helper-sess-test".to_string(),
            "--expected-pid".to_string(),
            "4242".to_string(),
            "--token-file".to_string(),
            "tok.txt".to_string(),
            "--idle-timeout-secs".to_string(),
            "5".to_string(),
        ])
        .expect("valid session args");
        assert!(matches!(cfg.mode, Mode::SessionPipe(_)));
        assert_eq!(cfg.expected_pid, 4242);
        assert_eq!(cfg.idle_timeout_secs, MIN_IDLE_TIMEOUT_SECS);

        let high = parse_args_from([
            "--session-pipe".to_string(),
            r"\\.\pipe\locops-helper-sess-test".to_string(),
            "--expected-pid".to_string(),
            "4242".to_string(),
            "--idle-timeout-secs".to_string(),
            "999999".to_string(),
        ])
        .expect("clamped max idle timeout");
        assert_eq!(high.idle_timeout_secs, MAX_IDLE_TIMEOUT_SECS);

        assert!(parse_args_from([
            "--session-pipe".to_string(),
            r"\\.\pipe\locops-helper-sess-test".to_string(),
            "--expected-pid".to_string(),
            "0".to_string(),
        ])
        .is_err());
    }
}
