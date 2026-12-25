//! Bounded subprocess execution helpers preventing indefinite hangs on external OS tools.

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use locops_core::domain::app_error::AppError;

/// Default timeout for bounded OS utility invocations (10 seconds).
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum bytes captured from subprocess stdout or stderr (2 MiB).
pub const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Executes a prepared `Command` with an explicit timeout, draining stdout/stderr safely
/// to avoid pipe deadlocks and terminating the child process if the timeout expires.
pub fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<Output, AppError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::platform(format!("Failed to spawn process: {e}")))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe
                .take(MAX_SUBPROCESS_OUTPUT_BYTES as u64)
                .read_to_end(&mut buf);
        }
        buf
    });

    let stderr_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe
                .take(MAX_SUBPROCESS_OUTPUT_BYTES as u64)
                .read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Detach reader threads on timeout so inherited pipe handles from grandchild
                    // processes cannot hang the caller indefinitely.
                    return Err(AppError::platform(format!(
                        "Command timed out after {}ms",
                        timeout.as_millis()
                    )));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AppError::platform(format!(
                    "Failed while waiting for process: {e}"
                )));
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_command_with_timeout_kills_slow_process() {
        #[cfg(target_os = "windows")]
        let mut cmd = {
            let mut c = Command::new("ping.exe");
            c.args(["-n", "10", "127.0.0.1"]);
            c
        };

        #[cfg(not(target_os = "windows"))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("10");
            c
        };

        let start = Instant::now();
        let err = run_command_with_timeout(&mut cmd, Duration::from_millis(120))
            .expect_err("slow process must time out");
        assert!(err.to_string().contains("timed out"));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timeout kill should return promptly"
        );
    }
}
