//! Caddy Gateway Provider integration module.
//!
//! Provides discovery, SSRF-safe Admin API client, and `GatewayProviderPort` implementation.

pub mod admin_client;
pub mod config;
pub mod converter;
pub mod discovery;
pub mod lifecycle;
pub mod provider;

pub use admin_client::{
    CaddyAdminClientPort, LoopbackCaddyAdminClient, MockCaddyAdminClient, DEFAULT_ADMIN_ENDPOINT,
    DEFAULT_PROBE_TIMEOUT_MS,
};
pub use config::{
    CaddyConfigGenerator, CaddyConfigParser, CaddyConfigService, CaddyConfigValidator,
    CustomTlsPemPair,
};
pub use discovery::{parse_caddy_version_output, CaddyDiscoveryService};
pub use lifecycle::CaddyLifecycleService;
pub use provider::CaddyGatewayProvider;

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Default timeout for bounded Caddy CLI invocations (10 seconds).
pub const DEFAULT_CADDY_CLI_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum bytes captured from Caddy CLI stdout or stderr (2 MiB).
const MAX_CADDY_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Executes a `Command` with an explicit timeout and bounded pipe draining to prevent hangs.
pub(crate) fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<Output, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("failed to spawn: {e}"))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stdout_pipe {
            let _ = pipe
                .take(MAX_CADDY_OUTPUT_BYTES as u64)
                .read_to_end(&mut buf);
        }
        buf
    });

    let stderr_handle = thread::spawn(move || -> Vec<u8> {
        let mut buf = Vec::new();
        if let Some(pipe) = stderr_pipe {
            let _ = pipe
                .take(MAX_CADDY_OUTPUT_BYTES as u64)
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
                    return Err(format!("process timed out after {}ms", timeout.as_millis()));
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed waiting for process: {e}"));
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
