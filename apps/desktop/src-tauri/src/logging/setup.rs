//! Logging initialization, multi-target subscriber configuration, and worker guard lifecycle.

use super::redactor::RedactingWriter;
use locops_core::domain::app_error::{AppError, ErrorCategory, ErrorCode};
use std::fs;
use std::path::Path;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

/// Container holding worker guards to prevent non-blocking log appenders from dropping prematurely.
pub struct LoggingGuards {
    /// Guard for the file-based non-blocking logger.
    pub file_guard: WorkerGuard,
    /// Guard for the stderr non-blocking logger.
    pub stderr_guard: WorkerGuard,
}

/// Initializes structured logging with dual targets (console and rotating file) and automated redaction.
///
/// # Errors
/// Returns `AppError` if log directory creation fails.
pub fn init_logging(log_dir: &Path) -> Result<Option<LoggingGuards>, AppError> {
    fs::create_dir_all(log_dir).map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Platform,
            format!(
                "Failed to create log directory at {}: {e}",
                log_dir.display()
            ),
        )
    })?;

    let file_appender = tracing_appender::rolling::daily(log_dir, "locops.log");
    let redacting_file = RedactingWriter::new(file_appender);
    let (non_blocking_file, file_guard) = tracing_appender::non_blocking(redacting_file);

    let redacting_stderr = RedactingWriter::new(std::io::stderr());
    let (non_blocking_stderr, stderr_guard) = tracing_appender::non_blocking(redacting_stderr);

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,locops=debug,locops_desktop_lib=debug"));

    let file_layer = tracing_subscriber::fmt::layer()
        .with_writer(non_blocking_file)
        .with_ansi(false)
        .with_target(true);

    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(non_blocking_stderr)
        .with_target(true);

    let subscriber = tracing_subscriber::registry()
        .with(env_filter)
        .with(stderr_layer)
        .with(file_layer);

    // Use try_init so multiple calls in tests or sub-runs don't panic.
    if subscriber.try_init().is_err() {
        tracing::debug!("Logging subscriber was already initialized");
    }

    Ok(Some(LoggingGuards {
        file_guard,
        stderr_guard,
    }))
}
