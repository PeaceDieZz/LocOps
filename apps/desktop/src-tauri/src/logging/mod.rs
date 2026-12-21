//! Structured, redacted logging and diagnostic log inspection subsystem.

pub mod reader;
pub mod redactor;
pub mod setup;

pub use reader::{get_log_info, read_recent_logs, LogInfo};
pub use redactor::redact_sensitive_text;
pub use setup::{init_logging, LoggingGuards};
