//! Pure domain models, validation, redaction, and preview diff calculation for Backup & Restore (LOC-0071).
//!
//! Security & compatibility invariants:
//! - Plaintext backups NEVER contain TLS private keys or unredacted sensitive route header values.
//! - Untrusted backup bundles are strictly bounded and structurally validated prior to preview or restore.
//! - Masked `[REDACTED]` placeholders are never persisted as literal header values during restore.

mod planner;
mod types;
mod validation;

#[cfg(test)]
mod tests;

pub use planner::*;
pub use types::*;
pub use validation::*;
