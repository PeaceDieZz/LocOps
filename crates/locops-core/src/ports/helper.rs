//! Port definition for communicating with the privileged helper.

use serde::{Deserialize, Serialize};

use crate::domain::app_error::AppError;
use crate::domain::helper::{PrivilegedRequest, PrivilegedResponse};
use crate::domain::platform::PlatformKind;

/// Runtime diagnostic health state reported by the privileged helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperHealth {
    /// Active helper protocol version.
    pub protocol_version: u32,
    /// Whether the helper process is executing with elevated administrative privileges.
    pub is_elevated: bool,
    /// Operating system platform reported by the helper.
    pub platform: PlatformKind,
}

/// Port defining privileged helper dispatch and health inspection operations.
pub trait PrivilegedHelperPort: Send + Sync {
    /// Dispatches a validated privileged request across the secure IPC channel.
    fn execute(&self, request: &PrivilegedRequest) -> Result<PrivilegedResponse, AppError>;

    /// Inspects the connectivity and elevation status of the privileged helper.
    fn check_health(&self) -> Result<HelperHealth, AppError>;
}
