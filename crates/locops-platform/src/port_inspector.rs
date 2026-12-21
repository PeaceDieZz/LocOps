//! Non-destructive local TCP port availability probe.

use std::net::TcpListener;

use locops_core::domain::{AppError, PortStatus};
use locops_core::ports::PortInspectorPort;

/// Native socket-based TCP port inspector that tests local binding availability.
#[derive(Debug, Clone, Default)]
pub struct NativePortInspector;

impl NativePortInspector {
    /// Creates a new native port inspector.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl PortInspectorPort for NativePortInspector {
    fn check_tcp_port(&self, port: u16) -> Result<PortStatus, AppError> {
        // Step 1: Probe IPv4 loopback (127.0.0.1)
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(loopback_listener) => {
                // Loopback is free. Drop listener so we can test 0.0.0.0
                drop(loopback_listener);

                // Step 2: Probe all interfaces (0.0.0.0)
                match TcpListener::bind(("0.0.0.0", port)) {
                    Ok(all_listener) => {
                        drop(all_listener);
                        Ok(PortStatus::Available)
                    }
                    Err(err) => {
                        let kind = err.kind();
                        let raw = err.raw_os_error();

                        // EADDRINUSE / WSAEADDRINUSE (10048 on Windows, 98 on Linux)
                        if kind == std::io::ErrorKind::AddrInUse
                            || raw == Some(10048)
                            || raw == Some(98)
                        {
                            Ok(PortStatus::Bound {
                                scope: "0.0.0.0".to_string(),
                            })
                        } else if kind == std::io::ErrorKind::PermissionDenied
                            || raw == Some(10013)
                            || raw == Some(13)
                        {
                            Ok(PortStatus::PermissionDenied)
                        } else {
                            Ok(PortStatus::Conflict {
                                reason: format!("Failed binding 0.0.0.0:{port}: {err}"),
                            })
                        }
                    }
                }
            }
            Err(err) => {
                let kind = err.kind();
                let raw = err.raw_os_error();

                if kind == std::io::ErrorKind::AddrInUse || raw == Some(10048) || raw == Some(98) {
                    Ok(PortStatus::Bound {
                        scope: "127.0.0.1".to_string(),
                    })
                } else if kind == std::io::ErrorKind::PermissionDenied
                    || raw == Some(10013)
                    || raw == Some(13)
                {
                    Ok(PortStatus::PermissionDenied)
                } else {
                    Ok(PortStatus::Conflict {
                        reason: format!("Failed binding 127.0.0.1:{port}: {err}"),
                    })
                }
            }
        }
    }
}
