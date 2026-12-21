//! Deterministic in-memory test double for `DockerDiscoveryPort` (LOC-0061).

use std::sync::Mutex;

use locops_core::domain::app_error::AppError;
use locops_core::domain::docker::{
    DockerAvailability, DockerBackendKind, DockerContainerSummary, DockerDiscoveryReport,
};
use locops_core::ports::DockerDiscoveryPort;

/// Thread-safe configurable test double implementing `DockerDiscoveryPort`.
#[derive(Debug, Default)]
pub struct InMemoryDockerDiscoveryAdapter {
    report: Mutex<Option<DockerDiscoveryReport>>,
}

impl InMemoryDockerDiscoveryAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_containers(containers: Vec<DockerContainerSummary>) -> Self {
        Self {
            report: Mutex::new(Some(DockerDiscoveryReport {
                availability: DockerAvailability::Available,
                backend_kind: DockerBackendKind::InMemory,
                engine_version: Some("27.0.0-test".to_string()),
                security_notice_code: None,
                containers,
                collected_at_epoch_s: 1_700_000_000,
                error_details: None,
            })),
        }
    }

    #[must_use]
    pub fn with_availability(availability: DockerAvailability) -> Self {
        Self {
            report: Mutex::new(Some(DockerDiscoveryReport {
                availability,
                backend_kind: DockerBackendKind::InMemory,
                engine_version: None,
                security_notice_code: (availability == DockerAvailability::PermissionDenied)
                    .then(|| "linux_docker_group_privilege".to_string()),
                containers: Vec::new(),
                collected_at_epoch_s: 1_700_000_000,
                error_details: None,
            })),
        }
    }

    pub fn set_report(&self, next: DockerDiscoveryReport) {
        if let Ok(mut guard) = self.report.lock() {
            *guard = Some(next);
        }
    }
}

impl DockerDiscoveryPort for InMemoryDockerDiscoveryAdapter {
    fn discover_running_containers(&self) -> Result<DockerDiscoveryReport, AppError> {
        let guard = self
            .report
            .lock()
            .map_err(|_| AppError::internal("InMemoryDockerDiscoveryAdapter lock poisoned"))?;
        Ok(guard.clone().unwrap_or_else(|| DockerDiscoveryReport {
            availability: DockerAvailability::Available,
            backend_kind: DockerBackendKind::InMemory,
            engine_version: Some("27.0.0-test".to_string()),
            security_notice_code: None,
            containers: Vec::new(),
            collected_at_epoch_s: 1_700_000_000,
            error_details: None,
        }))
    }
}
