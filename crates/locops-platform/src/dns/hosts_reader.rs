//! Cross-platform read-only parser for system hosts files.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use locops_core::domain::app_error::AppError;
use locops_core::domain::dns::{HostsFileEntry, HostsFileInspection};
use locops_core::domain::models::DomainName;
use locops_core::ports::HostsFilePort;

/// Returns the default platform-specific path to the system `hosts` file.
#[must_use]
pub fn default_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(system_root) = std::env::var("SystemRoot") {
            PathBuf::from(system_root).join(r"System32\drivers\etc\hosts")
        } else {
            PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
        }
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Cross-platform read-only hosts file inspector.
#[derive(Debug, Clone)]
pub struct NativeHostsFileReader {
    path: PathBuf,
}

impl Default for NativeHostsFileReader {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeHostsFileReader {
    /// Creates a new reader pointing to the default system hosts path.
    #[must_use]
    pub fn new() -> Self {
        Self {
            path: default_hosts_path(),
        }
    }

    /// Creates a reader pointing to a custom hosts file path (useful for testing and container environments).
    #[must_use]
    pub fn with_path(path: PathBuf) -> Self {
        Self { path }
    }
}

impl HostsFilePort for NativeHostsFileReader {
    fn hosts_file_path(&self) -> &Path {
        &self.path
    }

    fn read_all_entries(&self) -> Result<Vec<HostsFileEntry>, AppError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }

        let file = File::open(&self.path).map_err(|e| {
            AppError::io(format!(
                "failed to open hosts file at '{}': {e}",
                self.path.display()
            ))
        })?;

        let reader = BufReader::new(file);
        let mut entries = Vec::new();

        for (idx, line_res) in reader.lines().enumerate() {
            let line_num = idx + 1;
            let line = line_res.map_err(|e| {
                AppError::io(format!(
                    "error reading line {line_num} from hosts file: {e}"
                ))
            })?;

            // Strip trailing comments starting with '#'
            let content = match line.find('#') {
                Some(comment_idx) => &line[..comment_idx],
                None => &line[..],
            };

            let mut tokens = content.split_whitespace();
            let ip_token = match tokens.next() {
                Some(token) => token,
                None => continue, // Empty or whitespace/comment-only line
            };

            let ip: IpAddr = match ip_token.parse() {
                Ok(parsed_ip) => parsed_ip,
                Err(_) => continue, // Invalid IP format on this line, skip gracefully
            };

            for hostname in tokens {
                let trimmed = hostname.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    entries.push(HostsFileEntry {
                        ip,
                        hostname: trimmed,
                        line_number: line_num,
                    });
                }
            }
        }

        Ok(entries)
    }

    fn inspect_domain(&self, domain: &DomainName) -> Result<HostsFileInspection, AppError> {
        let exists = self.path.exists();
        if !exists {
            return Ok(HostsFileInspection {
                path: self.path.to_string_lossy().to_string(),
                exists: false,
                total_entries: 0,
                matching_entries: Vec::new(),
            });
        }

        let all_entries = self.read_all_entries()?;
        let target = domain.as_str().to_ascii_lowercase();

        let matching_entries: Vec<HostsFileEntry> = all_entries
            .iter()
            .filter(|e| e.hostname == target)
            .cloned()
            .collect();

        Ok(HostsFileInspection {
            path: self.path.to_string_lossy().to_string(),
            exists: true,
            total_entries: all_entries.len(),
            matching_entries,
        })
    }
}
