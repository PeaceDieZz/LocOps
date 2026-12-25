//! Safe bounded log file reader for diagnostic UI views and inspections.

use crate::logging::redactor::redact_sensitive_text;
use locops_core::domain::app_error::{AppError, ErrorCategory, ErrorCode};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Component, Path};

const LOG_TAIL_WINDOW_BYTES: u64 = 256 * 1024;

fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn is_safe_single_filename(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

/// High-level diagnostic telemetry for application logs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogInfo {
    /// Canonical directory path where logs reside.
    pub log_dir: String,
    /// Filename of the most recently modified active log file.
    pub active_file: Option<String>,
    /// Number of log files currently in the directory.
    pub file_count: usize,
    /// Aggregate byte size of all log files.
    pub total_size_bytes: u64,
}

/// Gathers log file directory diagnostics.
///
/// # Errors
/// Returns an `AppError` if directory query fails.
pub fn get_log_info(log_dir: &Path) -> Result<LogInfo, AppError> {
    if !log_dir.exists() {
        return Ok(LogInfo {
            log_dir: log_dir.display().to_string(),
            active_file: None,
            file_count: 0,
            total_size_bytes: 0,
        });
    }

    if is_reparse_or_symlink(log_dir) {
        return Err(AppError::new(
            ErrorCode::ValidationFailed,
            ErrorCategory::Platform,
            "Refusing to read log directory through a symlink or reparse point",
        ));
    }

    let entries = fs::read_dir(log_dir).map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Platform,
            format!("Failed to read log directory: {e}"),
        )
    })?;

    let mut file_count = 0;
    let mut total_size_bytes = 0u64;
    let mut newest_time = None;
    let mut active_file = None;

    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink()
                || !meta.file_type().is_file()
                || is_reparse_or_symlink(&path)
            {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name.starts_with("locops.log") || name.ends_with(".log") {
                file_count += 1;
                total_size_bytes += meta.len();
                if let Ok(modified) = meta.modified() {
                    if newest_time.is_none() || Some(modified) > newest_time {
                        newest_time = Some(modified);
                        active_file = Some(name.to_string());
                    }
                }
            }
        }
    }

    Ok(LogInfo {
        log_dir: log_dir.display().to_string(),
        active_file,
        file_count,
        total_size_bytes,
    })
}

/// Safely reads the last `max_lines` (bounded between 1 and 200) from the active log file.
///
/// # Errors
/// Returns an `AppError` if file cannot be read.
pub fn read_recent_logs(log_dir: &Path, max_lines: Option<usize>) -> Result<Vec<String>, AppError> {
    let limit = max_lines.unwrap_or(100).clamp(1, 200);

    let info = get_log_info(log_dir)?;
    let active_filename = match info.active_file {
        Some(name) => name,
        None => return Ok(Vec::new()),
    };

    if !is_safe_single_filename(&active_filename) {
        return Err(AppError::new(
            ErrorCode::ValidationFailed,
            ErrorCategory::Platform,
            "Unsafe active log filename",
        ));
    }

    let target_path = log_dir.join(&active_filename);
    if is_reparse_or_symlink(&target_path) {
        return Err(AppError::new(
            ErrorCode::ValidationFailed,
            ErrorCategory::Platform,
            "Refusing to open log file through a symlink or reparse point",
        ));
    }
    let file = File::open(&target_path).map_err(|e| {
        AppError::new(
            ErrorCode::IoError,
            ErrorCategory::Platform,
            format!("Failed to open log file: {e}"),
        )
    })?;

    let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut reader = BufReader::new(file);
    if file_len > LOG_TAIL_WINDOW_BYTES {
        let _ = reader.seek(SeekFrom::End(-(LOG_TAIL_WINDOW_BYTES as i64)));
        let mut partial_first_line = String::new();
        let _ = reader.read_line(&mut partial_first_line);
    }

    let mut ring: VecDeque<String> = VecDeque::with_capacity(limit);
    let mut in_private_key_block = false;

    for line_result in reader.lines() {
        match line_result {
            Ok(line) => {
                if in_private_key_block {
                    if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                        in_private_key_block = false;
                    }
                    continue;
                }

                // If tail-seek landed mid-PEM block, scrub any preceding body lines back to the
                // previous spaced log entry and emit a redaction marker.
                if line.contains("-----END ")
                    && line.contains("PRIVATE KEY-----")
                    && !line.contains("-----BEGIN ")
                {
                    while let Some(prev) = ring.back() {
                        if !prev.is_empty() && !prev.contains(' ') && !prev.contains('\t') {
                            ring.pop_back();
                        } else {
                            break;
                        }
                    }
                    if ring.len() == limit {
                        ring.pop_front();
                    }
                    ring.push_back("[REDACTED_PRIVATE_KEY]".to_string());
                    continue;
                }

                let redacted = redact_sensitive_text(&line);
                if redacted.contains("-----BEGIN ")
                    && redacted.contains("PRIVATE KEY-----")
                    && !redacted.contains("-----END ")
                {
                    in_private_key_block = true;
                    if ring.len() == limit {
                        ring.pop_front();
                    }
                    ring.push_back("[REDACTED_PRIVATE_KEY]".to_string());
                    continue;
                }

                if ring.len() == limit {
                    ring.pop_front();
                }
                ring.push_back(redacted);
            }
            Err(e) => {
                if ring.len() == limit {
                    ring.pop_front();
                }
                ring.push_back(format!("[LOG READ ERROR: {e}]"));
            }
        }
    }

    Ok(ring.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_get_log_info_empty_and_populated() {
        let dir = tempdir().unwrap();
        let log_dir = dir.path();

        let empty_info = get_log_info(log_dir).unwrap();
        assert_eq!(empty_info.file_count, 0);
        assert_eq!(empty_info.active_file, None);

        let file1 = log_dir.join("locops.log.2026-11-10");
        let mut f1 = File::create(&file1).unwrap();
        f1.write_all(b"line 1\nline 2\n").unwrap();
        drop(f1);

        let file2 = log_dir.join("locops.log.2026-11-12");
        let mut f2 = File::create(&file2).unwrap();
        f2.write_all(b"line 3\n").unwrap();
        drop(f2);

        let info = get_log_info(log_dir).unwrap();
        assert_eq!(info.file_count, 2);
        assert!(info.total_size_bytes > 0);
        assert!(info.active_file.is_some());
    }

    #[test]
    fn test_read_recent_logs_bounded() {
        let dir = tempdir().unwrap();
        let log_file = dir.path().join("locops.log.2026-11-12");
        let mut f = File::create(&log_file).unwrap();
        for i in 1..=50 {
            writeln!(f, "Log line {i}").unwrap();
        }
        drop(f);

        let lines = read_recent_logs(dir.path(), Some(10)).unwrap();
        assert_eq!(lines.len(), 10);
        assert_eq!(lines[0], "Log line 41");
        assert_eq!(lines[9], "Log line 50");
    }

    #[test]
    fn test_read_recent_logs_missing_dir() {
        let missing = Path::new("D:/nonexistent/logs/path");
        let lines = read_recent_logs(missing, Some(10)).unwrap();
        assert!(lines.is_empty());
    }

    #[test]
    fn test_read_recent_logs_masks_split_multiline_pem_across_tail_boundary() {
        let dir = tempdir().unwrap();
        let log_file = dir.path().join("locops.log.2026-11-26");
        let mut f = File::create(&log_file).unwrap();
        writeln!(f, "entry 1").unwrap();
        writeln!(f, "-----BEGIN EC PRIVATE KEY-----").unwrap();
        writeln!(f, "SECRET_BODY_LINE_ONE").unwrap();
        writeln!(f, "SECRET_BODY_LINE_TWO").unwrap();
        writeln!(f, "-----END EC PRIVATE KEY-----").unwrap();
        writeln!(f, "tail line A").unwrap();
        writeln!(f, "tail line B").unwrap();
        drop(f);

        let lines = read_recent_logs(dir.path(), Some(3)).unwrap();
        let joined = lines.join("\n");
        assert!(!joined.contains("SECRET_BODY_LINE_ONE"));
        assert!(!joined.contains("SECRET_BODY_LINE_TWO"));
        assert!(joined.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(joined.contains("tail line A"));
        assert!(joined.contains("tail line B"));
    }

    #[test]
    fn test_log_reader_safe_single_filename_rejects_traversal() {
        assert!(is_safe_single_filename("locops.log.2026-11-26"));
        assert!(!is_safe_single_filename(""));
        assert!(!is_safe_single_filename("../secret.log"));
        assert!(!is_safe_single_filename("sub/locops.log"));
        assert!(!is_safe_single_filename("sub\\locops.log"));
        assert!(!is_safe_single_filename(".."));
    }

    #[test]
    fn test_read_recent_logs_seeks_tail_on_large_files_and_redacts_split_pem() {
        let dir = tempdir().unwrap();
        let log_file = dir.path().join("locops.log.2026-12-25");
        let mut f = File::create(&log_file).unwrap();
        for i in 0..6000 {
            writeln!(
                f,
                "2026-12-25T00:00:00Z INFO filler entry line number {i:05} padding payload"
            )
            .unwrap();
        }
        writeln!(f, "2026-12-25T00:00:01Z INFO before split pem").unwrap();
        writeln!(f, "-----BEGIN PRIVATE KEY-----").unwrap();
        writeln!(f, "SECRET_TAIL_BODY_1").unwrap();
        writeln!(f, "SECRET_TAIL_BODY_2").unwrap();
        writeln!(f, "-----END PRIVATE KEY-----").unwrap();
        writeln!(f, "2026-12-25T00:00:02Z INFO final tail line").unwrap();
        drop(f);

        assert!(std::fs::metadata(&log_file).unwrap().len() > LOG_TAIL_WINDOW_BYTES);
        let lines = read_recent_logs(dir.path(), Some(5)).unwrap();
        let joined = lines.join("\n");
        assert!(!joined.contains("SECRET_TAIL_BODY_1"));
        assert!(!joined.contains("SECRET_TAIL_BODY_2"));
        assert!(joined.contains("[REDACTED_PRIVATE_KEY]"));
        assert!(joined.contains("final tail line"));
    }
}
