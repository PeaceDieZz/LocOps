//! Standalone, ACL-preserving cleaner for LocOps-managed `hosts` entries during uninstallation.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Storage::FileSystem::{ReplaceFileW, REPLACEFILE_WRITE_THROUGH};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::error::{InstallerError, InstallerResult};
use crate::validation::ensure_no_reparse_points;

// Must stay byte-for-byte identical to `locops_core::domain::dns::MANAGED_HOSTS_*_MARKER`.
const MANAGED_HOSTS_START_MARKER: &str = "# >>> LocOps Managed Hosts (DO NOT EDIT THIS BLOCK)";
const MANAGED_HOSTS_END_MARKER: &str = "# <<< LocOps Managed Hosts";
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

fn read_utf8_nofollow(path: &Path) -> InstallerResult<String> {
    ensure_no_reparse_points(path)?;
    let meta = fs::symlink_metadata(path).map_err(|e| {
        InstallerError::io(format!(
            "Failed inspecting hosts file '{}': {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(InstallerError::validation(format!(
            "Refusing to access non-regular or symlinked hosts path '{}'",
            path.display()
        )));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| {
            InstallerError::io(format!(
                "Failed opening hosts file '{}': {e}",
                path.display()
            ))
        })?;
    let mut raw = String::new();
    file.read_to_string(&mut raw).map_err(|e| {
        InstallerError::io(format!(
            "Failed reading hosts file '{}': {e}",
            path.display()
        ))
    })?;
    Ok(raw)
}

#[must_use]
pub fn default_hosts_path() -> PathBuf {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` is a writable stack/heap UTF-16 buffer of `buf.len()` code units.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let sys32 = if len > 0 && len < buf.len() {
        let s = String::from_utf16_lossy(&buf[..len]);
        if !s.is_empty() {
            PathBuf::from(s)
        } else {
            PathBuf::from(r"C:\Windows\System32")
        }
    } else {
        PathBuf::from(r"C:\Windows\System32")
    };
    sys32.join(r"drivers\etc\hosts")
}

#[derive(Clone, Copy)]
struct ParsedLine<'a> {
    text: &'a str,
    had_cr: bool,
}

fn split_lines(body: &str) -> (Vec<ParsedLine<'_>>, &'static str, bool) {
    let ends_with_nl = body.ends_with('\n');
    let eol = if body.contains("\r\n") {
        "\r\n"
    } else if body.contains('\n') {
        "\n"
    } else {
        "\r\n"
    };
    if body.is_empty() {
        return (Vec::new(), eol, false);
    }
    let slice = if ends_with_nl {
        &body[..body.len() - 1]
    } else {
        body
    };
    let lines = slice
        .split('\n')
        .map(|seg| {
            if let Some(stripped) = seg.strip_suffix('\r') {
                ParsedLine {
                    text: stripped,
                    had_cr: true,
                }
            } else {
                ParsedLine {
                    text: seg,
                    had_cr: false,
                }
            }
        })
        .collect();
    (lines, eol, ends_with_nl)
}

fn find_block(lines: &[ParsedLine<'_>]) -> Result<Option<(usize, usize)>, String> {
    let start_count = lines
        .iter()
        .filter(|l| l.text.trim() == MANAGED_HOSTS_START_MARKER)
        .count();
    let end_count = lines
        .iter()
        .filter(|l| l.text.trim() == MANAGED_HOSTS_END_MARKER)
        .count();

    if start_count > 1 || end_count > 1 {
        return Err("Multiple LocOps Managed Hosts marker blocks detected".to_string());
    }
    let Some(start) = lines
        .iter()
        .position(|l| l.text.trim() == MANAGED_HOSTS_START_MARKER)
    else {
        if end_count > 0 {
            return Err("Orphan LocOps Managed Hosts end marker detected".to_string());
        }
        return Ok(None);
    };
    let Some(rel_end) = lines[start + 1..]
        .iter()
        .position(|l| l.text.trim() == MANAGED_HOSTS_END_MARKER)
    else {
        return Err("Unclosed LocOps Managed Hosts marker block detected".to_string());
    };
    Ok(Some((start, start + 1 + rel_end)))
}

fn count_entries_in_range(lines: &[ParsedLine<'_>]) -> usize {
    lines
        .iter()
        .filter(|l| {
            let trimmed = l.text.split('#').next().unwrap_or("").trim();
            trimmed.split_whitespace().count() >= 2
        })
        .count()
}

pub fn inspect_managed_hosts_count_at(path: &Path) -> usize {
    let Ok(raw) = read_utf8_nofollow(path) else {
        return 0;
    };
    let body = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let (lines, _, _) = split_lines(body);
    let Ok(Some((start, end))) = find_block(&lines) else {
        return 0;
    };
    count_entries_in_range(&lines[start + 1..end])
}

#[must_use]
pub fn inspect_managed_hosts_count() -> usize {
    inspect_managed_hosts_count_at(&default_hosts_path())
}

fn replace_file_bytes(path: &Path, bytes: &[u8]) -> InstallerResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| InstallerError::io("Hosts path missing parent directory"))?;
    ensure_no_reparse_points(parent)?;

    let unique = uuid::Uuid::new_v4();
    let tmp_path = parent.join(format!(
        ".locops-uninst-hosts-{}.{}.tmp",
        std::process::id(),
        unique
    ));
    let backup_path = parent.join(format!(
        ".locops-uninst-hosts-bak-{}.{}.tmp",
        std::process::id(),
        unique
    ));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            InstallerError::io(format!(
                "Failed creating temporary hosts file '{}': {e}",
                tmp_path.display()
            ))
        })?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallerError::io(format!(
            "Failed writing temporary hosts file '{}': {e}",
            tmp_path.display()
        )));
    }
    drop(file);

    let target_w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let repl_w: Vec<u16> = tmp_path.as_os_str().encode_wide().chain(Some(0)).collect();
    let bak_w: Vec<u16> = backup_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();

    // SAFETY: All three paths are valid NUL-terminated UTF-16 paths to verified regular files.
    let ok = unsafe {
        ReplaceFileW(
            target_w.as_ptr(),
            repl_w.as_ptr(),
            bak_w.as_ptr(),
            REPLACEFILE_WRITE_THROUGH,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    let _ = fs::remove_file(&backup_path);
    if ok == 0 {
        let os_err = std::io::Error::last_os_error();
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallerError::io(format!(
            "ReplaceFileW failed updating hosts entries at '{}': {os_err}",
            path.display()
        )));
    }
    Ok(())
}

pub fn remove_managed_hosts_block_at(path: &Path) -> InstallerResult<usize> {
    if !path.exists() {
        return Ok(0);
    }
    let raw = read_utf8_nofollow(path)?;

    let (has_bom, body) = match raw.strip_prefix('\u{FEFF}') {
        Some(rest) => (true, rest),
        None => (false, raw.as_str()),
    };
    let (lines, eol, ends_with_nl) = split_lines(body);
    let Some((start, end)) = find_block(&lines).map_err(InstallerError::validation)? else {
        return Ok(0);
    };

    let removed_count = count_entries_in_range(&lines[start + 1..end]);
    let mut chunks: Vec<String> = Vec::with_capacity(lines.len());
    for line in &lines[..start] {
        let s = if eol == "\r\n" || !line.had_cr {
            line.text.to_string()
        } else {
            format!("{}\r", line.text)
        };
        chunks.push(s);
    }
    if lines[end + 1..].is_empty() && chunks.last().is_some_and(|s| s.is_empty()) {
        chunks.pop();
    }
    for line in &lines[end + 1..] {
        let s = if eol == "\r\n" || !line.had_cr {
            line.text.to_string()
        } else {
            format!("{}\r", line.text)
        };
        chunks.push(s);
    }

    let mut out = String::new();
    if has_bom {
        out.push('\u{FEFF}');
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        out.push_str(chunk);
        if idx + 1 < chunks.len() || ends_with_nl {
            out.push_str(eol);
        }
    }

    replace_file_bytes(path, out.as_bytes())?;

    // Post-write verification against live file, rolling back cleanly on mismatch.
    let verify_res = read_utf8_nofollow(path).and_then(|after_raw| {
        let after_body = after_raw.strip_prefix('\u{FEFF}').unwrap_or(&after_raw);
        let (after_lines, _, _) = split_lines(after_body);
        match find_block(&after_lines) {
            Ok(None) => Ok(()),
            _ => Err(InstallerError::system(
                "Post-write hosts cleanup verification failed",
            )),
        }
    });
    if let Err(err) = verify_res {
        let rollback_ok = replace_file_bytes(path, raw.as_bytes()).is_ok();
        return Err(InstallerError::system(format!(
            "{} (rollback attempted: succeeded={rollback_ok})",
            err.message
        )));
    }

    Ok(removed_count)
}

pub fn remove_managed_hosts_block() -> InstallerResult<usize> {
    remove_managed_hosts_block_at(&default_hosts_path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_uninstall_hosts_cleaner_preserves_external_entries() {
        let dir = tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        let original = concat!(
            "# Microsoft hosts\r\n",
            "127.0.0.1 localhost\r\n",
            "192.168.1.10 nas.lan\r\n",
            "\r\n",
            "# >>> LocOps Managed Hosts (DO NOT EDIT THIS BLOCK)\r\n",
            "127.0.0.1 app.test\r\n",
            "127.0.0.1 api.internal\r\n",
            "# <<< LocOps Managed Hosts\r\n",
        );
        fs::write(&hosts, original).unwrap();

        assert_eq!(inspect_managed_hosts_count_at(&hosts), 2);
        let removed = remove_managed_hosts_block_at(&hosts).expect("clean hosts");
        assert_eq!(removed, 2);
        assert_eq!(inspect_managed_hosts_count_at(&hosts), 0);

        let remaining = fs::read_to_string(&hosts).unwrap();
        assert_eq!(
            remaining,
            "# Microsoft hosts\r\n127.0.0.1 localhost\r\n192.168.1.10 nas.lan\r\n"
        );
    }

    #[test]
    fn test_uninstall_hosts_cleaner_rejects_mismatched_markers() {
        let dir = tempdir().unwrap();
        let hosts = dir.path().join("hosts");
        fs::write(
            &hosts,
            "127.0.0.1 localhost\n# >>> LocOps Managed Hosts (DO NOT EDIT THIS BLOCK)\n127.0.0.1 app.test\n",
        )
        .unwrap();

        assert_eq!(inspect_managed_hosts_count_at(&hosts), 0);
        assert!(remove_managed_hosts_block_at(&hosts).is_err());
    }
}
