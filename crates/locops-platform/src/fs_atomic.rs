//! Shared atomic write and secure file-scrubbing primitives.

use std::fs::{self, OpenOptions};
use std::io::{Seek, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use locops_core::domain::app_error::AppError;
use zeroize::Zeroizing;

static ATOMIC_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const SCRUB_CHUNK_BYTES: usize = 64 * 1024;

/// Rejects symlinks (and Windows reparse points on ancestors/target) before file mutations.
fn validate_target_no_symlink_or_reparse(path: &Path) -> Result<(), AppError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AppError::validation(format!(
                "Refusing to mutate symlink at '{}'",
                path.display()
            )));
        }
    }
    #[cfg(windows)]
    crate::windows::security::ensure_no_reparse_points(path).map_err(AppError::validation)?;
    Ok(())
}

/// Atomically writes `bytes` to `path` via an exclusive temporary sibling file, `sync_all`,
/// and `fs::rename`, rejecting symlinks/reparse points and optionally applying `unix_mode`.
pub fn write_atomic_bytes(
    path: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> Result<(), AppError> {
    validate_target_no_symlink_or_reparse(path)?;

    let parent = path
        .parent()
        .ok_or_else(|| AppError::io("Target file path missing parent directory"))?;
    fs::create_dir_all(parent).map_err(|e| {
        AppError::io(format!(
            "Failed to create directory '{}': {e}",
            parent.display()
        ))
    })?;
    #[cfg(windows)]
    crate::windows::security::ensure_no_reparse_points(parent).map_err(AppError::validation)?;

    let seq = ATOMIC_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".locops-tmp-{}.{}.{seq}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = unix_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = unix_mode;

    let mut file = opts.open(&tmp_path).map_err(|e| {
        AppError::io(format!(
            "Failed creating temporary file '{}': {e}",
            tmp_path.display()
        ))
    })?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::io(format!(
            "Failed writing temporary file '{}': {e}",
            tmp_path.display()
        )));
    }
    drop(file);

    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        AppError::io(format!("Failed committing file '{}': {e}", path.display()))
    })
}

/// Zero-overwrites a regular non-symlink file in bounded chunks, flushes, and removes it.
/// Returns `Ok(())` cleanly if `path` does not exist.
pub fn scrub_and_remove_file(path: &Path) -> Result<(), AppError> {
    #[cfg(windows)]
    crate::windows::security::ensure_no_reparse_points(path).map_err(AppError::validation)?;

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(AppError::io(format!(
                "Failed inspecting file '{}': {e}",
                path.display()
            )));
        }
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(AppError::validation(format!(
            "Refusing to scrub non-regular or symlink path '{}'",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    if let Ok(mut file) = opts.open(path) {
        let zeros = Zeroizing::new(vec![0u8; SCRUB_CHUNK_BYTES]);
        let mut remaining = meta.len();
        let _ = file.rewind();
        while remaining > 0 {
            let chunk_len = remaining.min(SCRUB_CHUNK_BYTES as u64) as usize;
            if file.write_all(&zeros[..chunk_len]).is_err() {
                break;
            }
            remaining -= chunk_len as u64;
        }
        let _ = file.sync_all();
    }

    fs::remove_file(path)
        .map_err(|e| AppError::io(format!("Failed removing file '{}': {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_atomic_and_scrub_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("secret.env");

        write_atomic_bytes(&target, b"TOKEN=super_secret_123\n", Some(0o600)).expect("write 1");
        assert_eq!(fs::read(&target).unwrap(), b"TOKEN=super_secret_123\n");

        write_atomic_bytes(&target, b"TOKEN=rotated_456\n", Some(0o600)).expect("overwrite");
        assert_eq!(fs::read(&target).unwrap(), b"TOKEN=rotated_456\n");

        scrub_and_remove_file(&target).expect("scrub");
        assert!(!target.exists());

        // Missing file succeeds idempotently
        scrub_and_remove_file(&target).expect("scrub missing");
    }

    #[cfg(unix)]
    #[test]
    fn write_atomic_and_scrub_reject_symlink() {
        let dir = tempdir().expect("tempdir");
        let real = dir.path().join("real.txt");
        let sym = dir.path().join("sym.txt");
        fs::write(&real, b"keep").unwrap();
        std::os::unix::fs::symlink(&real, &sym).unwrap();

        assert!(write_atomic_bytes(&sym, b"evil", None).is_err());
        assert!(scrub_and_remove_file(&sym).is_err());
        assert_eq!(fs::read(&real).unwrap(), b"keep");
    }
}
