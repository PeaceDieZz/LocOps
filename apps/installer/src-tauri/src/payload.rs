//! Appended payload trailer (`LOCOPS_PKG_V1`) reader, writer, SHA-256 verifier,
//! and Zip-Slip-safe atomic extractor.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{InstallerError, InstallerResult};
use crate::validation::ensure_no_reparse_points;

/// 16-byte magic trailer identifier.
pub const TRAILER_MAGIC: &[u8; 16] = b"LOCOPS_PKG_V1\0\0\0";
/// Total fixed trailer footer size in bytes:
/// magic (16) + payload_offset (8) + payload_len (8) + payload_sha256 (32) = 64.
pub const TRAILER_SIZE: usize = 64;
/// Upper bound on embedded payload zip size (512 MiB) to prevent malformed reads / OOM.
const MAX_PAYLOAD_LEN: u64 = 512 * 1024 * 1024;
/// Upper bound on `manifest.json` inside `payload.zip` (4 MiB).
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Reserved manifest entry path inside `payload.zip`.
pub const MANIFEST_ENTRY_NAME: &str = "manifest.json";
/// Embedded GUI installer/uninstaller executable path inside `payload.zip`.
pub const INSTALLER_GUI_ENTRY_NAME: &str = "installer/locops-installer.exe";
/// Embedded WebView2 loader DLL path inside `payload.zip` (dynamic on GNU MinGW).
pub const WEBVIEW2_LOADER_ENTRY_NAME: &str = "WebView2Loader.dll";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Core,
    Caddy,
    Installer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadFileEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub component: ComponentKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadManifest {
    pub version: String,
    pub caddy_version: String,
    pub files: Vec<PayloadFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadTrailer {
    pub payload_offset: u64,
    pub payload_len: u64,
    pub payload_sha256: [u8; 32],
}

impl PayloadTrailer {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; TRAILER_SIZE] {
        let mut buf = [0u8; TRAILER_SIZE];
        buf[0..16].copy_from_slice(TRAILER_MAGIC);
        buf[16..24].copy_from_slice(&self.payload_offset.to_le_bytes());
        buf[24..32].copy_from_slice(&self.payload_len.to_le_bytes());
        buf[32..64].copy_from_slice(&self.payload_sha256);
        buf
    }

    pub fn from_bytes(buf: &[u8; TRAILER_SIZE]) -> Option<Self> {
        if &buf[0..16] != TRAILER_MAGIC {
            return None;
        }
        let payload_offset = u64::from_le_bytes(buf[16..24].try_into().ok()?);
        let payload_len = u64::from_le_bytes(buf[24..32].try_into().ok()?);
        let mut payload_sha256 = [0u8; 32];
        payload_sha256.copy_from_slice(&buf[32..64]);
        Some(Self {
            payload_offset,
            payload_len,
            payload_sha256,
        })
    }
}

/// Reads and validates geometric bounds of a `LOCOPS_PKG_V1` trailer if present.
pub fn read_trailer(exe_path: &Path) -> InstallerResult<Option<PayloadTrailer>> {
    let mut file = File::open(exe_path)
        .map_err(|e| InstallerError::io(format!("Failed opening '{}': {e}", exe_path.display())))?;
    let total_len = file
        .metadata()
        .map_err(|e| InstallerError::io(format!("Failed reading metadata: {e}")))?
        .len();
    if total_len < TRAILER_SIZE as u64 {
        return Ok(None);
    }

    file.seek(SeekFrom::End(-(TRAILER_SIZE as i64)))
        .map_err(|e| InstallerError::io(format!("Failed seeking trailer: {e}")))?;
    let mut footer = [0u8; TRAILER_SIZE];
    file.read_exact(&mut footer)
        .map_err(|e| InstallerError::io(format!("Failed reading trailer: {e}")))?;

    let Some(trailer) = PayloadTrailer::from_bytes(&footer) else {
        return Ok(None);
    };

    if trailer.payload_len == 0
        || trailer.payload_len > MAX_PAYLOAD_LEN
        || trailer.payload_offset == 0
    {
        return Err(InstallerError::integrity(
            "Corrupt installer payload trailer dimensions",
        ));
    }

    let expected_total = trailer
        .payload_offset
        .checked_add(trailer.payload_len)
        .and_then(|v| v.checked_add(TRAILER_SIZE as u64))
        .ok_or_else(|| InstallerError::integrity("Installer payload offset overflow"))?;

    if expected_total != total_len {
        return Err(InstallerError::integrity(format!(
            "Installer payload size mismatch (expected {expected_total} bytes, got {total_len})"
        )));
    }

    Ok(Some(trailer))
}

/// Packs all files under `staging_dir` + a generated `manifest.json` into `payload.zip`
/// and appends `payload.zip` + the 64-byte `LOCOPS_PKG_V1` trailer to `stub_exe`,
/// writing the complete single-file installer into `output_exe`.
pub fn pack_payload_into_installer(
    stub_exe: &Path,
    staging_dir: &Path,
    version: &str,
    caddy_version: &str,
    output_exe: &Path,
) -> InstallerResult<PayloadManifest> {
    if !stub_exe.is_file() {
        return Err(InstallerError::io(format!(
            "Installer stub missing at '{}'",
            stub_exe.display()
        )));
    }
    if !staging_dir.is_dir() {
        return Err(InstallerError::io(format!(
            "Payload staging directory missing at '{}'",
            staging_dir.display()
        )));
    }

    let mut rel_files = Vec::new();
    collect_relative_files(staging_dir, staging_dir, &mut rel_files)?;
    rel_files.sort();
    if rel_files.is_empty() {
        return Err(InstallerError::validation(
            "Payload staging directory contains no files",
        ));
    }

    // Write zip in memory or temp file so we can hash exact compressed archive bytes cleanly
    let temp_zip = tempfile::NamedTempFile::new()
        .map_err(|e| InstallerError::io(format!("Failed creating temp payload zip: {e}")))?;
    let mut entries = Vec::with_capacity(rel_files.len());

    {
        let zip_file = temp_zip
            .reopen()
            .map_err(|e| InstallerError::io(format!("Failed opening temp zip: {e}")))?;
        let mut writer = ZipWriter::new(zip_file);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        for rel_str in &rel_files {
            let full_path = staging_dir.join(rel_str);
            let bytes = fs::read(&full_path).map_err(|e| {
                InstallerError::io(format!(
                    "Failed reading staged file '{}': {e}",
                    full_path.display()
                ))
            })?;
            let digest = hex_sha256(&bytes);
            let component = if rel_str == "installer" || rel_str.starts_with("installer/") {
                ComponentKind::Installer
            } else if rel_str == "caddy" || rel_str.starts_with("caddy/") {
                ComponentKind::Caddy
            } else {
                ComponentKind::Core
            };

            writer
                .start_file(rel_str, options)
                .map_err(|e| InstallerError::io(format!("Failed starting zip entry: {e}")))?;
            writer
                .write_all(&bytes)
                .map_err(|e| InstallerError::io(format!("Failed writing zip entry: {e}")))?;

            entries.push(PayloadFileEntry {
                path: rel_str.clone(),
                sha256: digest,
                size: bytes.len() as u64,
                component,
            });
        }

        let manifest = PayloadManifest {
            version: version.trim().to_string(),
            caddy_version: caddy_version.trim().to_string(),
            files: entries.clone(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| InstallerError::io(format!("Failed serializing payload manifest: {e}")))?;
        writer
            .start_file(MANIFEST_ENTRY_NAME, options)
            .map_err(|e| InstallerError::io(format!("Failed starting manifest entry: {e}")))?;
        writer
            .write_all(&manifest_bytes)
            .map_err(|e| InstallerError::io(format!("Failed writing manifest entry: {e}")))?;

        let mut finished = writer
            .finish()
            .map_err(|e| InstallerError::io(format!("Failed finalizing payload zip: {e}")))?;
        finished
            .flush()
            .map_err(|e| InstallerError::io(format!("Failed flushing payload zip: {e}")))?;
    }

    let zip_path = temp_zip.path();
    let zip_len = fs::metadata(zip_path)
        .map_err(|e| InstallerError::io(format!("Failed reading payload zip metadata: {e}")))?
        .len();
    let payload_sha256 = sha256_file_raw(zip_path)?;

    if let Some(parent) = output_exe.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            InstallerError::io(format!(
                "Failed creating output directory '{}': {e}",
                parent.display()
            ))
        })?;
    }

    let mut stub_file = File::open(stub_exe)
        .map_err(|e| InstallerError::io(format!("Failed opening stub: {e}")))?;
    let payload_offset = stub_file
        .metadata()
        .map_err(|e| InstallerError::io(format!("Failed reading stub metadata: {e}")))?
        .len();

    let mut out = File::create(output_exe).map_err(|e| {
        InstallerError::io(format!(
            "Failed creating output installer '{}': {e}",
            output_exe.display()
        ))
    })?;
    std::io::copy(&mut stub_file, &mut out)
        .map_err(|e| InstallerError::io(format!("Failed copying stub binary: {e}")))?;

    let mut zip_reader = File::open(zip_path)
        .map_err(|e| InstallerError::io(format!("Failed reopening temp zip: {e}")))?;
    std::io::copy(&mut zip_reader, &mut out)
        .map_err(|e| InstallerError::io(format!("Failed appending payload zip: {e}")))?;

    let trailer = PayloadTrailer {
        payload_offset,
        payload_len: zip_len,
        payload_sha256,
    };
    out.write_all(&trailer.to_bytes())
        .map_err(|e| InstallerError::io(format!("Failed writing payload trailer: {e}")))?;
    out.flush()
        .map_err(|e| InstallerError::io(format!("Failed flushing installer output: {e}")))?;

    Ok(PayloadManifest {
        version: version.trim().to_string(),
        caddy_version: caddy_version.trim().to_string(),
        files: entries,
    })
}

/// Verifies the full payload SHA-256 trailer and parses `manifest.json` from the embedded archive.
pub fn verify_and_read_manifest(
    exe_path: &Path,
) -> InstallerResult<(PayloadTrailer, PayloadManifest)> {
    let trailer = read_trailer(exe_path)?
        .ok_or_else(|| InstallerError::integrity("Installer binary does not contain a payload"))?;
    let mut temp_zip = copy_verified_payload_to_temp(exe_path, &trailer)?;
    let zip_file = temp_zip.as_file_mut();
    zip_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| InstallerError::io(format!("Failed rewinding verified payload: {e}")))?;
    let mut archive = ZipArchive::new(zip_file)
        .map_err(|e| InstallerError::integrity(format!("Invalid payload archive: {e}")))?;
    let manifest = read_manifest_from_archive(&mut archive)?;
    Ok((trailer, manifest))
}

/// Extracts verified payload files into `dest_dir`, validating SHA-256 digests and enforcing
/// Zip Slip / symlink / rollback safety.
pub fn extract_verified_files<F>(
    exe_path: &Path,
    dest_dir: &Path,
    include_caddy: bool,
    mut on_file: F,
) -> InstallerResult<PayloadManifest>
where
    F: FnMut(&str, usize, usize),
{
    ensure_no_reparse_points(dest_dir)?;
    fs::create_dir_all(dest_dir).map_err(|e| {
        InstallerError::io(format!(
            "Failed creating installation directory '{}': {e}",
            dest_dir.display()
        ))
    })?;

    let trailer = read_trailer(exe_path)?
        .ok_or_else(|| InstallerError::integrity("Installer binary does not contain a payload"))?;
    let mut temp_zip = copy_verified_payload_to_temp(exe_path, &trailer)?;
    let zip_file = temp_zip.as_file_mut();
    zip_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| InstallerError::io(format!("Failed rewinding verified payload: {e}")))?;
    let mut archive = ZipArchive::new(zip_file)
        .map_err(|e| InstallerError::integrity(format!("Invalid payload archive: {e}")))?;

    let manifest = read_manifest_from_archive(&mut archive)?;

    // Reject duplicate paths or reserved manifest.json references inside manifest.files
    let mut seen_paths = std::collections::HashSet::with_capacity(manifest.files.len());
    for entry in &manifest.files {
        if entry.path == MANIFEST_ENTRY_NAME {
            return Err(InstallerError::integrity(
                "Payload manifest cannot reference manifest.json as an extracted file",
            ));
        }
        if entry.size > MAX_PAYLOAD_LEN {
            return Err(InstallerError::integrity(format!(
                "Payload entry '{}' exceeds size bound",
                entry.path
            )));
        }
        if !seen_paths.insert(entry.path.as_str()) {
            return Err(InstallerError::integrity(format!(
                "Duplicate entry '{}' in payload manifest",
                entry.path
            )));
        }
    }

    // Validate all entry names up-front against Zip Slip / path traversal
    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| InstallerError::integrity(format!("Failed inspecting zip entry: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| InstallerError::integrity(format!("Invalid zip entry name: {e}")))?;
        if name.as_ref() != MANIFEST_ENTRY_NAME {
            validate_safe_rel_path(name.as_ref())?;
        }
    }

    let selected: Vec<&PayloadFileEntry> = manifest
        .files
        .iter()
        .filter(|e| {
            e.component != ComponentKind::Installer
                && (include_caddy || e.component != ComponentKind::Caddy)
        })
        .collect();

    if selected.is_empty() {
        return Err(InstallerError::integrity(
            "Payload manifest contains zero files to install",
        ));
    }

    // Stage extracted files into a temp folder inside `dest_dir` so partial failure leaves
    // existing installation clean and rollbacks are straightforward.
    let staging_temp = tempfile::Builder::new()
        .prefix(".locops-stage-")
        .tempdir_in(dest_dir)
        .map_err(|e| {
            InstallerError::io(format!(
                "Failed creating staging folder in '{}': {e}",
                dest_dir.display()
            ))
        })?;

    let total = selected.len();
    let mut staged_pairs: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(total);

    for (idx, entry) in selected.iter().enumerate() {
        let rel = validate_safe_rel_path(&entry.path)?;
        on_file(&entry.path, idx + 1, total);

        let zip_entry = archive.by_name(&entry.path).map_err(|_| {
            InstallerError::integrity(format!("Missing manifest file '{}' in archive", entry.path))
        })?;
        let cap = entry.size.min(MAX_PAYLOAD_LEN);
        let mut buf = Vec::with_capacity(cap as usize);
        std::io::Read::take(zip_entry, cap + 1)
            .read_to_end(&mut buf)
            .map_err(|e| {
                InstallerError::io(format!("Failed reading '{}' from archive: {e}", entry.path))
            })?;

        if buf.len() as u64 != entry.size {
            return Err(InstallerError::integrity(format!(
                "Size mismatch for '{}': expected {} bytes, got {}",
                entry.path,
                entry.size,
                buf.len()
            )));
        }
        let actual_hash = hex_sha256(&buf);
        if actual_hash != entry.sha256 {
            return Err(InstallerError::integrity(format!(
                "SHA-256 verification failed for '{}'",
                entry.path
            )));
        }

        let staged_path = staging_temp.path().join(&rel);
        if let Some(parent) = staged_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                InstallerError::io(format!("Failed creating staged parent dir: {e}"))
            })?;
        }
        fs::write(&staged_path, &buf).map_err(|e| {
            InstallerError::io(format!(
                "Failed writing staged file '{}': {e}",
                staged_path.display()
            ))
        })?;
        staged_pairs.push((staged_path, dest_dir.join(&rel)));
    }

    // Commit staged files atomically with backup rollback support
    let backup_dir = tempfile::Builder::new()
        .prefix(".locops-rollback-")
        .tempdir_in(dest_dir)
        .map_err(|e| InstallerError::io(format!("Failed creating rollback folder: {e}")))?;
    let mut applied: Vec<(PathBuf, Option<PathBuf>)> = Vec::with_capacity(staged_pairs.len());

    let commit_res: InstallerResult<()> = (|| {
        for (staged_path, final_path) in &staged_pairs {
            ensure_no_reparse_points(final_path)?;
            if let Some(parent) = final_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    InstallerError::io(format!(
                        "Failed creating destination folder '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
            let backup_slot = if fs::symlink_metadata(final_path).is_ok() {
                let rel = final_path.strip_prefix(dest_dir).unwrap_or(final_path);
                let bk = backup_dir.path().join(rel);
                if let Some(bk_parent) = bk.parent() {
                    fs::create_dir_all(bk_parent).map_err(|e| {
                        InstallerError::io(format!("Failed creating rollback subfolder: {e}"))
                    })?;
                }
                fs::rename(final_path, &bk).map_err(|e| {
                    InstallerError::io(format!(
                        "Cannot replace file '{}' (it may still be running): {e}",
                        final_path.display()
                    ))
                })?;
                Some(bk)
            } else {
                None
            };

            match fs::rename(staged_path, final_path) {
                Ok(()) => applied.push((final_path.clone(), backup_slot)),
                Err(e) => {
                    // Restore immediate file backup before returning error
                    if let Some(bk) = backup_slot {
                        let _ = fs::rename(&bk, final_path);
                    }
                    return Err(InstallerError::io(format!(
                        "Failed installing '{}': {e}",
                        final_path.display()
                    )));
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = commit_res {
        // Roll back previously committed files in reverse order
        for (dest_file, backup_opt) in applied.into_iter().rev() {
            let _ = fs::remove_file(&dest_file);
            if let Some(bk) = backup_opt {
                let _ = fs::rename(&bk, &dest_file);
            }
        }
        return Err(err);
    }

    Ok(manifest)
}

/// Writes the uninstaller executable cleanly into `dest_uninstall_exe`.
/// When the payload contains `installer/locops-installer.exe`, extracts and SHA-256-verifies
/// those bytes (since the outer single-file stub is the zero-DLL `locops-setup` bootstrapper).
/// Falls back to stripping the outer stub when operating on legacy payload-free tests.
pub fn write_uninstaller_from_payload(
    package_exe: &Path,
    dest_uninstall_exe: &Path,
) -> InstallerResult<()> {
    let trailer = read_trailer(package_exe)?.ok_or_else(|| {
        InstallerError::integrity("Cannot write uninstaller without verified payload trailer")
    })?;
    let mut temp_zip = copy_verified_payload_to_temp(package_exe, &trailer)?;
    let gui_bytes = {
        let zip_file = temp_zip.as_file_mut();
        zip_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| InstallerError::io(format!("Failed rewinding verified payload: {e}")))?;
        let mut archive = ZipArchive::new(zip_file)
            .map_err(|e| InstallerError::integrity(format!("Invalid payload archive: {e}")))?;
        let manifest = read_manifest_from_archive(&mut archive)?;
        if manifest
            .files
            .iter()
            .any(|e| e.path == INSTALLER_GUI_ENTRY_NAME)
        {
            Some(read_verified_archive_entry(
                &mut archive,
                &manifest,
                INSTALLER_GUI_ENTRY_NAME,
            )?)
        } else {
            None
        }
    };

    if let Some(bytes) = gui_bytes {
        write_file_atomically(dest_uninstall_exe, &bytes)
    } else {
        write_uninstaller_stub(package_exe, dest_uninstall_exe)
    }
}

/// Extracts the embedded Tauri UI runtime (`installer/locops-installer.exe` + optional
/// `WebView2Loader.dll`) into a prepared isolated `dest_dir`, validating trailer and
/// per-file SHA-256 checksums before writing anything to disk.
pub fn extract_installer_ui_runtime(
    package_exe: &Path,
    dest_dir: &Path,
) -> InstallerResult<PathBuf> {
    ensure_no_reparse_points(dest_dir)?;
    fs::create_dir_all(dest_dir).map_err(|e| {
        InstallerError::io(format!(
            "Failed creating installer runtime dir '{}': {e}",
            dest_dir.display()
        ))
    })?;

    let trailer = read_trailer(package_exe)?.ok_or_else(|| {
        InstallerError::integrity("Installer binary does not contain a UI runtime payload")
    })?;
    let mut temp_zip = copy_verified_payload_to_temp(package_exe, &trailer)?;
    let zip_file = temp_zip.as_file_mut();
    zip_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| InstallerError::io(format!("Failed rewinding verified payload: {e}")))?;
    let mut archive = ZipArchive::new(zip_file)
        .map_err(|e| InstallerError::integrity(format!("Invalid payload archive: {e}")))?;
    let manifest = read_manifest_from_archive(&mut archive)?;

    let gui_bytes = read_verified_archive_entry(&mut archive, &manifest, INSTALLER_GUI_ENTRY_NAME)?;
    let wv2_bytes = if manifest
        .files
        .iter()
        .any(|e| e.path == WEBVIEW2_LOADER_ENTRY_NAME)
    {
        Some(read_verified_archive_entry(
            &mut archive,
            &manifest,
            WEBVIEW2_LOADER_ENTRY_NAME,
        )?)
    } else {
        None
    };

    let gui_dest = dest_dir.join("locops-installer.exe");
    write_file_atomically(&gui_dest, &gui_bytes)?;
    if let Some(dll) = wv2_bytes {
        write_file_atomically(&dest_dir.join(WEBVIEW2_LOADER_ENTRY_NAME), &dll)?;
    }
    Ok(gui_dest)
}

fn read_verified_archive_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    manifest: &PayloadManifest,
    entry_path: &str,
) -> InstallerResult<Vec<u8>> {
    let entry = manifest
        .files
        .iter()
        .find(|e| e.path == entry_path)
        .ok_or_else(|| {
            InstallerError::integrity(format!(
                "Payload manifest is missing required entry '{entry_path}'"
            ))
        })?;
    if entry.size > MAX_PAYLOAD_LEN {
        return Err(InstallerError::integrity(format!(
            "Payload entry '{}' exceeds size bound",
            entry.path
        )));
    }
    validate_safe_rel_path(&entry.path)?;

    let zip_entry = archive.by_name(&entry.path).map_err(|_| {
        InstallerError::integrity(format!("Missing manifest file '{}' in archive", entry.path))
    })?;
    let cap = entry.size.min(MAX_PAYLOAD_LEN);
    let mut buf = Vec::with_capacity(cap as usize);
    std::io::Read::take(zip_entry, cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            InstallerError::io(format!("Failed reading '{}' from archive: {e}", entry.path))
        })?;

    if buf.len() as u64 != entry.size {
        return Err(InstallerError::integrity(format!(
            "Size mismatch for '{}': expected {} bytes, got {}",
            entry.path,
            entry.size,
            buf.len()
        )));
    }
    if hex_sha256(&buf) != entry.sha256 {
        return Err(InstallerError::integrity(format!(
            "SHA-256 verification failed for '{}'",
            entry.path
        )));
    }
    Ok(buf)
}

fn write_file_atomically(dest: &Path, bytes: &[u8]) -> InstallerResult<()> {
    ensure_no_reparse_points(dest)?;
    let parent = dest.parent().ok_or_else(|| {
        InstallerError::io(format!(
            "Destination path '{}' has no parent directory",
            dest.display()
        ))
    })?;
    fs::create_dir_all(parent).map_err(|e| {
        InstallerError::io(format!(
            "Failed creating folder '{}': {e}",
            parent.display()
        ))
    })?;

    let mut temp_file = tempfile::Builder::new()
        .prefix(".locops-write-")
        .tempfile_in(parent)
        .map_err(|e| {
            InstallerError::io(format!(
                "Failed creating temp file in '{}': {e}",
                parent.display()
            ))
        })?;
    temp_file.write_all(bytes).map_err(|e| {
        InstallerError::io(format!(
            "Failed writing temp file for '{}': {e}",
            dest.display()
        ))
    })?;
    temp_file.flush().map_err(|e| {
        InstallerError::io(format!(
            "Failed flushing temp file for '{}': {e}",
            dest.display()
        ))
    })?;
    temp_file.persist(dest).map_err(|e| {
        InstallerError::io(format!(
            "Failed finalizing '{}': {}",
            dest.display(),
            e.error
        ))
    })?;
    Ok(())
}

/// Writes the payload-free uninstaller executable (`0..payload_offset`) to `dest_uninstall_exe`.
pub fn write_uninstaller_stub(exe_path: &Path, dest_uninstall_exe: &Path) -> InstallerResult<()> {
    let trailer = read_trailer(exe_path)?.ok_or_else(|| {
        InstallerError::integrity("Cannot write uninstaller stub without verified trailer")
    })?;
    ensure_no_reparse_points(dest_uninstall_exe)?;
    if let Some(parent) = dest_uninstall_exe.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            InstallerError::io(format!(
                "Failed creating folder for uninstaller '{}': {e}",
                parent.display()
            ))
        })?;
    }

    let mut src = File::open(exe_path)
        .map_err(|e| InstallerError::io(format!("Failed opening installer binary: {e}")))?;
    let mut limited = std::io::Read::by_ref(&mut src).take(trailer.payload_offset);
    let parent = dest_uninstall_exe.parent().ok_or_else(|| {
        InstallerError::io(format!(
            "Destination path '{}' has no parent directory",
            dest_uninstall_exe.display()
        ))
    })?;
    let mut temp_file = tempfile::Builder::new()
        .prefix(".locops-uninst-")
        .tempfile_in(parent)
        .map_err(|e| {
            InstallerError::io(format!(
                "Failed creating temp uninstaller in '{}': {e}",
                parent.display()
            ))
        })?;
    let copied = std::io::copy(&mut limited, &mut temp_file)
        .map_err(|e| InstallerError::io(format!("Failed copying uninstaller bytes: {e}")))?;
    if copied != trailer.payload_offset {
        return Err(InstallerError::integrity(format!(
            "Uninstaller stub truncated (expected {} bytes, wrote {copied})",
            trailer.payload_offset
        )));
    }
    temp_file
        .flush()
        .map_err(|e| InstallerError::io(format!("Failed flushing uninstaller: {e}")))?;
    temp_file.persist(dest_uninstall_exe).map_err(|e| {
        InstallerError::io(format!(
            "Failed finalizing uninstaller '{}': {}",
            dest_uninstall_exe.display(),
            e.error
        ))
    })?;
    Ok(())
}

struct VerifiedPayloadFile {
    file: File,
}

impl VerifiedPayloadFile {
    fn as_file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

#[cfg(windows)]
fn create_exclusive_payload_temp_file() -> InstallerResult<VerifiedPayloadFile> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{
        GetLastError, LocalFree, GENERIC_READ, GENERIC_WRITE, HLOCAL, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
        FILE_FLAG_OPEN_REPARSE_POINT,
    };

    let sddl = crate::elevation::build_owner_restricted_file_sddl()?;
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut sd_size = 0u32;
    // SAFETY: `sddl_w` is NUL-terminated UTF-16 SDDL; `sd` receives a `LocalAlloc` descriptor freed below via `LocalFree`.
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut sd_size,
        )
    };
    if sd_ok == 0 || sd.is_null() {
        return Err(InstallerError::system(
            "Failed constructing restricted SDDL for payload buffer",
        ));
    }

    let base_temp = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("Temp"))
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    ensure_no_reparse_points(&base_temp)?;
    let temp_path = base_temp.join(format!("locops-pkg-{}.tmp", uuid::Uuid::new_v4()));
    let path_w: Vec<u16> = temp_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    // SAFETY: Creates an exclusive (`dwShareMode = 0`) temporary payload buffer with
    // `CREATE_NEW`, `FILE_FLAG_DELETE_ON_CLOSE`, and `FILE_FLAG_OPEN_REPARSE_POINT`.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    let err = if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        // SAFETY: Reading Win32 error immediately after failed `CreateFileW` on the same thread.
        unsafe { GetLastError() }
    } else {
        0
    };
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW` and is non-null.
    unsafe { LocalFree(sd as HLOCAL) };

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(InstallerError::io(format!(
            "Failed creating exclusive temp payload buffer '{}' (Win32 error {err})",
            temp_path.display()
        )));
    }
    Ok(VerifiedPayloadFile {
        // SAFETY: `handle` is a valid exclusive Win32 handle owned by this `File`.
        file: unsafe { File::from_raw_handle(handle.cast()) },
    })
}

#[cfg(not(windows))]
struct UnixTempPayload {
    file: File,
    path: PathBuf,
}

#[cfg(not(windows))]
impl Drop for UnixTempPayload {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(not(windows))]
struct VerifiedPayloadFile {
    inner: UnixTempPayload,
}

#[cfg(not(windows))]
impl VerifiedPayloadFile {
    fn as_file_mut(&mut self) -> &mut File {
        &mut self.inner.file
    }
}

#[cfg(not(windows))]
fn create_exclusive_payload_temp_file() -> InstallerResult<VerifiedPayloadFile> {
    let base = std::env::temp_dir();
    let path = base.join(format!("locops-pkg-{}.tmp", uuid::Uuid::new_v4()));
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|e| InstallerError::io(format!("Failed creating temp payload buffer: {e}")))?;
    Ok(VerifiedPayloadFile {
        inner: UnixTempPayload { file, path },
    })
}

fn copy_verified_payload_to_temp(
    exe_path: &Path,
    trailer: &PayloadTrailer,
) -> InstallerResult<VerifiedPayloadFile> {
    let mut src = File::open(exe_path)
        .map_err(|e| InstallerError::io(format!("Failed opening installer binary: {e}")))?;
    src.seek(SeekFrom::Start(trailer.payload_offset))
        .map_err(|e| InstallerError::io(format!("Failed seeking payload offset: {e}")))?;

    let mut temp_zip = create_exclusive_payload_temp_file()?;
    let mut hasher = Sha256::new();
    let mut remaining = trailer.payload_len;
    let mut buf = [0u8; 64 * 1024];

    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = src
            .read(&mut buf[..to_read])
            .map_err(|e| InstallerError::io(format!("Failed reading payload stream: {e}")))?;
        if n == 0 {
            return Err(InstallerError::integrity(
                "Unexpected EOF while reading installer payload",
            ));
        }
        hasher.update(&buf[..n]);
        temp_zip
            .as_file_mut()
            .write_all(&buf[..n])
            .map_err(|e| InstallerError::io(format!("Failed buffering payload stream: {e}")))?;
        remaining -= n as u64;
    }
    temp_zip
        .as_file_mut()
        .flush()
        .map_err(|e| InstallerError::io(format!("Failed flushing buffered payload: {e}")))?;

    let actual_digest: [u8; 32] = hasher.finalize().into();
    if actual_digest != trailer.payload_sha256 {
        return Err(InstallerError::integrity(
            "Installer payload SHA-256 verification failed (installer may be corrupt or tampered)",
        ));
    }

    Ok(temp_zip)
}

fn read_manifest_from_archive<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
) -> InstallerResult<PayloadManifest> {
    let entry = archive
        .by_name(MANIFEST_ENTRY_NAME)
        .map_err(|_| InstallerError::integrity("Installer payload is missing manifest.json"))?;
    let mut raw = Vec::new();
    std::io::Read::take(entry, MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| InstallerError::integrity(format!("Failed reading manifest.json: {e}")))?;
    if raw.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(InstallerError::integrity(
            "Installer payload manifest.json exceeds size limit",
        ));
    }
    serde_json::from_slice::<PayloadManifest>(&raw)
        .map_err(|e| InstallerError::integrity(format!("Malformed manifest.json: {e}")))
}

fn collect_relative_files(root: &Path, dir: &Path, out: &mut Vec<String>) -> InstallerResult<()> {
    for entry in fs::read_dir(dir)
        .map_err(|e| InstallerError::io(format!("Failed reading '{}': {e}", dir.display())))?
    {
        let entry =
            entry.map_err(|e| InstallerError::io(format!("Failed reading dir entry: {e}")))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| InstallerError::io(format!("Failed stating '{}': {e}", path.display())))?;
        if meta.file_type().is_symlink() {
            return Err(InstallerError::validation(format!(
                "Refusing symlink inside staging dir: '{}'",
                path.display()
            )));
        }
        if meta.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| InstallerError::io("Failed computing relative staging path"))?;
            let normalized = rel.to_string_lossy().replace('\\', "/");
            if normalized == MANIFEST_ENTRY_NAME {
                return Err(InstallerError::validation(
                    "Staging directory cannot contain reserved manifest.json",
                ));
            }
            validate_safe_rel_path(&normalized)?;
            out.push(normalized);
        }
    }
    Ok(())
}

/// Validates that an archive entry path is strictly relative, non-empty, and free of traversal.
pub fn validate_safe_rel_path(raw: &str) -> InstallerResult<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.contains(':') {
        return Err(InstallerError::integrity(format!(
            "Unsafe relative path in payload: '{raw}'"
        )));
    }
    let path = Path::new(raw);
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            _ => {
                return Err(InstallerError::integrity(format!(
                    "Disallowed path component in payload entry '{raw}'"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(InstallerError::integrity("Empty relative path in payload"));
    }
    Ok(clean)
}

fn sha256_file_raw(path: &Path) -> InstallerResult<[u8; 32]> {
    let mut file = File::open(path)
        .map_err(|e| InstallerError::io(format!("Failed opening '{}': {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| InstallerError::io(format!("Failed hashing '{}': {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

#[must_use]
fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn trailer_pack_verify_extract_and_uninstall_stub_roundtrip() {
        let dir = tempdir().unwrap();
        let stub = dir.path().join("stub.exe");
        let stub_bytes = b"MZ-FAKE-STUB-BINARY-CONTENT-0123456789";
        fs::write(&stub, stub_bytes).unwrap();

        let staging = dir.path().join("staging");
        fs::create_dir_all(staging.join("caddy")).unwrap();
        fs::write(staging.join("locops-desktop.exe"), b"desktop-bin").unwrap();
        fs::write(staging.join("locops-helper.exe"), b"helper-bin").unwrap();
        fs::write(staging.join("caddy").join("caddy.exe"), b"caddy-bin").unwrap();

        let packed = dir.path().join("setup.exe");
        let manifest =
            pack_payload_into_installer(&stub, &staging, "0.8.4", "2.11.9", &packed).unwrap();
        assert_eq!(manifest.version, "0.8.4");
        assert_eq!(manifest.files.len(), 3);

        // Verify manifest read
        let (_trailer, read_back) = verify_and_read_manifest(&packed).unwrap();
        assert_eq!(read_back, manifest);

        // Extract WITHOUT Caddy
        let dest_no_caddy = dir.path().join("dest_no_caddy");
        extract_verified_files(&packed, &dest_no_caddy, false, |_, _, _| {}).unwrap();
        assert!(dest_no_caddy.join("locops-desktop.exe").is_file());
        assert!(dest_no_caddy.join("locops-helper.exe").is_file());
        assert!(!dest_no_caddy.join("caddy").join("caddy.exe").exists());

        // Extract WITH Caddy
        let dest_with_caddy = dir.path().join("dest_with_caddy");
        extract_verified_files(&packed, &dest_with_caddy, true, |_, _, _| {}).unwrap();
        assert_eq!(
            fs::read(dest_with_caddy.join("caddy").join("caddy.exe")).unwrap(),
            b"caddy-bin"
        );

        // Write uninstaller stub and verify exact byte identity + no trailer
        let uninstall = dir.path().join("uninstall.exe");
        write_uninstaller_stub(&packed, &uninstall).unwrap();
        assert_eq!(fs::read(&uninstall).unwrap(), stub_bytes);
        assert_eq!(read_trailer(&uninstall).unwrap(), None);
    }

    #[test]
    fn tampered_payload_byte_is_rejected_by_sha256_check() {
        let dir = tempdir().unwrap();
        let stub = dir.path().join("stub.exe");
        fs::write(&stub, b"STUB").unwrap();
        let staging = dir.path().join("staging");
        fs::create_dir_all(&staging).unwrap();
        fs::write(
            staging.join("locops-desktop.exe"),
            b"original-payload-bytes",
        )
        .unwrap();

        let packed = dir.path().join("setup.exe");
        pack_payload_into_installer(&stub, &staging, "0.8.4", "2.11.9", &packed).unwrap();

        let mut raw = fs::read(&packed).unwrap();
        // Flip one byte inside the appended zip region (after 4-byte stub)
        raw[12] ^= 0xFF;
        fs::write(&packed, &raw).unwrap();

        let err = verify_and_read_manifest(&packed).unwrap_err();
        assert_eq!(err.code, crate::error::InstallerErrorCode::Integrity);
    }

    #[test]
    fn zip_slip_entry_paths_are_rejected() {
        for bad in [
            "",
            "../evil.exe",
            "caddy/../../evil.exe",
            "/etc/passwd",
            "a\\b.exe",
            "C:/evil.exe",
            "foo\0bar",
        ] {
            assert!(
                validate_safe_rel_path(bad).is_err(),
                "must reject zip path '{bad}'"
            );
        }

        // Synthesize crafted zip containing ../escape.txt + valid trailer hash
        let dir = tempdir().unwrap();
        let craft_zip = dir.path().join("craft.zip");
        {
            let f = File::create(&craft_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("../escape.txt", opts).unwrap();
            zw.write_all(b"evil").unwrap();
            let manifest = PayloadManifest {
                version: "0.8.4".into(),
                caddy_version: "2.11.9".into(),
                files: vec![PayloadFileEntry {
                    path: "../escape.txt".into(),
                    sha256: hex_sha256(b"evil"),
                    size: 4,
                    component: ComponentKind::Core,
                }],
            };
            zw.start_file(MANIFEST_ENTRY_NAME, opts).unwrap();
            zw.write_all(&serde_json::to_vec(&manifest).unwrap())
                .unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = fs::read(&craft_zip).unwrap();
        let sha = sha256_file_raw(&craft_zip).unwrap();
        let setup = dir.path().join("crafted-setup.exe");
        let mut f = File::create(&setup).unwrap();
        f.write_all(b"STUB").unwrap();
        f.write_all(&zip_bytes).unwrap();
        f.write_all(
            &PayloadTrailer {
                payload_offset: 4,
                payload_len: zip_bytes.len() as u64,
                payload_sha256: sha,
            }
            .to_bytes(),
        )
        .unwrap();

        let dest = dir.path().join("out");
        let res = extract_verified_files(&setup, &dest, true, |_, _, _| {});
        assert!(res.is_err());
        assert!(!dir.path().join("escape.txt").exists());
    }

    #[test]
    fn valid_trailer_with_inner_manifest_hash_or_size_mismatch_is_rejected() {
        let dir = tempdir().unwrap();
        let craft_zip = dir.path().join("inner_tamper.zip");
        {
            let f = File::create(&craft_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("locops-desktop.exe", opts).unwrap();
            zw.write_all(b"actual-bytes-12345").unwrap();
            let manifest = PayloadManifest {
                version: "0.8.4".into(),
                caddy_version: "2.11.9".into(),
                files: vec![PayloadFileEntry {
                    path: "locops-desktop.exe".into(),
                    sha256: "0".repeat(64),
                    size: 18,
                    component: ComponentKind::Core,
                }],
            };
            zw.start_file(MANIFEST_ENTRY_NAME, opts).unwrap();
            zw.write_all(&serde_json::to_vec(&manifest).unwrap())
                .unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = fs::read(&craft_zip).unwrap();
        let sha = sha256_file_raw(&craft_zip).unwrap();
        let setup = dir.path().join("setup.exe");
        let mut f = File::create(&setup).unwrap();
        f.write_all(b"STUB").unwrap();
        f.write_all(&zip_bytes).unwrap();
        f.write_all(
            &PayloadTrailer {
                payload_offset: 4,
                payload_len: zip_bytes.len() as u64,
                payload_sha256: sha,
            }
            .to_bytes(),
        )
        .unwrap();

        let dest = dir.path().join("out");
        let err = extract_verified_files(&setup, &dest, true, |_, _, _| {}).unwrap_err();
        assert_eq!(err.code, crate::error::InstallerErrorCode::Integrity);
        assert!(!dest.join("locops-desktop.exe").exists());
    }

    #[test]
    fn mid_commit_extract_failure_rolls_back_replaced_files() {
        let dir = tempdir().unwrap();
        let stub = dir.path().join("stub.exe");
        fs::write(&stub, b"STUB").unwrap();

        let staging = dir.path().join("staging");
        fs::create_dir_all(staging.join("sub")).unwrap();
        fs::write(staging.join("file1.exe"), b"new-v2-file1").unwrap();
        fs::write(staging.join("sub").join("file2.exe"), b"new-v2-file2").unwrap();

        let setup = dir.path().join("setup.exe");
        pack_payload_into_installer(&stub, &staging, "0.8.4", "2.11.9", &setup).unwrap();

        // Pre-populate dest with original file1 AND make `dest/sub` a regular file so
        // `create_dir_all(dest/sub)` fails mid-commit AFTER `file1.exe` has already been replaced!
        let dest = dir.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("file1.exe"), b"original-v1-file1").unwrap();
        fs::write(dest.join("sub"), b"regular-file-blocking-dir").unwrap();

        let res = extract_verified_files(&setup, &dest, true, |_, _, _| {});
        assert!(res.is_err());
        // Rollback must restore original-v1-file1 intact!
        assert_eq!(
            fs::read(dest.join("file1.exe")).unwrap(),
            b"original-v1-file1"
        );
    }

    #[test]
    fn installer_runtime_and_uninstaller_extract_while_skipping_installer_dir_in_app_install() {
        let dir = tempdir().unwrap();
        let stub = dir.path().join("setup-stub.exe");
        fs::write(&stub, b"ZERO-DLL-OUTER-STUB").unwrap();

        let staging = dir.path().join("staging");
        fs::create_dir_all(staging.join("installer")).unwrap();
        fs::write(staging.join("locops-desktop.exe"), b"desktop-exe").unwrap();
        fs::write(staging.join("WebView2Loader.dll"), b"wv2-loader-dll").unwrap();
        fs::write(
            staging.join("installer").join("locops-installer.exe"),
            b"tauri-gui-installer-bin",
        )
        .unwrap();

        let setup = dir.path().join("setup.exe");
        let manifest =
            pack_payload_into_installer(&stub, &staging, "0.8.4", "2.11.9", &setup).unwrap();
        let installer_entry = manifest
            .files
            .iter()
            .find(|f| f.path == INSTALLER_GUI_ENTRY_NAME)
            .expect("manifest must record installer/locops-installer.exe");
        assert_eq!(installer_entry.component, ComponentKind::Installer);

        // App extraction must NOT create `<dest>/installer/`
        let app_dest = dir.path().join("app");
        extract_verified_files(&setup, &app_dest, false, |_, _, _| {}).unwrap();
        assert!(app_dest.join("locops-desktop.exe").is_file());
        assert!(app_dest.join("WebView2Loader.dll").is_file());
        assert!(!app_dest.join("installer").exists());

        // UI runtime extraction unpacks both locops-installer.exe and WebView2Loader.dll
        let ui_temp = dir.path().join("ui-temp");
        let extracted_gui = extract_installer_ui_runtime(&setup, &ui_temp).unwrap();
        assert_eq!(extracted_gui, ui_temp.join("locops-installer.exe"));
        assert_eq!(
            fs::read(&extracted_gui).unwrap(),
            b"tauri-gui-installer-bin"
        );
        assert_eq!(
            fs::read(ui_temp.join("WebView2Loader.dll")).unwrap(),
            b"wv2-loader-dll"
        );

        // Uninstaller written from payload matches installer/locops-installer.exe (NOT outer stub)
        let uninstall_dest = app_dest.join("uninstall.exe");
        write_uninstaller_from_payload(&setup, &uninstall_dest).unwrap();
        assert_eq!(
            fs::read(&uninstall_dest).unwrap(),
            b"tauri-gui-installer-bin"
        );
        assert_eq!(read_trailer(&uninstall_dest).unwrap(), None);
    }

    #[test]
    fn extract_installer_ui_runtime_rejects_tampered_manifest_hash() {
        let dir = tempdir().unwrap();
        let craft_zip = dir.path().join("tampered_ui.zip");
        {
            let f = File::create(&craft_zip).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file(INSTALLER_GUI_ENTRY_NAME, opts).unwrap();
            zw.write_all(b"gui-bytes").unwrap();
            let manifest = PayloadManifest {
                version: "0.8.4".into(),
                caddy_version: "2.11.9".into(),
                files: vec![PayloadFileEntry {
                    path: INSTALLER_GUI_ENTRY_NAME.into(),
                    sha256: "f".repeat(64),
                    size: 9,
                    component: ComponentKind::Installer,
                }],
            };
            zw.start_file(MANIFEST_ENTRY_NAME, opts).unwrap();
            zw.write_all(&serde_json::to_vec(&manifest).unwrap())
                .unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = fs::read(&craft_zip).unwrap();
        let sha = sha256_file_raw(&craft_zip).unwrap();
        let setup = dir.path().join("setup.exe");
        let mut f = File::create(&setup).unwrap();
        f.write_all(b"STUB").unwrap();
        f.write_all(&zip_bytes).unwrap();
        f.write_all(
            &PayloadTrailer {
                payload_offset: 4,
                payload_len: zip_bytes.len() as u64,
                payload_sha256: sha,
            }
            .to_bytes(),
        )
        .unwrap();

        let err = extract_installer_ui_runtime(&setup, &dir.path().join("ui")).unwrap_err();
        assert_eq!(err.code, crate::error::InstallerErrorCode::Integrity);
    }
}
