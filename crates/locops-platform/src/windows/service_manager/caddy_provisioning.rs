use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use locops_core::domain::helper::{HelperError, HelperErrorCode, PrivilegedOperation};
use locops_core::domain::platform::ServiceStatus;
use sha2::{Digest, Sha256, Sha512};
use windows_sys::Win32::System::Services::{SERVICE_AUTO_START, SERVICE_DEMAND_START};

use super::{ServiceExecutionOutcome, WindowsServiceManager};

/// Pinned Caddy release version bundled and supported for in-app installation on Windows.
pub const BUNDLED_CADDY_VERSION: &str = "2.11.9";
/// Pinned official GitHub Releases URL for Caddy Windows amd64 archive.
pub const BUNDLED_CADDY_WINDOWS_AMD64_URL: &str =
    "https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_windows_amd64.zip";
/// Pinned SHA-512 of the official `caddy_2.11.9_windows_amd64.zip` archive.
pub const BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA512: &str =
    "98753d5d42650383d00619ac70917a217141f9e92314185bf6c1b8b439cfcfdf8393da0ebb4675c8cb3b23d29a19aabe99dc5aca64fa1bfc3a1ba22509b06871";
/// Pinned SHA-256 of the official `caddy_2.11.9_windows_amd64.zip` archive.
pub const BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA256: &str =
    "ad93112d335ee687100c4c9f11bced16ca590377976b7fe7883882b9e797e472";
/// Pinned SHA-256 of the official Windows amd64 `caddy.exe` v2.11.9 bundled by LocOps.
pub const BUNDLED_CADDY_WINDOWS_AMD64_SHA256: &str =
    "2622e239c79df700b0eb92cbd950d1edee365e155a7859f358f0e55f002df591";
/// Upper bound on downloaded Caddy release archive size (64 MiB).
const MAX_BUNDLED_CADDY_ZIP_BYTES: u64 = 64 * 1024 * 1024;
/// Canonical Windows SCM service name for the LocOps-managed Caddy service.
pub const MANAGED_CADDY_SERVICE_NAME: &str = "locops-caddy";
/// Display name for the LocOps-managed Caddy service.
pub const MANAGED_CADDY_DISPLAY_NAME: &str = "LocOps Caddy Gateway";
/// Minimal bootstrap Admin API config written for bundled Caddy (`--config ... --resume`).
/// Empty JSON lets Caddy bind its canonical default `localhost:2019` admin endpoint without
/// conflicting with Caddyfile `/load` reloads that omit an explicit `admin` directive.
pub const CADDY_BOOTSTRAP_JSON: &str = "{}\n";

/// Returns the system-level directory for the LocOps-managed Caddy binary (`%ProgramFiles%\LocOps\caddy`)
/// resolved via `SHGetKnownFolderPath(FOLDERID_ProgramFiles)` rather than untrusted environment variables.
#[must_use]
pub fn managed_caddy_system_dir() -> PathBuf {
    crate::windows::security::known_program_files_dir()
        .join("LocOps")
        .join("caddy")
}

/// Returns non-privileged bundled Caddy candidate directories (colocated `caddy/` and `%LOCALAPPDATA%\LocOps\caddy`).
#[must_use]
pub fn bundled_caddy_candidate_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            dirs.push(exe_dir.join("caddy"));
        }
    }
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let candidate = PathBuf::from(local_app_data).join("LocOps").join("caddy");
        if !dirs.iter().any(|d| d.eq(&candidate)) {
            dirs.push(candidate);
        }
    }
    dirs
}

impl WindowsServiceManager {
    /// Stages the SHA-256-verified bundled Caddy binary into `%ProgramFiles%\LocOps\caddy`,
    /// creates `caddy.bootstrap.json` if missing, and registers (and optionally starts) `locops-caddy`.
    pub fn provision_bundled_caddy(
        &self,
        auto_start: bool,
    ) -> Result<ServiceExecutionOutcome, HelperError> {
        let source_exe = locate_verified_bundled_caddy()?;

        if !crate::windows::helper_adapter::is_current_process_elevated() {
            crate::windows::session_broker::ElevatedSessionBroker::global()
                .execute_elevated(PrivilegedOperation::ProvisionBundledCaddy { auto_start })?;
            let after_state = self.query_service(MANAGED_CADDY_SERVICE_NAME)?;
            return Ok(ServiceExecutionOutcome {
                service_name: MANAGED_CADDY_SERVICE_NAME.to_string(),
                before_state: ServiceStatus::NotFound,
                after_state,
                rollback_attempted: false,
                rollback_succeeded: false,
            });
        }

        let target_dir = managed_caddy_system_dir();
        crate::windows::security::ensure_no_reparse_points(&target_dir)
            .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
        fs::create_dir_all(&target_dir).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to create managed Caddy directory {}: {e}",
                    target_dir.display()
                ),
            )
        })?;
        // Harden target_dir so only SYSTEM / Administrators can modify binaries or bootstrap configs
        let managed_dir_sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FXFR;;;BU)";
        crate::windows::security::apply_protected_sddl(&target_dir, managed_dir_sddl, true)
            .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))?;

        let target_exe = target_dir.join("caddy.exe");
        crate::windows::security::ensure_no_reparse_points(&target_exe)
            .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
        let target_valid = target_exe.is_file()
            && verify_file_sha256(&target_exe, BUNDLED_CADDY_WINDOWS_AMD64_SHA256).is_ok();

        if !target_valid {
            crate::windows::security::ensure_no_reparse_points(&source_exe)
                .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
            let tmp_exe = target_dir.join(format!("caddy.{}.tmp", uuid::Uuid::new_v4().simple()));
            let mut src_f = File::open(&source_exe).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed opening bundled Caddy source {}: {e}",
                        source_exe.display()
                    ),
                )
            })?;
            let mut dst_f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_exe)
                .map_err(|e| {
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!(
                            "Failed creating staged Caddy temp {}: {e}",
                            tmp_exe.display()
                        ),
                    )
                })?;
            if let Err(e) = std::io::copy(&mut src_f, &mut dst_f).and_then(|_| dst_f.sync_all()) {
                drop(dst_f);
                let _ = fs::remove_file(&tmp_exe);
                return Err(HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed copying bundled Caddy binary to {}: {e}",
                        tmp_exe.display()
                    ),
                ));
            }
            drop(dst_f);
            if let Err(err) = verify_file_sha256(&tmp_exe, BUNDLED_CADDY_WINDOWS_AMD64_SHA256) {
                let _ = fs::remove_file(&tmp_exe);
                return Err(err);
            }
            if target_exe.exists() {
                let _ = fs::remove_file(&target_exe);
            }
            fs::rename(&tmp_exe, &target_exe).map_err(|e| {
                let _ = fs::remove_file(&tmp_exe);
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to finalize bundled Caddy binary at {}: {e}",
                        target_exe.display()
                    ),
                )
            })?;
            crate::windows::security::apply_protected_sddl(&target_exe, managed_dir_sddl, true)
                .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))?;
        }

        if let Some(source_dir) = source_exe.parent() {
            let src_license = source_dir.join("CADDY-LICENSE.txt");
            let dst_license = target_dir.join("CADDY-LICENSE.txt");
            if let Ok(meta) = fs::symlink_metadata(&src_license) {
                if !meta.file_type().is_symlink()
                    && meta.file_type().is_file()
                    && meta.len() <= 512 * 1024
                    && crate::windows::security::ensure_no_reparse_points(&src_license).is_ok()
                    && !dst_license.exists()
                {
                    let _ = fs::copy(&src_license, &dst_license);
                }
            }
        }

        let bootstrap_path = target_dir.join("caddy.bootstrap.json");
        crate::windows::security::ensure_no_reparse_points(&bootstrap_path)
            .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
        let should_rewrite_legacy_bootstrap = fs::read_to_string(&bootstrap_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .is_some_and(|val| {
                val.as_object().is_some_and(|obj| {
                    obj.len() == 1
                        && obj
                            .get("admin")
                            .and_then(|a| a.get("listen"))
                            .and_then(|l| l.as_str())
                            == Some("127.0.0.1:2019")
                })
            });
        if !bootstrap_path.exists() || should_rewrite_legacy_bootstrap {
            crate::windows::security::write_restricted_file_atomic(
                &bootstrap_path,
                CADDY_BOOTSTRAP_JSON.as_bytes(),
                managed_dir_sddl,
                true,
            )
            .map_err(|msg| HelperError::new(HelperErrorCode::ExecutionFailed, msg))?;
        }

        let before_state = self.query_service(MANAGED_CADDY_SERVICE_NAME)?;
        if before_state == ServiceStatus::NotFound {
            let args = vec![
                "run".to_string(),
                "--config".to_string(),
                bootstrap_path.to_string_lossy().to_string(),
                "--resume".to_string(),
            ];
            self.install_service(
                MANAGED_CADDY_SERVICE_NAME,
                MANAGED_CADDY_DISPLAY_NAME,
                &target_exe,
                &args,
                auto_start,
            )?;
        } else {
            let start_type = if auto_start {
                SERVICE_AUTO_START
            } else {
                SERVICE_DEMAND_START
            };
            self.configure_start_type_internal(
                MANAGED_CADDY_SERVICE_NAME,
                start_type,
                before_state,
            )?;
        }

        if auto_start {
            let current = self.query_service(MANAGED_CADDY_SERVICE_NAME)?;
            if current != ServiceStatus::Running {
                let _ = self.start_service_internal(MANAGED_CADDY_SERVICE_NAME, current)?;
            }
        }

        let after_state = self.query_service(MANAGED_CADDY_SERVICE_NAME)?;
        Ok(ServiceExecutionOutcome {
            service_name: MANAGED_CADDY_SERVICE_NAME.to_string(),
            before_state,
            after_state,
            rollback_attempted: false,
            rollback_succeeded: false,
        })
    }

    /// Safely removes only LocOps-managed Caddy directories (never touches external Caddy installs).
    ///
    /// When running elevated, strictly deletes only `%ProgramFiles%\LocOps\caddy` after verifying
    /// zero NTFS reparse points/junctions across its ancestors (never removes user-writable `%LOCALAPPDATA%`
    /// while elevated). Returns `true` if at least one managed Caddy directory was removed.
    pub fn remove_managed_caddy_files(&self) -> Result<bool, HelperError> {
        if self.query_service(MANAGED_CADDY_SERVICE_NAME)? == ServiceStatus::Running {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                "Cannot remove bundled Caddy files while 'locops-caddy' service is running; stop or uninstall the service first",
            ));
        }

        let system_dir = managed_caddy_system_dir();
        if crate::windows::helper_adapter::is_current_process_elevated() {
            if !system_dir.exists() {
                return Ok(false);
            }
            crate::windows::security::ensure_no_reparse_points(&system_dir)
                .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
            fs::remove_dir_all(&system_dir).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to remove managed Caddy directory {}: {e}",
                        system_dir.display()
                    ),
                )
            })?;
            return Ok(true);
        }

        let mut removed_any = false;
        if system_dir.exists() {
            let resp = crate::windows::session_broker::ElevatedSessionBroker::global()
                .execute_elevated(PrivilegedOperation::RemoveManagedCaddyFiles)?;
            removed_any = resp
                .after_state
                .as_ref()
                .and_then(|v| v.get("removed"))
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
        }

        // Remove unprivileged user-local directories directly as current user (with reparse check)
        for dir in bundled_caddy_candidate_dirs() {
            if dir == system_dir || !dir.exists() {
                continue;
            }
            let is_caddy_leaf = dir
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("caddy"));
            if !is_caddy_leaf {
                continue;
            }
            crate::windows::security::ensure_no_reparse_points(&dir)
                .map_err(|msg| HelperError::new(HelperErrorCode::InvalidArguments, msg))?;
            fs::remove_dir_all(&dir).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!(
                        "Failed to remove managed Caddy directory {}: {e}",
                        dir.display()
                    ),
                )
            })?;
            removed_any = true;
        }

        Ok(removed_any)
    }
}

/// Locates bundled `caddy.exe` in managed or colocated directories and verifies its pinned SHA-256.
pub fn locate_verified_bundled_caddy() -> Result<PathBuf, HelperError> {
    let mut candidates = vec![managed_caddy_system_dir()];
    for dir in bundled_caddy_candidate_dirs() {
        if !candidates.iter().any(|c| c == &dir) {
            candidates.push(dir);
        }
    }

    let mut found_unverified = None;
    for dir in candidates {
        let exe = dir.join("caddy.exe");
        if exe.is_file() {
            match verify_file_sha256(&exe, BUNDLED_CADDY_WINDOWS_AMD64_SHA256) {
                Ok(()) => return Ok(exe),
                Err(err) => {
                    found_unverified = Some((exe, err));
                }
            }
        }
    }

    if let Some((path, err)) = found_unverified {
        return Err(HelperError::new(
            HelperErrorCode::InvalidArguments,
            format!(
                "Bundled Caddy binary at {} failed integrity verification: {}",
                path.display(),
                err.message
            ),
        ));
    }

    Err(HelperError::new(
        HelperErrorCode::ExecutionFailed,
        "Bundled Caddy binary (caddy.exe) was not found in the LocOps installation directories",
    ))
}

/// Downloads, cryptographically verifies (SHA-512 + SHA-256 on ZIP and SHA-256 on `caddy.exe`),
/// and stages the official pinned Caddy v2.11.9 binary into `%LOCALAPPDATA%\LocOps\caddy`
/// without requiring UAC elevation.
pub fn download_and_stage_bundled_caddy() -> Result<PathBuf, HelperError> {
    let local_app_data = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
        HelperError::new(
            HelperErrorCode::ExecutionFailed,
            "LOCALAPPDATA environment variable is not set",
        )
    })?;
    let target_dir = PathBuf::from(local_app_data).join("LocOps").join("caddy");
    fs::create_dir_all(&target_dir).map_err(|e| {
        HelperError::new(
            HelperErrorCode::ExecutionFailed,
            format!(
                "Failed to create bundled Caddy directory {}: {e}",
                target_dir.display()
            ),
        )
    })?;

    let tmp_zip =
        std::env::temp_dir().join(format!("locops-caddy-{}.zip.tmp", uuid::Uuid::new_v4()));
    let download_res = (|| -> Result<(), HelperError> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("LocOps/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed initializing HTTPS download client: {e}"),
                )
            })?;

        let mut response = client
            .get(BUNDLED_CADDY_WINDOWS_AMD64_URL)
            .send()
            .map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed downloading Caddy archive: {e}"),
                )
            })?;
        if !response.status().is_success() {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Caddy download returned unexpected HTTP status {}",
                    response.status()
                ),
            ));
        }

        if let Some(len) = response.content_length() {
            if len > MAX_BUNDLED_CADDY_ZIP_BYTES {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    format!("Caddy download size ({len} bytes) exceeds 64 MiB limit"),
                ));
            }
        }

        let mut out_file = File::create(&tmp_zip).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed creating temp archive {}: {e}", tmp_zip.display()),
            )
        })?;

        let mut total_written: u64 = 0;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = response.read(&mut buf).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed reading Caddy archive stream: {e}"),
                )
            })?;
            if n == 0 {
                break;
            }
            total_written += n as u64;
            if total_written > MAX_BUNDLED_CADDY_ZIP_BYTES {
                return Err(HelperError::new(
                    HelperErrorCode::InvalidArguments,
                    "Downloaded Caddy archive exceeded 64 MiB safety cap",
                ));
            }
            out_file.write_all(&buf[..n]).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed writing temp archive {}: {e}", tmp_zip.display()),
                )
            })?;
        }
        out_file.flush().map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed flushing temp archive {}: {e}", tmp_zip.display()),
            )
        })?;
        Ok(())
    })();

    if let Err(err) = download_res {
        let _ = fs::remove_file(&tmp_zip);
        return Err(err);
    }

    if let Err(err) = verify_file_sha512(&tmp_zip, BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA512)
        .and_then(|()| verify_file_sha256(&tmp_zip, BUNDLED_CADDY_WINDOWS_AMD64_ZIP_SHA256))
    {
        let _ = fs::remove_file(&tmp_zip);
        return Err(err);
    }

    let extract_res = (|| -> Result<PathBuf, HelperError> {
        let zip_file = File::open(&tmp_zip).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed opening downloaded archive: {e}"),
            )
        })?;
        let mut archive = zip::ZipArchive::new(zip_file).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed parsing Caddy ZIP archive: {e}"),
            )
        })?;

        let tmp_exe = target_dir.join("caddy.exe.tmp");
        let target_exe = target_dir.join("caddy.exe");
        let mut extracted_exe = false;

        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed reading ZIP entry #{i}: {e}"),
                )
            })?;
            let Some(enclosed) = entry.enclosed_name() else {
                continue;
            };
            let file_name = enclosed
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();

            if file_name.eq_ignore_ascii_case("caddy.exe") {
                if entry.size() > MAX_BUNDLED_CADDY_ZIP_BYTES {
                    return Err(HelperError::new(
                        HelperErrorCode::InvalidArguments,
                        "Extracted caddy.exe exceeds safety limit",
                    ));
                }
                let mut f = File::create(&tmp_exe).map_err(|e| {
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!("Failed creating {}: {e}", tmp_exe.display()),
                    )
                })?;
                std::io::copy(&mut entry, &mut f).map_err(|e| {
                    HelperError::new(
                        HelperErrorCode::ExecutionFailed,
                        format!("Failed extracting caddy.exe: {e}"),
                    )
                })?;
                extracted_exe = true;
            } else if file_name.eq_ignore_ascii_case("LICENSE") && entry.size() <= 512 * 1024 {
                let license_dst = target_dir.join("CADDY-LICENSE.txt");
                if let Ok(mut f) = File::create(&license_dst) {
                    let _ = std::io::copy(&mut entry, &mut f);
                }
            }
        }

        if !extracted_exe {
            return Err(HelperError::new(
                HelperErrorCode::ExecutionFailed,
                "Downloaded Caddy archive did not contain caddy.exe",
            ));
        }

        if let Err(err) = verify_file_sha256(&tmp_exe, BUNDLED_CADDY_WINDOWS_AMD64_SHA256) {
            let _ = fs::remove_file(&tmp_exe);
            return Err(err);
        }

        if target_exe.exists() {
            let _ = fs::remove_file(&target_exe);
        }
        fs::rename(&tmp_exe, &target_exe).map_err(|e| {
            let _ = fs::remove_file(&tmp_exe);
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!("Failed finalizing {}: {e}", target_exe.display()),
            )
        })?;

        let bootstrap_path = target_dir.join("caddy.bootstrap.json");
        if !bootstrap_path.exists() {
            fs::write(&bootstrap_path, CADDY_BOOTSTRAP_JSON).map_err(|e| {
                HelperError::new(
                    HelperErrorCode::ExecutionFailed,
                    format!("Failed writing {}: {e}", bootstrap_path.display()),
                )
            })?;
        }

        Ok(target_exe)
    })();

    let _ = fs::remove_file(&tmp_zip);
    extract_res
}

fn verify_file_digest<D: Digest>(
    path: &Path,
    expected_hex: &str,
    algo_name: &str,
) -> Result<(), HelperError> {
    let mut file = File::open(path).map_err(|e| {
        HelperError::new(
            HelperErrorCode::ExecutionFailed,
            format!(
                "Failed to open {} for {algo_name} check: {e}",
                path.display()
            ),
        )
    })?;
    let mut hasher = D::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf).map_err(|e| {
            HelperError::new(
                HelperErrorCode::ExecutionFailed,
                format!(
                    "Failed to read {} for {algo_name} check: {e}",
                    path.display()
                ),
            )
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let digest_bytes = hasher.finalize();
    let actual_hex: String = digest_bytes.iter().map(|b| format!("{b:02x}")).collect();
    if !actual_hex.eq_ignore_ascii_case(expected_hex) {
        return Err(HelperError::new(
            HelperErrorCode::InvalidArguments,
            format!(
                "{algo_name} mismatch for {}: expected {expected_hex}, got {actual_hex}",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Verifies that a file on disk matches an expected lowercase hex SHA-256 digest.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), HelperError> {
    verify_file_digest::<Sha256>(path, expected_hex, "SHA-256")
}

/// Verifies that a file on disk matches an expected lowercase hex SHA-512 digest.
pub fn verify_file_sha512(path: &Path, expected_hex: &str) -> Result<(), HelperError> {
    verify_file_digest::<Sha512>(path, expected_hex, "SHA-512")
}
