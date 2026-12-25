//! Zero-DLL standalone PE outer stub for `LocOps-<ver>-windows-x64-setup.exe`.
//! Never references Tauri/Wry directly so `WebView2Loader.dll` is NOT statically imported:
//! - Headless updates (`/P /UPDATE /R`, `--silent-update`), `--elevated-plan`, and
//!   `--finalize-cleanup` execute in-process without touching WebView2 or extracting temp files.
//! - Interactive UI launches verify the `LOCOPS_PKG_V1` payload, extract only the SHA-256
//!   verified Tauri GUI runtime (`locops-installer.exe` + `WebView2Loader.dll`) into a
//!   DACL-restricted temp directory, run it with `--package-source <self>`, and clean up.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::{Command, ExitCode};

use locops_installer_lib::cli::{extract_package_source_arg, parse_cli_args, InstallerMode};
use locops_installer_lib::{engine, payload, system, webview2};

#[cfg(windows)]
fn show_native_error(title: &str, body: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND,
    };
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let body_w: Vec<u16> = body.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: NUL-terminated UTF-16 strings displayed synchronously in native Win32 modal.
    unsafe {
        let _ = MessageBoxW(
            std::ptr::null_mut(),
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        );
    }
}

#[cfg(not(windows))]
fn show_native_error(title: &str, body: &str) {
    eprintln!("{title}: {body}");
}

fn run_interactive_from_package(
    package_exe: &std::path::Path,
    forwarded_args: &[String],
) -> ExitCode {
    let os_lang = system::detect_os_language();
    match webview2::ensure_webview2_installed(&os_lang) {
        Ok(true) => {}
        Ok(false) => return ExitCode::SUCCESS,
        Err(err) => {
            show_native_error("LocOps Setup", &err.message);
            return ExitCode::from(1);
        }
    }

    #[cfg(windows)]
    let temp_dir_guard =
        match locops_installer_lib::elevation::create_restricted_temp_dir("locops-setup-ui-") {
            Ok(d) => d,
            Err(err) => {
                show_native_error("LocOps Setup", &err.message);
                return ExitCode::from(1);
            }
        };
    #[cfg(not(windows))]
    let temp_dir_guard = match tempfile::Builder::new()
        .prefix("locops-setup-ui-")
        .tempdir()
    {
        Ok(d) => d,
        Err(err) => {
            show_native_error("LocOps Setup", &format!("Failed creating temp dir: {err}"));
            return ExitCode::from(1);
        }
    };

    let gui_exe = match payload::extract_installer_ui_runtime(package_exe, temp_dir_guard.path()) {
        Ok(p) => p,
        Err(err) => {
            show_native_error("LocOps Setup", &err.message);
            return ExitCode::from(1);
        }
    };

    let status = Command::new(&gui_exe)
        .arg("--package-source")
        .arg(package_exe)
        .args(forwarded_args)
        .status();

    drop(temp_dir_guard);

    match status {
        Ok(st) => {
            let code = st.code().unwrap_or(1);
            ExitCode::from((code.clamp(0, 255)) as u8)
        }
        Err(err) => {
            show_native_error(
                "LocOps Setup",
                &format!("Failed starting installer interface: {err}"),
            );
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    system::harden_dll_search_path();

    let args: Vec<String> = std::env::args().collect();
    match extract_package_source_arg(&args) {
        Ok(Some(_)) => {
            eprintln!("--package-source is reserved for internal launcher invocation");
            return ExitCode::from(2);
        }
        Ok(None) => {}
        Err(err) => {
            eprintln!("Invalid installer arguments: {err}");
            return ExitCode::from(2);
        }
    }
    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed resolving current executable path: {e}");
            return ExitCode::from(1);
        }
    };
    let exe_name = exe_path.file_name().and_then(|n| n.to_str());

    let mode = match parse_cli_args(&args, exe_name) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("Invalid installer arguments: {err}");
            return ExitCode::from(2);
        }
    };

    let forwarded_args: &[String] = if args.len() > 1 { &args[1..] } else { &[] };

    match mode {
        InstallerMode::ElevatedWorker {
            plan_path,
            result_path,
        } => match engine::execute_elevated_worker(&plan_path, &result_path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                locops_installer_lib::append_installer_log(&format!(
                    "elevated_worker:error msg='{}'",
                    err.message
                ));
                ExitCode::from(1)
            }
        },
        InstallerMode::FinalizeCleanup {
            install_dir,
            wait_pid,
        } => {
            engine::execute_finalize_cleanup(&install_dir, wait_pid);
            ExitCode::SUCCESS
        }
        InstallerMode::HeadlessUpdate {
            silent,
            relaunch,
            install_dir,
            extra_args,
            ..
        } => {
            locops_installer_lib::append_installer_log(&format!(
                "headless_update:start exe='{}' silent={silent} relaunch={relaunch}",
                exe_path.display()
            ));
            match engine::execute_headless_update(&exe_path, install_dir, relaunch, &extra_args) {
                Ok(()) => {
                    locops_installer_lib::append_installer_log("headless_update:ok");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    locops_installer_lib::append_installer_log(&format!(
                        "headless_update:error msg='{}'",
                        err.message
                    ));
                    if !silent && !engine::is_cancelled(&err) {
                        show_native_error("LocOps Update", &err.message);
                    }
                    eprintln!("LocOps silent update failed: {err}");
                    ExitCode::from(1)
                }
            }
        }
        InstallerMode::InteractiveUninstall { .. } | InstallerMode::InteractiveInstall => {
            run_interactive_from_package(&exe_path, forwarded_args)
        }
    }
}
