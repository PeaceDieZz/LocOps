//! Entry point for `locops-installer.exe` / `LocOps-<ver>-windows-x64-setup.exe` / `uninstall.exe`.
//! Performs `LOAD_LIBRARY_SEARCH_SYSTEM32` DLL search-path hardening and pre-flight headless
//! routing BEFORE initializing WebView2.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;

use locops_installer_lib::cli::{extract_package_source_arg, parse_cli_args, InstallerMode};
use locops_installer_lib::{engine, payload, system, validation, webview2};

fn main() -> ExitCode {
    system::harden_dll_search_path();

    let args: Vec<String> = std::env::args().collect();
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

    let package_exe = match extract_package_source_arg(&args) {
        Ok(Some(source_path)) => {
            if !source_path.is_absolute()
                || !source_path.is_file()
                || validation::ensure_no_reparse_points(&source_path).is_err()
                || payload::read_trailer(&source_path).ok().flatten().is_none()
            {
                eprintln!("Invalid or untrusted --package-source executable");
                return ExitCode::from(2);
            }
            source_path
        }
        Ok(None) => exe_path.clone(),
        Err(err) => {
            eprintln!("Invalid --package-source argument: {err}");
            return ExitCode::from(2);
        }
    };

    match mode {
        InstallerMode::ElevatedWorker {
            plan_path,
            result_path,
        } => match engine::execute_elevated_worker(&plan_path, &result_path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::from(1),
        },
        InstallerMode::FinalizeCleanup {
            install_dir,
            wait_pid,
        } => {
            engine::execute_finalize_cleanup(&install_dir, wait_pid);
            ExitCode::SUCCESS
        }
        InstallerMode::HeadlessUpdate {
            relaunch,
            install_dir,
            extra_args,
            ..
        } => match engine::execute_headless_update(&exe_path, install_dir, relaunch, &extra_args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("LocOps silent update failed: {err}");
                ExitCode::from(1)
            }
        },
        InstallerMode::InteractiveUninstall {
            install_dir,
            cleanup_self,
        } => {
            // Run directly from `<INSTDIR>\uninstall.exe` (never copy to `%TEMP%` prior to elevation).
            // Self-deletion of `uninstall.exe` is handed off via `--finalize-cleanup` only after
            // uninstall actions complete cleanly.
            let os_lang = system::detect_os_language();
            match webview2::ensure_webview2_installed(&os_lang) {
                Ok(true) => {}
                Ok(false) => return ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("WebView2 check failed: {err}");
                    return ExitCode::from(1);
                }
            }
            locops_installer_lib::run_gui(
                InstallerMode::InteractiveUninstall {
                    install_dir,
                    cleanup_self,
                },
                package_exe,
            );
            ExitCode::SUCCESS
        }
        InstallerMode::InteractiveInstall => {
            let os_lang = system::detect_os_language();
            match webview2::ensure_webview2_installed(&os_lang) {
                Ok(true) => {}
                Ok(false) => return ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("WebView2 check failed: {err}");
                    return ExitCode::from(1);
                }
            }
            locops_installer_lib::run_gui(InstallerMode::InteractiveInstall, package_exe);
            ExitCode::SUCCESS
        }
    }
}
