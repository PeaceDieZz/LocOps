//! Cross-platform CLI argument parsing for LocOps Installer, Uninstaller, Headless Updater,
//! and narrow Elevated Worker invocations.

use std::path::{Path, PathBuf};

use crate::error::{InstallerError, InstallerResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallerMode {
    InteractiveInstall,
    InteractiveUninstall {
        install_dir: Option<PathBuf>,
        cleanup_self: bool,
    },
    FinalizeCleanup {
        install_dir: PathBuf,
        wait_pid: Option<u32>,
    },
    HeadlessUpdate {
        passive: bool,
        silent: bool,
        relaunch: bool,
        install_dir: Option<PathBuf>,
        extra_args: Vec<String>,
    },
    ElevatedWorker {
        plan_path: PathBuf,
        result_path: PathBuf,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedCliOptions {
    pub uninstall: bool,
    pub cleanup_self: bool,
    pub finalize_cleanup: bool,
    pub passive: bool,
    pub silent: bool,
    pub update: bool,
    pub silent_update: bool,
    pub relaunch: bool,
    pub install_dir: Option<PathBuf>,
    pub elevated_plan: Option<PathBuf>,
    pub elevated_result: Option<PathBuf>,
    pub package_source: Option<PathBuf>,
    pub wait_pid: Option<u32>,
    pub extra_args: Vec<String>,
}

/// Extracts optional `--package-source <PATH>` argument passed by `locops-setup` to the GUI runtime.
pub fn extract_package_source_arg(args: &[String]) -> InstallerResult<Option<PathBuf>> {
    let mut package_source = None;
    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let upper = arg.to_ascii_uppercase();
        if upper == "--PACKAGE-SOURCE" {
            if package_source.is_some() {
                return Err(InstallerError::validation(
                    "Duplicate --package-source argument is not allowed",
                ));
            }
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                InstallerError::validation("Missing path argument after --package-source")
            })?;
            if val.trim().is_empty() {
                return Err(InstallerError::validation(
                    "Empty path after --package-source",
                ));
            }
            package_source = Some(PathBuf::from(val));
        } else if let Some(val) = strip_prefix_case_insensitive(arg, "--PACKAGE-SOURCE=") {
            if package_source.is_some() {
                return Err(InstallerError::validation(
                    "Duplicate --package-source argument is not allowed",
                ));
            }
            if val.trim().is_empty() {
                return Err(InstallerError::validation(
                    "Empty path after --package-source=",
                ));
            }
            package_source = Some(PathBuf::from(val));
        }
        i += 1;
    }
    Ok(package_source)
}

/// Parses raw command-line arguments (including `argv[0]`) into an [`InstallerMode`].
pub fn parse_cli_args(args: &[String], exe_name: Option<&str>) -> InstallerResult<InstallerMode> {
    let mut opts = ParsedCliOptions::default();
    let mut i = 1usize; // skip argv[0]

    while i < args.len() {
        let arg = args[i].as_str();
        let upper = arg.to_ascii_uppercase();

        if upper == "--UNINSTALL" || upper == "/UNINSTALL" {
            opts.uninstall = true;
        } else if upper == "--CLEANUP-SELF" {
            opts.cleanup_self = true;
        } else if upper == "--FINALIZE-CLEANUP" {
            opts.finalize_cleanup = true;
        } else if upper == "/P" {
            opts.passive = true;
        } else if upper == "/S" {
            opts.silent = true;
        } else if upper == "/UPDATE" {
            opts.update = true;
        } else if upper == "--SILENT-UPDATE" {
            opts.silent_update = true;
            opts.silent = true;
            opts.update = true;
        } else if upper == "/R" {
            opts.relaunch = true;
        } else if upper == "--INSTALL-DIR" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                InstallerError::validation("Missing path argument after --install-dir")
            })?;
            opts.install_dir = Some(PathBuf::from(val));
        } else if let Some(dir) = strip_prefix_case_insensitive(arg, "/D=") {
            if dir.is_empty() {
                return Err(InstallerError::validation("Empty path after /D="));
            }
            opts.install_dir = Some(PathBuf::from(dir));
        } else if let Some(dir) = strip_prefix_case_insensitive(arg, "--INSTALL-DIR=") {
            if dir.is_empty() {
                return Err(InstallerError::validation(
                    "Empty path after --install-dir=",
                ));
            }
            opts.install_dir = Some(PathBuf::from(dir));
        } else if upper == "--ELEVATED-PLAN" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                InstallerError::validation("Missing path argument after --elevated-plan")
            })?;
            opts.elevated_plan = Some(PathBuf::from(val));
        } else if upper == "--ELEVATED-RESULT" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                InstallerError::validation("Missing path argument after --elevated-result")
            })?;
            opts.elevated_result = Some(PathBuf::from(val));
        } else if upper == "--PACKAGE-SOURCE" {
            if opts.package_source.is_some() {
                return Err(InstallerError::validation(
                    "Duplicate --package-source argument is not allowed",
                ));
            }
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                InstallerError::validation("Missing path argument after --package-source")
            })?;
            opts.package_source = Some(PathBuf::from(val));
        } else if let Some(val) = strip_prefix_case_insensitive(arg, "--PACKAGE-SOURCE=") {
            if opts.package_source.is_some() {
                return Err(InstallerError::validation(
                    "Duplicate --package-source argument is not allowed",
                ));
            }
            if val.is_empty() {
                return Err(InstallerError::validation(
                    "Empty path after --package-source=",
                ));
            }
            opts.package_source = Some(PathBuf::from(val));
        } else if upper == "--WAIT-PID" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                InstallerError::validation("Missing PID argument after --wait-pid")
            })?;
            opts.wait_pid = Some(parse_positive_pid(val)?);
        } else if let Some(val) = strip_prefix_case_insensitive(arg, "--WAIT-PID=") {
            opts.wait_pid = Some(parse_positive_pid(val)?);
        } else if upper == "/ARGS" {
            i += 1;
            if let Some(rest) = args.get(i) {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    opts.extra_args.push(trimmed.to_string());
                }
            }
        }
        i += 1;
    }

    if let (Some(plan_path), Some(result_path)) =
        (opts.elevated_plan.clone(), opts.elevated_result.clone())
    {
        return Ok(InstallerMode::ElevatedWorker {
            plan_path,
            result_path,
        });
    }
    if opts.elevated_plan.is_some() || opts.elevated_result.is_some() {
        return Err(InstallerError::validation(
            "Both --elevated-plan and --elevated-result must be supplied together",
        ));
    }

    if opts.finalize_cleanup {
        let dir = opts.install_dir.ok_or_else(|| {
            InstallerError::validation("--finalize-cleanup requires --install-dir <DIR>")
        })?;
        return Ok(InstallerMode::FinalizeCleanup {
            install_dir: dir,
            wait_pid: opts.wait_pid,
        });
    }

    let running_as_uninstaller = exe_name
        .and_then(|n| Path::new(n).file_name())
        .and_then(|f| f.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("uninstall.exe"));

    let is_uninstall_intent =
        opts.uninstall || (running_as_uninstaller && !opts.update && !opts.silent_update);

    if (opts.update || opts.silent_update || (opts.passive && !is_uninstall_intent))
        && !is_uninstall_intent
    {
        return Ok(InstallerMode::HeadlessUpdate {
            passive: opts.passive,
            silent: opts.silent,
            relaunch: opts.relaunch,
            install_dir: opts.install_dir,
            extra_args: opts.extra_args,
        });
    }

    if is_uninstall_intent {
        return Ok(InstallerMode::InteractiveUninstall {
            install_dir: opts.install_dir,
            cleanup_self: opts.cleanup_self,
        });
    }

    if opts.silent {
        return Ok(InstallerMode::HeadlessUpdate {
            passive: opts.passive,
            silent: opts.silent,
            relaunch: opts.relaunch,
            install_dir: opts.install_dir,
            extra_args: opts.extra_args,
        });
    }

    Ok(InstallerMode::InteractiveInstall)
}

fn strip_prefix_case_insensitive<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    if value.len() < prefix.len() {
        return None;
    }
    let (head, tail) = value.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}

fn parse_positive_pid(raw: &str) -> InstallerResult<u32> {
    let trimmed = raw.trim();
    let pid = trimmed
        .parse::<u32>()
        .map_err(|_| InstallerError::validation(format!("Invalid --wait-pid value '{trimmed}'")))?;
    if pid == 0 {
        return Err(InstallerError::validation(
            "Invalid --wait-pid value '0': must be positive",
        ));
    }
    Ok(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn defaults_to_interactive_install() {
        let mode = parse_cli_args(
            &vec_s(&["LocOps-0.8.4-windows-x64-setup.exe"]),
            Some("LocOps-0.8.4-windows-x64-setup.exe"),
        )
        .unwrap();
        assert_eq!(mode, InstallerMode::InteractiveInstall);
    }

    #[test]
    fn parses_tauri_updater_nsis_compatible_flags_as_headless_update() {
        let mode = parse_cli_args(
            &vec_s(&["setup.exe", "/P", "/UPDATE", "/R", "/ARGS", "--minimized"]),
            Some("setup.exe"),
        )
        .unwrap();
        assert_eq!(
            mode,
            InstallerMode::HeadlessUpdate {
                passive: true,
                silent: false,
                relaunch: true,
                install_dir: None,
                extra_args: vec!["--minimized".to_string()],
            }
        );

        let silent_mode = parse_cli_args(
            &vec_s(&["setup.exe", "--silent-update", "/R", "/D=C:\\LocOps"]),
            Some("setup.exe"),
        )
        .unwrap();
        assert_eq!(
            silent_mode,
            InstallerMode::HeadlessUpdate {
                passive: false,
                silent: true,
                relaunch: true,
                install_dir: Some(PathBuf::from(r"C:\LocOps")),
                extra_args: vec![],
            }
        );
    }

    #[test]
    fn parses_uninstall_from_flag_or_executable_name() {
        let by_flag = parse_cli_args(
            &vec_s(&[
                "locops-installer.exe",
                "--uninstall",
                "--install-dir",
                "C:\\Program Files\\LocOps",
                "--cleanup-self",
            ]),
            Some("locops-installer.exe"),
        )
        .unwrap();
        assert_eq!(
            by_flag,
            InstallerMode::InteractiveUninstall {
                install_dir: Some(PathBuf::from(r"C:\Program Files\LocOps")),
                cleanup_self: true,
            }
        );

        let by_name = parse_cli_args(&vec_s(&["uninstall.exe"]), Some("UNINSTALL.EXE")).unwrap();
        assert_eq!(
            by_name,
            InstallerMode::InteractiveUninstall {
                install_dir: None,
                cleanup_self: false,
            }
        );
    }

    #[test]
    fn parses_elevated_worker_and_rejects_half_flags() {
        let ok = parse_cli_args(
            &vec_s(&[
                "locops-installer.exe",
                "--elevated-plan",
                "C:\\Temp\\plan.json",
                "--elevated-result",
                "C:\\Temp\\result.json",
            ]),
            Some("locops-installer.exe"),
        )
        .unwrap();
        assert_eq!(
            ok,
            InstallerMode::ElevatedWorker {
                plan_path: PathBuf::from(r"C:\Temp\plan.json"),
                result_path: PathBuf::from(r"C:\Temp\result.json"),
            }
        );

        assert!(parse_cli_args(
            &vec_s(&["locops-installer.exe", "--elevated-plan", "plan.json"]),
            Some("locops-installer.exe"),
        )
        .is_err());

        assert!(parse_cli_args(
            &vec_s(&["locops-installer.exe", "--elevated-result", "result.json"]),
            Some("locops-installer.exe"),
        )
        .is_err());

        assert!(parse_cli_args(&vec_s(&["setup.exe", "/D="]), Some("setup.exe")).is_err());
    }

    #[test]
    fn uninstaller_intent_precedes_silent_or_passive_flags_unless_update_explicit() {
        let m1 = parse_cli_args(&vec_s(&["uninstall.exe", "/S"]), Some("uninstall.exe")).unwrap();
        assert_eq!(
            m1,
            InstallerMode::InteractiveUninstall {
                install_dir: None,
                cleanup_self: false,
            }
        );

        let m2 = parse_cli_args(
            &vec_s(&["locops-installer.exe", "--uninstall", "/S"]),
            Some("locops-installer.exe"),
        )
        .unwrap();
        assert_eq!(
            m2,
            InstallerMode::InteractiveUninstall {
                install_dir: None,
                cleanup_self: false,
            }
        );
    }

    #[test]
    fn parses_package_source_without_breaking_install_or_update_modes() {
        let install_args = vec_s(&[
            "locops-installer.exe",
            "--package-source",
            "C:\\Users\\Test\\Downloads\\LocOps-0.8.4-windows-x64-setup.exe",
        ]);
        let mode = parse_cli_args(&install_args, Some("locops-installer.exe")).unwrap();
        assert_eq!(mode, InstallerMode::InteractiveInstall);
        assert_eq!(
            extract_package_source_arg(&install_args).unwrap(),
            Some(PathBuf::from(
                r"C:\Users\Test\Downloads\LocOps-0.8.4-windows-x64-setup.exe"
            ))
        );

        let eq_args = vec_s(&[
            "locops-installer.exe",
            "--package-source=D:\\Release\\setup.exe",
            "/S",
        ]);
        assert!(matches!(
            parse_cli_args(&eq_args, Some("locops-installer.exe")).unwrap(),
            InstallerMode::HeadlessUpdate { silent: true, .. }
        ));
        assert_eq!(
            extract_package_source_arg(&eq_args).unwrap(),
            Some(PathBuf::from(r"D:\Release\setup.exe"))
        );

        let missing = vec_s(&["locops-installer.exe", "--package-source"]);
        assert!(extract_package_source_arg(&missing).is_err());
    }

    #[test]
    fn rejects_duplicate_package_source_args() {
        let dup_separate = vec_s(&[
            "locops-installer.exe",
            "--package-source",
            "C:\\one\\setup.exe",
            "--package-source",
            "C:\\two\\setup.exe",
        ]);
        assert!(extract_package_source_arg(&dup_separate).is_err());
        assert!(parse_cli_args(&dup_separate, Some("locops-installer.exe")).is_err());

        let dup_mixed = vec_s(&[
            "locops-installer.exe",
            "--package-source",
            "C:\\one\\setup.exe",
            "--package-source=C:\\two\\setup.exe",
        ]);
        assert!(extract_package_source_arg(&dup_mixed).is_err());
        assert!(parse_cli_args(&dup_mixed, Some("locops-installer.exe")).is_err());
    }

    #[test]
    fn parses_finalize_cleanup_with_optional_wait_pid() {
        let with_pid = parse_cli_args(
            &vec_s(&[
                "locops-cleanup.exe",
                "--finalize-cleanup",
                "--install-dir",
                r"D:\folder\LocOps",
                "--wait-pid",
                "4242",
            ]),
            Some("locops-cleanup.exe"),
        )
        .unwrap();
        assert_eq!(
            with_pid,
            InstallerMode::FinalizeCleanup {
                install_dir: PathBuf::from(r"D:\folder\LocOps"),
                wait_pid: Some(4242),
            }
        );

        let with_eq_pid = parse_cli_args(
            &vec_s(&[
                "locops-cleanup.exe",
                "--finalize-cleanup",
                "--install-dir=D:\\folder\\LocOps",
                "--wait-pid=9876",
            ]),
            Some("locops-cleanup.exe"),
        )
        .unwrap();
        assert_eq!(
            with_eq_pid,
            InstallerMode::FinalizeCleanup {
                install_dir: PathBuf::from(r"D:\folder\LocOps"),
                wait_pid: Some(9876),
            }
        );

        let without_pid = parse_cli_args(
            &vec_s(&[
                "locops-cleanup.exe",
                "--finalize-cleanup",
                "--install-dir",
                r"D:\folder\LocOps",
            ]),
            Some("locops-cleanup.exe"),
        )
        .unwrap();
        assert_eq!(
            without_pid,
            InstallerMode::FinalizeCleanup {
                install_dir: PathBuf::from(r"D:\folder\LocOps"),
                wait_pid: None,
            }
        );

        assert!(parse_cli_args(
            &vec_s(&[
                "locops-cleanup.exe",
                "--finalize-cleanup",
                "--install-dir",
                r"D:\folder\LocOps",
                "--wait-pid",
                "0",
            ]),
            Some("locops-cleanup.exe"),
        )
        .is_err());

        assert!(parse_cli_args(
            &vec_s(&[
                "locops-cleanup.exe",
                "--finalize-cleanup",
                "--install-dir",
                r"D:\folder\LocOps",
                "--wait-pid=abc",
            ]),
            Some("locops-cleanup.exe"),
        )
        .is_err());
    }
}
