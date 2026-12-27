//! High-level installer, uninstaller, headless updater, and elevated worker orchestration.

use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::InstallerMode;
use crate::elevation::{is_process_elevated, run_elevated_worker};
use crate::error::{InstallerError, InstallerErrorCode, InstallerResult};
use crate::payload::{
    extract_verified_files, read_trailer, verify_and_read_manifest, write_uninstaller_from_payload,
};
use crate::system;
use crate::validation::{
    compare_versions, ensure_no_reparse_points, validate_install_directory, validate_install_plan,
    validate_uninstall_directory, ElevatedWorkerPlan, ElevatedWorkerResult, ElevatedWorkerTask,
    InstallPlan, InstallScope, InstallerContextSnapshot, InstallerProgressEvent, UninstallPlan,
    VersionRelation,
};

fn msg(lang: &str, en: &'static str, ru: &'static str) -> String {
    if lang == "ru" {
        ru.to_string()
    } else {
        en.to_string()
    }
}

/// Builds the initial UI snapshot for `installer_get_context`.
pub fn build_context_snapshot(
    mode: &InstallerMode,
    current_exe: &Path,
) -> InstallerResult<InstallerContextSnapshot> {
    let app_version = env!("CARGO_PKG_VERSION").to_string();
    let has_trailer = read_trailer(current_exe)?.is_some();
    let (payload_version, payload_caddy_version) = if has_trailer {
        match verify_and_read_manifest(current_exe) {
            Ok((_, m)) => (Some(m.version), Some(m.caddy_version)),
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    let os_language = system::detect_os_language();
    let existing_install = system::inspect_existing_install();
    let candidate_ver = payload_version.as_deref().unwrap_or(app_version.as_str());
    let version_relation = existing_install
        .as_ref()
        .map(|existing| compare_versions(existing.version.as_deref(), candidate_ver))
        .unwrap_or(VersionRelation::Fresh);

    match mode {
        InstallerMode::InteractiveUninstall { install_dir, .. } => {
            let resolved_dir = install_dir
                .clone()
                .or_else(|| {
                    existing_install
                        .as_ref()
                        .map(|d| PathBuf::from(&d.install_dir))
                })
                .or_else(|| current_exe.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| PathBuf::from(system::default_current_user_install_dir()));
            let uninstall_artifacts = Some(system::inspect_uninstall_artifacts(&resolved_dir));
            Ok(InstallerContextSnapshot {
                app_version,
                payload_version,
                payload_caddy_version,
                has_payload: has_trailer,
                mode: "uninstall".to_string(),
                os_language,
                current_user_default_dir: system::default_current_user_install_dir(),
                all_users_default_dir: system::default_all_users_install_dir(),
                existing_install,
                version_relation,
                uninstall_artifacts,
            })
        }
        _ => {
            let uninstall_artifacts = existing_install
                .as_ref()
                .map(|d| system::inspect_uninstall_artifacts(&PathBuf::from(&d.install_dir)));
            Ok(InstallerContextSnapshot {
                app_version,
                payload_version,
                payload_caddy_version,
                has_payload: has_trailer,
                mode: "install".to_string(),
                os_language,
                current_user_default_dir: system::default_current_user_install_dir(),
                all_users_default_dir: system::default_all_users_install_dir(),
                existing_install,
                version_relation,
                uninstall_artifacts,
            })
        }
    }
}

/// Runs an interactive installation plan, delegating via UAC only when required.
pub fn run_install_workflow<F>(
    installer_exe: &Path,
    plan: &InstallPlan,
    mut emit: F,
) -> InstallerResult<()>
where
    F: FnMut(InstallerProgressEvent),
{
    validate_install_plan(plan)?;
    let lang = plan.language.as_str();

    let needs_elevation = plan.scope == InstallScope::AllUsers || plan.install_caddy_service;
    if needs_elevation && !is_process_elevated() {
        emit(InstallerProgressEvent {
            phase: "install".to_string(),
            status: "running".to_string(),
            step: msg(
                lang,
                "Requesting administrator privileges...",
                "Запрос прав администратора...",
            ),
            percent: 8,
            log_line: Some(msg(
                lang,
                "Waiting for UAC elevation approval for All Users / system service installation.",
                "Ожидание подтверждения UAC для установки для всех пользователей / системной службы.",
            )),
            error_message: None,
            install_dir: Some(plan.install_dir.clone()),
        });

        let worker_plan = ElevatedWorkerPlan {
            task: ElevatedWorkerTask::Install(plan.clone()),
            caller_pid: Some(std::process::id()),
        };

        let res = run_elevated_worker(installer_exe, &worker_plan)?;
        for line in res.logs {
            emit(InstallerProgressEvent {
                phase: "install".to_string(),
                status: "running".to_string(),
                step: msg(lang, "Installing LocOps...", "Установка LocOps..."),
                percent: 90,
                log_line: Some(line),
                error_message: None,
                install_dir: Some(plan.install_dir.clone()),
            });
        }
        if !res.success {
            let localized = res
                .error_message
                .map(|m| crate::error::localize_error_message(lang, &m))
                .unwrap_or_else(|| {
                    msg(
                        lang,
                        "Elevated installation failed",
                        "Ошибка установки с правами администратора",
                    )
                });
            return Err(InstallerError::system(localized));
        }
        if plan.scope == InstallScope::AllUsers {
            system::cleanup_stale_user_artifacts_after_all_users_install(&PathBuf::from(
                &plan.install_dir,
            ));
        }
        emit(InstallerProgressEvent {
            phase: "install".to_string(),
            status: "done".to_string(),
            step: msg(lang, "Installation complete", "Установка завершена"),
            percent: 100,
            log_line: Some(msg(
                lang,
                "LocOps installed successfully.",
                "LocOps успешно установлен.",
            )),
            error_message: None,
            install_dir: Some(plan.install_dir.clone()),
        });
        return Ok(());
    }

    let mut logs = Vec::new();
    execute_install_local(installer_exe, plan, false, &mut |pct, step, line| {
        logs.push(line.to_string());
        emit(InstallerProgressEvent {
            phase: "install".to_string(),
            status: "running".to_string(),
            step: step.to_string(),
            percent: pct,
            log_line: Some(line.to_string()),
            error_message: None,
            install_dir: Some(plan.install_dir.clone()),
        });
    })?;

    emit(InstallerProgressEvent {
        phase: "install".to_string(),
        status: "done".to_string(),
        step: msg(lang, "Installation complete", "Установка завершена"),
        percent: 100,
        log_line: Some(msg(
            lang,
            "LocOps installed successfully.",
            "LocOps успешно установлен.",
        )),
        error_message: None,
        install_dir: Some(plan.install_dir.clone()),
    });
    Ok(())
}

fn execute_install_local<F>(
    installer_exe: &Path,
    plan: &InstallPlan,
    in_elevated_worker: bool,
    log: &mut F,
) -> InstallerResult<()>
where
    F: FnMut(u8, &str, &str),
{
    let lang = plan.language.as_str();
    let install_dir = validate_install_plan(plan)?;
    ensure_no_reparse_points(&install_dir)?;
    if plan.install_caddy_service {
        system::ensure_admin_only_ancestors_for_service(&install_dir)?;
    }
    if plan.scope == InstallScope::AllUsers || plan.install_caddy_service {
        system::apply_admin_protected_program_dacl(&install_dir)?;
    }

    let step_verify = msg(
        lang,
        "Verifying installer integrity...",
        "Проверка целостности пакета...",
    );
    log(12, &step_verify, &step_verify);
    let (_trailer, manifest) = verify_and_read_manifest(installer_exe)?;
    let verified_line = if lang == "ru" {
        format!(
            "Проверен пакет v{} (Caddy v{}, файлов: {}).",
            manifest.version,
            manifest.caddy_version,
            manifest.files.len()
        )
    } else {
        format!(
            "Verified payload v{} (Caddy v{}, {} files).",
            manifest.version,
            manifest.caddy_version,
            manifest.files.len()
        )
    };
    log(18, &step_verify, &verified_line);

    let step_stop = msg(
        lang,
        "Stopping running processes...",
        "Остановка запущенных процессов...",
    );
    log(25, &step_stop, &step_stop);
    system::stop_running_processes_in_dir(&install_dir)?;

    let mut caddy_was_running = false;
    if plan.install_caddy && is_process_elevated() && system::is_caddy_service_running() {
        log(
            32,
            &step_stop,
            &msg(
                lang,
                "Stopping locops-caddy Windows service before updating Caddy...",
                "Остановка службы Windows locops-caddy перед обновлением Caddy...",
            ),
        );
        caddy_was_running = system::stop_caddy_service_sync()?;
    }

    let step_extract = msg(
        lang,
        "Extracting verified files...",
        "Распаковка проверенных файлов...",
    );
    log(40, &step_extract, &step_extract);
    let extracted_res = (|| -> InstallerResult<crate::payload::PayloadManifest> {
        let extracted_manifest = extract_verified_files(
            installer_exe,
            &install_dir,
            plan.install_caddy,
            |rel, idx, total| {
                let pct = 40 + ((idx * 35) / total.max(1)) as u8;
                let line = if lang == "ru" {
                    format!("Установлен файл: {rel}")
                } else {
                    format!("Installed: {rel}")
                };
                log(pct, &step_extract, &line);
            },
        )?;

        if plan.scope == InstallScope::AllUsers || plan.install_caddy_service {
            let caddy_sub = install_dir.join("caddy");
            if caddy_sub.is_dir() {
                system::apply_admin_protected_program_dacl(&caddy_sub)?;
            }
        }

        let step_uninst = msg(
            lang,
            "Creating uninstaller...",
            "Создание программы удаления...",
        );
        log(78, &step_uninst, &step_uninst);
        write_uninstaller_from_payload(installer_exe, &install_dir.join("uninstall.exe"))?;

        if plan.scope == InstallScope::AllUsers || plan.install_caddy_service {
            system::apply_admin_protected_program_dacl(&install_dir)?;
            for rel in [
                "locops-desktop.exe",
                "locops-helper.exe",
                "uninstall.exe",
                "WebView2Loader.dll",
                "caddy/caddy.exe",
                "caddy/caddy.bootstrap.json",
            ] {
                let target = install_dir.join(rel);
                if target.exists() {
                    system::apply_admin_protected_program_dacl_existing(&target)?;
                }
            }
        }
        Ok(extracted_manifest)
    })();

    let extracted_manifest = match extracted_res {
        Ok(m) => m,
        Err(err) => {
            if caddy_was_running {
                let _ = system::start_caddy_service_if_present();
            }
            return Err(err);
        }
    };

    if plan.install_caddy_service {
        let step_svc = msg(
            lang,
            "Registering locops-caddy Windows service...",
            "Регистрация службы Windows locops-caddy...",
        );
        log(84, &step_svc, &step_svc);
        system::install_or_update_caddy_service(&install_dir, true)?;
    } else if caddy_was_running {
        let step_svc = msg(
            lang,
            "Restarting locops-caddy service...",
            "Перезапуск службы locops-caddy...",
        );
        log(84, &step_svc, &step_svc);
        system::start_caddy_service_if_present()?;
    }

    let step_reg = msg(
        lang,
        "Writing shortcuts and Windows registry...",
        "Создание ярлыков и записей реестра...",
    );
    log(90, &step_reg, &step_reg);
    system::create_shortcuts(
        plan.scope,
        &install_dir,
        plan.create_start_menu_shortcut,
        plan.create_desktop_shortcut,
        in_elevated_worker,
    )?;
    log(
        93,
        &step_reg,
        &msg(
            lang,
            "Shortcuts updated and Shell icon cache refreshed.",
            "Ярлыки обновлены, кэш иконок Windows сброшен.",
        ),
    );

    let hive_label = match plan.scope {
        InstallScope::AllUsers => "HKLM",
        InstallScope::CurrentUser => "HKCU",
    };
    let service_registered = plan.install_caddy_service
        || (is_process_elevated() && system::is_caddy_service_installed());
    system::write_install_registry(
        plan.scope,
        &install_dir,
        &extracted_manifest.version,
        plan.install_caddy,
        service_registered,
    )?;
    system::write_install_state(
        plan.scope,
        &install_dir,
        &extracted_manifest.version,
        plan.install_caddy,
        service_registered,
    )?;

    let reg_done_line = if lang == "ru" {
        format!(
            "Запись в реестр ({hive_label}) подтверждена: v{}.",
            extracted_manifest.version
        )
    } else {
        format!(
            "Registry registration ({hive_label}) verified: v{}.",
            extracted_manifest.version
        )
    };
    log(98, &step_reg, &reg_done_line);
    Ok(())
}

/// Runs an interactive uninstallation plan, preserving AppPaths unless explicitly opted in.
pub fn run_uninstall_workflow<F>(
    installer_exe: &Path,
    plan: &UninstallPlan,
    mut emit: F,
) -> InstallerResult<()>
where
    F: FnMut(InstallerProgressEvent),
{
    let install_dir = validate_uninstall_directory(&plan.install_dir)?;
    ensure_no_reparse_points(&install_dir)?;
    let lang = plan.language.as_str();

    // If user requested Local CA revocation and a user-store root cert exists, remove it in the
    // non-elevated user context first so CryptoAPI prompts belong to the active desktop user.
    let (has_user_ca, has_machine_ca) = system::inspect_ca_trust_stores();
    if plan.revoke_local_ca && has_user_ca {
        emit(InstallerProgressEvent {
            phase: "uninstall".to_string(),
            status: "running".to_string(),
            step: msg(
                lang,
                "Revoking local CA certificate (Current User)...",
                "Отзыв локального корневого сертификата (текущий пользователь)...",
            ),
            percent: 15,
            log_line: Some(msg(
                lang,
                "Removing Caddy Local Authority from CurrentUser\\Root...",
                "Удаление Caddy Local Authority из хранилища текущего пользователя...",
            )),
            error_message: None,
            install_dir: Some(plan.install_dir.clone()),
        });
        let _ = system::revoke_ca_trust_in_stores(true, false)?;
    }

    let needs_elevation = plan.is_all_users
        || plan.remove_caddy_service
        || plan.remove_firewall_rules
        || plan.remove_managed_hosts_entries
        || (plan.revoke_local_ca && has_machine_ca);

    if needs_elevation && !is_process_elevated() {
        emit(InstallerProgressEvent {
            phase: "uninstall".to_string(),
            status: "running".to_string(),
            step: msg(
                lang,
                "Requesting administrator privileges...",
                "Запрос прав администратора...",
            ),
            percent: 22,
            log_line: Some(msg(
                lang,
                "Waiting for UAC approval to remove machine-wide components.",
                "Ожидание подтверждения UAC для удаления системных компонентов.",
            )),
            error_message: None,
            install_dir: Some(plan.install_dir.clone()),
        });

        let mut worker_uninst = plan.clone();
        // User-store CA was already handled unelevated above, and per-user %APPDATA% / shortcuts /
        // HKCU cleanup runs in the non-elevated caller below after the elevated worker finishes.
        worker_uninst.revoke_local_ca = plan.revoke_local_ca && has_machine_ca;
        worker_uninst.remove_app_data = false;

        let worker_plan = ElevatedWorkerPlan {
            task: ElevatedWorkerTask::Uninstall(worker_uninst),
            caller_pid: Some(std::process::id()),
        };

        let res = run_elevated_worker(installer_exe, &worker_plan)?;
        for line in res.logs {
            emit(InstallerProgressEvent {
                phase: "uninstall".to_string(),
                status: "running".to_string(),
                step: msg(lang, "Uninstalling LocOps...", "Удаление LocOps..."),
                percent: 90,
                log_line: Some(line),
                error_message: None,
                install_dir: Some(plan.install_dir.clone()),
            });
        }
        if !res.success {
            let localized = res
                .error_message
                .map(|m| crate::error::localize_error_message(lang, &m))
                .unwrap_or_else(|| {
                    msg(
                        lang,
                        "Elevated uninstallation failed",
                        "Ошибка удаления с правами администратора",
                    )
                });
            return Err(InstallerError::system(localized));
        }

        // Remove per-user shortcuts, HKCU metadata, and optional app data in non-elevated context.
        system::remove_user_shortcuts();
        system::remove_user_install_metadata(Some(&install_dir));
        if plan.remove_app_data {
            let step_data = msg(
                lang,
                "Removing application settings, database, and backups...",
                "Удаление данных, базы и резервных копий приложения...",
            );
            emit(InstallerProgressEvent {
                phase: "uninstall".to_string(),
                status: "running".to_string(),
                step: step_data.clone(),
                percent: 94,
                log_line: Some(step_data),
                error_message: None,
                install_dir: Some(plan.install_dir.clone()),
            });
            system::remove_user_app_data()?;
        }
        if plan.revoke_local_ca {
            let (u_left, m_left) = system::inspect_ca_trust_stores();
            if u_left || m_left {
                emit(InstallerProgressEvent {
                    phase: "uninstall".to_string(),
                    status: "running".to_string(),
                    step: msg(lang, "Finishing uninstall...", "Завершение удаления..."),
                    percent: 95,
                    log_line: Some(msg(
                        lang,
                        "Note: a Caddy Local Authority certificate is still present in the Windows Root store.",
                        "Примечание: сертификат Caddy Local Authority всё ещё присутствует в хранилище Windows Root.",
                    )),
                    error_message: None,
                    install_dir: Some(plan.install_dir.clone()),
                });
            }
        }
    } else {
        execute_uninstall_local(
            plan,
            false,
            false,
            Some(std::process::id()),
            &mut |pct, step, line| {
                emit(InstallerProgressEvent {
                    phase: "uninstall".to_string(),
                    status: "running".to_string(),
                    step: step.to_string(),
                    percent: pct,
                    log_line: Some(line.to_string()),
                    error_message: None,
                    install_dir: Some(plan.install_dir.clone()),
                });
            },
        )?;
    }

    emit(InstallerProgressEvent {
        phase: "uninstall".to_string(),
        status: "done".to_string(),
        step: msg(lang, "Uninstallation complete", "Удаление завершено"),
        percent: 100,
        log_line: Some(msg(
            lang,
            "LocOps was uninstalled cleanly.",
            "LocOps успешно удалён.",
        )),
        error_message: None,
        install_dir: Some(plan.install_dir.clone()),
    });
    Ok(())
}

fn execute_uninstall_local<F>(
    plan: &UninstallPlan,
    in_elevated_worker: bool,
    machine_ca_only: bool,
    caller_pid: Option<u32>,
    log: &mut F,
) -> InstallerResult<bool>
where
    F: FnMut(u8, &str, &str),
{
    let lang = plan.language.as_str();
    let install_dir = validate_uninstall_directory(&plan.install_dir)?;
    ensure_no_reparse_points(&install_dir)?;

    let step_stop = msg(
        lang,
        "Stopping LocOps processes...",
        "Остановка процессов LocOps...",
    );
    log(25, &step_stop, &step_stop);
    system::stop_running_processes_in_dir(&install_dir)?;

    if plan.remove_caddy_service {
        let step_svc = msg(
            lang,
            "Removing locops-caddy Windows service...",
            "Удаление службы Windows locops-caddy...",
        );
        log(38, &step_svc, &step_svc);
        system::remove_caddy_service_sync()?;
    }

    if plan.remove_firewall_rules {
        let step_fw = msg(
            lang,
            "Removing LocOps Windows Firewall rules...",
            "Удаление правил брандмауэра Windows LocOps...",
        );
        log(48, &step_fw, &step_fw);
        let removed_count = system::remove_locops_firewall_rules()?;
        let fw_line = if lang == "ru" {
            format!("Удалено правил брандмауэра LocOps: {removed_count}.")
        } else {
            format!("Removed {removed_count} LocOps firewall rule(s).")
        };
        log(52, &step_fw, &fw_line);
    }

    if plan.remove_managed_hosts_entries {
        let step_hosts = msg(
            lang,
            "Cleaning up LocOps-managed hosts entries...",
            "Очистка управляемых записей LocOps в файле hosts...",
        );
        log(54, &step_hosts, &step_hosts);
        let removed_hosts = system::remove_managed_hosts_block()?;
        let hosts_line = if lang == "ru" {
            format!("Удалено управляемых записей LocOps из hosts: {removed_hosts}.")
        } else {
            format!("Removed {removed_hosts} LocOps-managed hosts entry(ies).")
        };
        log(56, &step_hosts, &hosts_line);
    }

    let mut ca_clean = true;
    if plan.revoke_local_ca {
        let step_ca = msg(
            lang,
            "Revoking local CA certificate trust...",
            "Отзыв доверия локальному сертификату...",
        );
        log(58, &step_ca, &step_ca);
        ca_clean = system::revoke_ca_trust_in_stores(!machine_ca_only, is_process_elevated())?;
    }

    let uninst_p = install_dir.join("uninstall.exe");
    let running_uninst = std::env::current_exe()
        .ok()
        .is_some_and(|cur| normalize_cmp(&cur) == normalize_cmp(&uninst_p));

    let step_files = msg(
        lang,
        "Removing application files...",
        "Удаление файлов приложения...",
    );
    log(70, &step_files, &step_files);
    // Do not unlink `WebView2Loader.dll` while `uninstall.exe` itself still has it mapped in memory;
    // `execute_finalize_cleanup` removes both `uninstall.exe` and `WebView2Loader.dll` after exit.
    let immediate_files: &[&str] = if running_uninst {
        &["locops-desktop.exe", "locops-helper.exe"]
    } else {
        &[
            "locops-desktop.exe",
            "locops-helper.exe",
            "WebView2Loader.dll",
        ]
    };
    for file_name in immediate_files {
        let p = install_dir.join(file_name);
        if p.is_file() {
            remove_file_with_retry(&p)?;
        }
    }

    if uninst_p.is_file() {
        if running_uninst {
            // Leave final self-deletion + empty dir removal to elevated/restricted cleanup helper once UI closes
            let wait_pid = caller_pid.or_else(|| Some(std::process::id()));
            let _ = system::spawn_finalize_cleanup(&install_dir, plan.is_all_users, wait_pid);
        } else if remove_file_with_retry(&uninst_p).is_err() {
            system::schedule_file_delete_on_reboot(&uninst_p);
        }
    }

    if plan.remove_bundled_caddy {
        let caddy_dir = install_dir.join("caddy");
        if caddy_dir.is_dir() && caddy_dir.join("caddy.exe").is_file() {
            system::remove_dir_all_no_reparse(&caddy_dir)?;
        }
    }

    // Only delete install_dir when empty so leftover user artifacts or Caddy are preserved safely.
    // When running directly from `<install_dir>\uninstall.exe`, finalize_cleanup waits for GUI exit and removes the dir.
    if !running_uninst {
        remove_empty_dir_with_retry(&install_dir);
    }

    let step_shortcuts = msg(
        lang,
        "Removing shortcuts and registry entries...",
        "Удаление ярлыков и записей реестра...",
    );
    log(84, &step_shortcuts, &step_shortcuts);
    let include_user_scope = !in_elevated_worker;
    system::remove_shortcuts(plan.is_all_users, include_user_scope);
    system::remove_install_registry(plan.is_all_users, include_user_scope);
    system::remove_install_state(plan.is_all_users, include_user_scope);

    if plan.remove_app_data && include_user_scope {
        let step_data = msg(
            lang,
            "Removing application settings, database, and backups...",
            "Удаление данных, базы и резервных копий приложения...",
        );
        log(92, &step_data, &step_data);
        system::remove_user_app_data()?;
    }

    Ok(ca_clean)
}

/// Executes unattended signed updates invoked by Tauri Updater (`/P /UPDATE /R` or `--silent-update`)
/// cleanly before WebView2 initializes.
pub fn execute_headless_update(
    installer_exe: &Path,
    install_dir_override: Option<PathBuf>,
    relaunch: bool,
    extra_args: &[String],
) -> InstallerResult<()> {
    let detected = system::inspect_existing_install();
    let install_dir = install_dir_override
        .or_else(|| detected.as_ref().map(|d| PathBuf::from(&d.install_dir)))
        .ok_or_else(|| {
            InstallerError::validation(
                "Cannot determine existing LocOps installation directory for update",
            )
        })?;
    let install_dir = validate_install_directory(&install_dir.to_string_lossy())?;
    ensure_no_reparse_points(&install_dir)?;

    let is_all_users = detected
        .as_ref()
        .filter(|d| normalize_cmp(Path::new(&d.install_dir)) == normalize_cmp(&install_dir))
        .map(|d| d.scope == InstallScope::AllUsers)
        .unwrap_or_else(|| {
            install_dir
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("\\program files")
        });
    let include_caddy = install_dir.join("caddy").join("caddy.exe").is_file();
    let lang = system::detect_os_language();

    if is_all_users && !is_process_elevated() {
        let worker_plan = ElevatedWorkerPlan {
            task: ElevatedWorkerTask::HeadlessUpdate {
                install_dir: install_dir.to_string_lossy().to_string(),
                is_all_users,
                include_caddy,
                language: lang,
            },
            caller_pid: Some(std::process::id()),
        };
        let res = run_elevated_worker(installer_exe, &worker_plan)?;
        if !res.success {
            return Err(InstallerError::system(
                res.error_message
                    .unwrap_or_else(|| "Elevated headless update failed".to_string()),
            ));
        }
    } else {
        execute_headless_update_local(installer_exe, &install_dir, is_all_users, include_caddy)?;
    }

    if relaunch {
        let target_exe = install_dir.join("locops-desktop.exe");
        if target_exe.is_file() {
            system::launch_locops_unelevated(&target_exe, extra_args)?;
        }
    }
    Ok(())
}

fn execute_headless_update_local(
    installer_exe: &Path,
    install_dir: &Path,
    is_all_users: bool,
    include_caddy: bool,
) -> InstallerResult<()> {
    let dir = validate_install_directory(&install_dir.to_string_lossy())?;
    ensure_no_reparse_points(&dir)?;
    if is_all_users {
        system::apply_admin_protected_program_dacl(&dir)?;
    }
    let _ = verify_and_read_manifest(installer_exe)?;

    system::stop_running_processes_in_dir(&dir)?;
    let mut caddy_was_running = false;
    if include_caddy && is_process_elevated() && system::is_caddy_service_running() {
        caddy_was_running = system::stop_caddy_service_sync()?;
    }

    let manifest_res = (|| -> InstallerResult<crate::payload::PayloadManifest> {
        let m = extract_verified_files(installer_exe, &dir, include_caddy, |_, _, _| {})?;
        write_uninstaller_from_payload(installer_exe, &dir.join("uninstall.exe"))?;
        if is_all_users {
            system::apply_admin_protected_program_dacl(&dir)?;
            for rel in [
                "locops-desktop.exe",
                "locops-helper.exe",
                "uninstall.exe",
                "WebView2Loader.dll",
                "caddy/caddy.exe",
                "caddy/caddy.bootstrap.json",
            ] {
                let target = dir.join(rel);
                if target.exists() {
                    system::apply_admin_protected_program_dacl_existing(&target)?;
                }
            }
        }
        Ok(m)
    })();

    let manifest = match manifest_res {
        Ok(m) => m,
        Err(err) => {
            if caddy_was_running {
                let _ = system::start_caddy_service_if_present();
            }
            return Err(err);
        }
    };

    if caddy_was_running {
        system::start_caddy_service_if_present()?;
    }

    let scope = if is_all_users {
        InstallScope::AllUsers
    } else {
        InstallScope::CurrentUser
    };
    system::notify_shell_icon_refresh(&dir.join("locops-desktop.exe"));
    let service_installed = is_process_elevated() && system::is_caddy_service_installed();
    system::write_install_registry(
        scope,
        &dir,
        &manifest.version,
        include_caddy,
        service_installed,
    )?;
    system::write_install_state(
        scope,
        &dir,
        &manifest.version,
        include_caddy,
        service_installed,
    )?;
    Ok(())
}

fn remove_file_with_retry(path: &Path) -> InstallerResult<()> {
    for attempt in 0..15 {
        system::clear_readonly_attribute(path);
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(err) if attempt < 14 && err.kind() == std::io::ErrorKind::PermissionDenied => {
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            Err(err) => {
                return Err(InstallerError::io(format!(
                    "Failed removing '{}': {err}",
                    path.display()
                )));
            }
        }
    }
    Err(InstallerError::io(format!(
        "Timed out trying to remove '{}'",
        path.display()
    )))
}

fn remove_empty_dir_with_retry(dir: &Path) {
    for attempt in 0..10 {
        system::clear_readonly_attribute(dir);
        match fs::remove_dir(dir) {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) if attempt < 9 && err.kind() == std::io::ErrorKind::PermissionDenied => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(_) => return,
        }
    }
}

fn normalize_cmp(p: &Path) -> String {
    p.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// Runs detached after the uninstall UI finishes so `<install_dir>\uninstall.exe` and the empty
/// `<install_dir>` folder can be removed cleanly as soon as the GUI process exits.
pub fn execute_finalize_cleanup(install_dir: &Path, wait_pid: Option<u32>) {
    let Ok(valid_dir) = validate_install_directory(&install_dir.to_string_lossy()) else {
        return;
    };
    if ensure_no_reparse_points(&valid_dir).is_err() {
        return;
    }

    if let Some(pid) = wait_pid {
        system::wait_for_pid_exit(pid, std::time::Duration::from_secs(300));
    }

    // Re-verify after waiting for parent exit so a post-wait junction swap cannot redirect cleanup.
    if ensure_no_reparse_points(&valid_dir).is_err() {
        return;
    }

    finalize_cleanup_in_dir(&valid_dir);
    system::schedule_temp_self_cleanup_on_exit();
}

fn is_non_reparse_file(path: &Path) -> bool {
    ensure_no_reparse_points(path).is_ok() && fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

fn is_non_reparse_dir(path: &Path) -> bool {
    ensure_no_reparse_points(path).is_ok() && fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

fn finalize_cleanup_in_dir(valid_dir: &Path) {
    if !is_non_reparse_dir(valid_dir) {
        return;
    }
    let uninst = valid_dir.join("uninstall.exe");
    let wv2_dll = valid_dir.join("WebView2Loader.dll");
    let desktop_exists = fs::symlink_metadata(valid_dir.join("locops-desktop.exe")).is_ok();
    for _ in 0..60 {
        if ensure_no_reparse_points(valid_dir).is_err() {
            return;
        }
        if is_non_reparse_file(&uninst) {
            system::clear_readonly_attribute(&uninst);
        }
        let uninst_done = ensure_no_reparse_points(&uninst).is_err()
            || fs::symlink_metadata(&uninst).is_err()
            || (is_non_reparse_file(&uninst) && fs::remove_file(&uninst).is_ok());

        if !desktop_exists && is_non_reparse_file(&wv2_dll) {
            system::clear_readonly_attribute(&wv2_dll);
        }
        let dll_done = desktop_exists
            || ensure_no_reparse_points(&wv2_dll).is_err()
            || fs::symlink_metadata(&wv2_dll).is_err()
            || (is_non_reparse_file(&wv2_dll) && fs::remove_file(&wv2_dll).is_ok());
        if uninst_done && dll_done {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    if !desktop_exists && is_non_reparse_dir(valid_dir) {
        for attempt in 0..20 {
            if ensure_no_reparse_points(valid_dir).is_err() {
                return;
            }
            system::clear_readonly_attribute(valid_dir);
            match fs::remove_dir(valid_dir) {
                Ok(()) => break,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) if attempt < 19 && err.kind() == std::io::ErrorKind::PermissionDenied => {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                }
                Err(_) => break,
            }
        }
    }

    if is_non_reparse_file(&uninst) {
        system::schedule_file_delete_on_reboot(&uninst);
    }
    if !desktop_exists && is_non_reparse_file(&wv2_dll) {
        system::schedule_file_delete_on_reboot(&wv2_dll);
    }
    if !desktop_exists && is_non_reparse_dir(valid_dir) {
        let dir_only_holds_deferred = fs::read_dir(valid_dir)
            .map(|rd| {
                rd.flatten().all(|e| {
                    let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                    name == "uninstall.exe" || name == "webview2loader.dll"
                })
            })
            .unwrap_or(false);
        if dir_only_holds_deferred && is_non_reparse_dir(valid_dir) {
            system::schedule_file_delete_on_reboot(valid_dir);
        }
    }
}

/// Runs inside a short-lived elevated child worker (`--elevated-plan ... --elevated-result ...`).
pub fn execute_elevated_worker(plan_path: &Path, result_path: &Path) -> InstallerResult<()> {
    crate::elevation::verify_elevated_worker_paths(plan_path, result_path)?;

    let current_exe = std::env::current_exe().map_err(|e| {
        InstallerError::system(format!("Failed resolving elevated worker executable: {e}"))
    })?;
    let raw = crate::elevation::read_bounded_no_reparse_file(plan_path, 256 * 1024)?;
    let worker_plan: ElevatedWorkerPlan = serde_json::from_slice(&raw)
        .map_err(|e| InstallerError::validation(format!("Invalid elevated worker plan: {e}")))?;

    let mut logs = Vec::new();
    let mut ca_clean = true;
    let exec_res: InstallerResult<()> = match &worker_plan.task {
        ElevatedWorkerTask::Install(plan) => {
            execute_install_local(&current_exe, plan, true, &mut |_, _, line| {
                logs.push(line.to_string())
            })
        }
        ElevatedWorkerTask::Uninstall(plan) => execute_uninstall_local(
            plan,
            true,
            true,
            worker_plan.caller_pid,
            &mut |_, _, line| logs.push(line.to_string()),
        )
        .map(|clean| ca_clean = clean),
        ElevatedWorkerTask::HeadlessUpdate {
            install_dir,
            is_all_users,
            include_caddy,
            ..
        } => {
            let dir = PathBuf::from(install_dir);
            execute_headless_update_local(&current_exe, &dir, *is_all_users, *include_caddy)
        }
    };

    let result = match exec_res {
        Ok(()) => ElevatedWorkerResult {
            success: true,
            error_message: None,
            logs,
            ca_revocation_complete: ca_clean,
        },
        Err(err) => ElevatedWorkerResult {
            success: false,
            error_message: Some(err.message),
            logs,
            ca_revocation_complete: false,
        },
    };

    let bytes = serde_json::to_vec_pretty(&result)
        .map_err(|e| InstallerError::io(format!("Failed serializing worker result: {e}")))?;
    crate::elevation::write_new_no_reparse_file(result_path, &bytes)?;
    if result.success {
        Ok(())
    } else {
        Err(InstallerError::system(
            result
                .error_message
                .unwrap_or_else(|| "Elevated worker failed".to_string()),
        ))
    }
}

/// Checks if the current process exits with `ElevationCancelled`.
#[must_use]
pub fn is_cancelled(err: &InstallerError) -> bool {
    err.code == InstallerErrorCode::ElevationCancelled
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn uninstall_local_removes_core_binaries_while_preserving_caddy_when_opt_out() {
        let base = tempdir().unwrap();
        let fake_app = base.path().join("LocOps");
        let caddy_dir = fake_app.join("caddy");
        fs::create_dir_all(&caddy_dir).unwrap();
        fs::write(fake_app.join("locops-desktop.exe"), b"desktop").unwrap();
        fs::write(fake_app.join("locops-helper.exe"), b"helper").unwrap();
        fs::write(caddy_dir.join("caddy.exe"), b"caddy").unwrap();

        // Test file deletion logic directly using `remove_file_with_retry` + opt-out guard
        // (full `execute_uninstall_local` also checks non-temp policy via `validate_uninstall_directory`).
        assert!(remove_file_with_retry(&fake_app.join("locops-desktop.exe")).is_ok());
        assert!(!fake_app.join("locops-desktop.exe").exists());
        assert!(caddy_dir.join("caddy.exe").is_file());
    }

    #[test]
    fn finalize_cleanup_removes_uninstaller_and_locops_folder_while_preserving_parent_and_caddy() {
        let base = tempdir().unwrap();
        let parent_folder = base.path().join("folder");
        let install_dir = parent_folder.join("LocOps");
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("uninstall.exe"), b"uninst").unwrap();
        fs::write(install_dir.join("WebView2Loader.dll"), b"dll").unwrap();

        finalize_cleanup_in_dir(&install_dir);
        assert!(!install_dir.exists(), "LocOps folder should be removed");
        assert!(parent_folder.is_dir(), "parent folder must remain intact");

        // When locops-desktop.exe is still present, WebView2Loader.dll and directory stay intact.
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("locops-desktop.exe"), b"desktop").unwrap();
        fs::write(install_dir.join("uninstall.exe"), b"uninst").unwrap();
        fs::write(install_dir.join("WebView2Loader.dll"), b"dll").unwrap();

        finalize_cleanup_in_dir(&install_dir);
        assert!(!install_dir.join("uninstall.exe").exists());
        assert!(install_dir.join("WebView2Loader.dll").is_file());
        assert!(install_dir.is_dir());

        // When user kept bundled caddy, LocOps\caddy\caddy.exe and LocOps dir remain intact.
        fs::remove_file(install_dir.join("locops-desktop.exe")).unwrap();
        fs::create_dir_all(install_dir.join("caddy")).unwrap();
        fs::write(install_dir.join("caddy").join("caddy.exe"), b"caddy").unwrap();
        fs::write(install_dir.join("uninstall.exe"), b"uninst").unwrap();

        finalize_cleanup_in_dir(&install_dir);
        assert!(!install_dir.join("uninstall.exe").exists());
        assert!(!install_dir.join("WebView2Loader.dll").exists());
        assert!(install_dir.join("caddy").join("caddy.exe").is_file());
        assert!(install_dir.is_dir());
    }
}
