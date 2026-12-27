use std::path::{Path, PathBuf};

use crate::elevation::{is_process_elevated, run_elevated_worker};
use crate::error::{InstallerError, InstallerResult};
use crate::payload::{
    extract_verified_files, verify_and_read_manifest, write_uninstaller_from_payload,
};
use crate::system;
use crate::validation::{
    ensure_no_reparse_points, validate_install_plan, ElevatedWorkerPlan, ElevatedWorkerTask,
    InstallPlan, InstallScope, InstallerProgressEvent,
};

use super::msg;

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

pub(super) fn execute_install_local<F>(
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
