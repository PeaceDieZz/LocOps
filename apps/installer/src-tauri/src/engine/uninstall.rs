use std::path::Path;

use crate::elevation::{is_process_elevated, run_elevated_worker};
use crate::error::{InstallerError, InstallerResult};
use crate::system;
use crate::validation::{
    ensure_no_reparse_points, validate_uninstall_directory, ElevatedWorkerPlan, ElevatedWorkerTask,
    InstallerProgressEvent, UninstallPlan,
};

use super::{msg, normalize_cmp, remove_empty_dir_with_retry, remove_file_with_retry};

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

pub(super) fn execute_uninstall_local<F>(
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
