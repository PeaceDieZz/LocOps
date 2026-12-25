//! Tauri application runtime and narrow typed IPC commands for LocOps Installer / Uninstaller.

pub mod cli;
pub mod elevation;
pub mod engine;
pub mod error;
pub mod payload;
pub mod system;
pub mod validation;
pub mod webview2;
#[cfg(windows)]
pub(crate) mod win_dyn;

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

static APP_DATA_PURGED: AtomicBool = AtomicBool::new(false);

fn installer_diag_log_path() -> Option<PathBuf> {
    let local = std::env::var_os("LOCALAPPDATA")?;
    Some(
        PathBuf::from(local)
            .join(crate::system::APP_BUNDLE_ID)
            .join("logs")
            .join("installer.log"),
    )
}

/// Resets the app-data purged guard when a new install begins.
pub fn reset_app_data_purged_flag() {
    APP_DATA_PURGED.store(false, Ordering::Relaxed);
}

/// Marks app-data as purged during uninstall so no log file is recreated afterward.
pub fn mark_app_data_purged() {
    APP_DATA_PURGED.store(true, Ordering::Relaxed);
}

/// Appends a single diagnostic line to `%LOCALAPPDATA%\com.locops.desktop\logs\installer.log`.
pub fn append_installer_log(event: &str) {
    if APP_DATA_PURGED.load(Ordering::Relaxed) {
        return;
    }
    let Some(path) = installer_diag_log_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 1024 * 1024 {
            let _ = std::fs::remove_file(&path);
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let pid = std::process::id();
        let _ = writeln!(file, "[pid={pid}] {event}");
    }
}

#[cfg(feature = "gui")]
mod gui_runtime {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use crate::cli::InstallerMode;

    fn append_diag_log(event: &str) {
        crate::append_installer_log(event);
    }

    pub struct InstallerAppState {
        pub mode: InstallerMode,
        pub exe_path: PathBuf,
        pub busy: Mutex<bool>,
        pub installed_dir: Mutex<Option<PathBuf>>,
        pub uninstall_dir: Mutex<Option<PathBuf>>,
    }

    fn resolve_authoritative_uninstall_dir(
        mode: &InstallerMode,
        exe_path: &std::path::Path,
    ) -> Option<PathBuf> {
        if let InstallerMode::InteractiveUninstall {
            install_dir: Some(dir),
            ..
        } = mode
        {
            return Some(dir.clone());
        }
        let snap = crate::engine::build_context_snapshot(mode, exe_path).ok()?;
        snap.uninstall_artifacts
            .map(|a| PathBuf::from(a.install_dir))
            .or_else(|| snap.existing_install.map(|e| PathBuf::from(e.install_dir)))
    }

    fn normalize_dir_for_pin(path: &std::path::Path) -> String {
        path.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }

    mod commands {
        use std::path::PathBuf;

        use tauri::{AppHandle, Emitter, Manager, State};

        use super::{append_diag_log, InstallerAppState};
        use crate::engine;
        use crate::system;
        use crate::validation::{
            InstallPlan, InstallerContextSnapshot, InstallerProgressEvent, UninstallPlan,
        };

        const PROGRESS_EVENT: &str = "installer://progress";

        fn bring_main_window_to_front(app: &AppHandle) {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
        }

        #[tauri::command]
        pub fn installer_get_context(
            state: State<'_, InstallerAppState>,
        ) -> Result<InstallerContextSnapshot, String> {
            let snap = engine::build_context_snapshot(&state.mode, &state.exe_path)
                .map_err(|e| e.message)?;
            let authoritative = snap
                .uninstall_artifacts
                .as_ref()
                .map(|a| PathBuf::from(&a.install_dir))
                .or_else(|| {
                    snap.existing_install
                        .as_ref()
                        .map(|e| PathBuf::from(&e.install_dir))
                });
            if let Some(dir) = authoritative {
                if let Ok(mut guard) = state.uninstall_dir.lock() {
                    *guard = Some(dir);
                }
            }
            Ok(snap)
        }

        #[tauri::command]
        pub fn installer_pick_directory(
            initial_dir: Option<String>,
        ) -> Result<Option<String>, String> {
            let mut dialog = rfd::FileDialog::new();
            if let Some(dir) = initial_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let mut probe = Some(PathBuf::from(dir));
                while let Some(candidate) = probe {
                    if candidate.is_dir() {
                        dialog = dialog.set_directory(candidate);
                        break;
                    }
                    probe = candidate.parent().map(PathBuf::from);
                }
            }
            Ok(dialog
                .pick_folder()
                .map(|p| p.to_string_lossy().to_string()))
        }

        #[tauri::command]
        pub fn installer_validate_path(
            path: String,
            language: Option<String>,
        ) -> Result<String, String> {
            let lang = language.as_deref().unwrap_or("en");
            let validated = crate::validation::validate_install_directory(&path)
                .map_err(|e| crate::error::localize_error_message(lang, &e.message))?;
            crate::validation::ensure_no_reparse_points(&validated)
                .map_err(|e| crate::error::localize_error_message(lang, &e.message))?;
            Ok(validated.to_string_lossy().to_string())
        }

        #[tauri::command]
        pub fn installer_run_install(
            app: AppHandle,
            state: State<'_, InstallerAppState>,
            plan: InstallPlan,
        ) -> Result<(), String> {
            let lang = plan.language.clone();
            {
                let mut busy = state
                    .busy
                    .lock()
                    .map_err(|_| "State lock poisoned".to_string())?;
                if *busy {
                    return Err(crate::error::localize_error_message(
                        &lang,
                        "Another operation is already running",
                    ));
                }
                *busy = true;
            }

            let exe_path = state.exe_path.clone();
            let app_clone = app.clone();
            let plan_dir_for_state = plan.install_dir.clone();
            crate::reset_app_data_purged_flag();
            append_diag_log(&format!(
                "install:start scope={:?} dir='{}' caddy={} service={}",
                plan.scope, plan.install_dir, plan.install_caddy, plan.install_caddy_service
            ));
            std::thread::spawn(move || {
                let mut done_event: Option<InstallerProgressEvent> = None;
                let res = engine::run_install_workflow(&exe_path, &plan, |ev| {
                    if ev.status == "done" {
                        done_event = Some(ev);
                    } else {
                        let _ = app_clone.emit(PROGRESS_EVENT, ev);
                    }
                });
                if let Some(st) = app_clone.try_state::<InstallerAppState>() {
                    if res.is_ok() {
                        if let Ok(mut guard) = st.installed_dir.lock() {
                            *guard = Some(PathBuf::from(&plan_dir_for_state));
                        }
                    }
                    if let Ok(mut busy) = st.busy.lock() {
                        *busy = false;
                    }
                }
                match res {
                    Ok(()) => {
                        append_diag_log(&format!("install:ok dir='{plan_dir_for_state}'"));
                        bring_main_window_to_front(&app_clone);
                        let final_ev = done_event.unwrap_or(InstallerProgressEvent {
                            phase: "install".to_string(),
                            status: "done".to_string(),
                            step: if lang == "ru" {
                                "Установка завершена".to_string()
                            } else {
                                "Installation complete".to_string()
                            },
                            percent: 100,
                            log_line: None,
                            error_message: None,
                            install_dir: Some(plan_dir_for_state),
                        });
                        let _ = app_clone.emit(PROGRESS_EVENT, final_ev);
                    }
                    Err(err) => {
                        append_diag_log(&format!("install:err msg='{}'", err.message));
                        bring_main_window_to_front(&app_clone);
                        let status = if engine::is_cancelled(&err) {
                            "cancelled"
                        } else {
                            "error"
                        };
                        let localized = crate::error::localize_error_message(&lang, &err.message);
                        let _ = app_clone.emit(
                            PROGRESS_EVENT,
                            InstallerProgressEvent {
                                phase: "install".to_string(),
                                status: status.to_string(),
                                step: localized.clone(),
                                percent: 0,
                                log_line: Some(localized.clone()),
                                error_message: Some(localized),
                                install_dir: Some(plan.install_dir.clone()),
                            },
                        );
                    }
                }
            });

            Ok(())
        }

        #[tauri::command]
        pub fn installer_run_uninstall(
            app: AppHandle,
            state: State<'_, InstallerAppState>,
            plan: UninstallPlan,
        ) -> Result<(), String> {
            let lang = plan.language.clone();
            let req_dir = crate::validation::validate_uninstall_directory(&plan.install_dir)
                .map_err(|e| crate::error::localize_error_message(&lang, &e.message))?;
            crate::validation::ensure_no_reparse_points(&req_dir)
                .map_err(|e| crate::error::localize_error_message(&lang, &e.message))?;

            let pinned = {
                let mut guard = state
                    .uninstall_dir
                    .lock()
                    .map_err(|_| "State lock poisoned".to_string())?;
                if guard.is_none() {
                    *guard =
                        super::resolve_authoritative_uninstall_dir(&state.mode, &state.exe_path);
                }
                guard.clone().ok_or_else(|| {
                    crate::error::localize_error_message(
                        &lang,
                        "No verified installation directory is pinned",
                    )
                })?
            };
            if super::normalize_dir_for_pin(&req_dir) != super::normalize_dir_for_pin(&pinned) {
                return Err(crate::error::localize_error_message(
                    &lang,
                    "Uninstall directory does not match verified installation target",
                ));
            }

            {
                let mut busy = state
                    .busy
                    .lock()
                    .map_err(|_| "State lock poisoned".to_string())?;
                if *busy {
                    return Err(crate::error::localize_error_message(
                        &lang,
                        "Another operation is already running",
                    ));
                }
                *busy = true;
            }

            let exe_path = state.exe_path.clone();
            let app_clone = app.clone();
            let purged_data = plan.remove_app_data;
            append_diag_log(&format!("uninstall:start dir='{}'", plan.install_dir));
            std::thread::spawn(move || {
                let mut done_event: Option<InstallerProgressEvent> = None;
                let res = engine::run_uninstall_workflow(&exe_path, &plan, |ev| {
                    if ev.status == "done" {
                        done_event = Some(ev);
                    } else {
                        let _ = app_clone.emit(PROGRESS_EVENT, ev);
                    }
                });
                if let Some(st) = app_clone.try_state::<InstallerAppState>() {
                    if let Ok(mut busy) = st.busy.lock() {
                        *busy = false;
                    }
                }
                match res {
                    Ok(()) => {
                        if purged_data {
                            crate::mark_app_data_purged();
                        } else {
                            append_diag_log("uninstall:ok");
                        }
                        bring_main_window_to_front(&app_clone);
                        if let Some(final_ev) = done_event {
                            let _ = app_clone.emit(PROGRESS_EVENT, final_ev);
                        }
                    }
                    Err(err) => {
                        append_diag_log(&format!("uninstall:err msg='{}'", err.message));
                        bring_main_window_to_front(&app_clone);
                        let status = if engine::is_cancelled(&err) {
                            "cancelled"
                        } else {
                            "error"
                        };
                        let localized = crate::error::localize_error_message(&lang, &err.message);
                        let _ = app_clone.emit(
                            PROGRESS_EVENT,
                            InstallerProgressEvent {
                                phase: "uninstall".to_string(),
                                status: status.to_string(),
                                step: localized.clone(),
                                percent: 0,
                                log_line: Some(localized.clone()),
                                error_message: Some(localized),
                                install_dir: Some(plan.install_dir.clone()),
                            },
                        );
                    }
                }
            });

            Ok(())
        }

        #[tauri::command]
        pub fn installer_launch_app(
            app: AppHandle,
            state: State<'_, InstallerAppState>,
            install_dir: String,
            language: Option<String>,
        ) -> Result<(), String> {
            let lang = language.as_deref().unwrap_or("en");
            let dir = crate::validation::validate_install_directory(&install_dir)
                .map_err(|e| crate::error::localize_error_message(lang, &e.message))?;
            crate::validation::ensure_no_reparse_points(&dir)
                .map_err(|e| crate::error::localize_error_message(lang, &e.message))?;

            let pinned = state
                .installed_dir
                .lock()
                .map_err(|_| "State lock poisoned".to_string())?
                .clone()
                .ok_or_else(|| {
                    crate::error::localize_error_message(
                        lang,
                        "No completed installation directory is pinned",
                    )
                })?;
            let norm_req = dir
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            let norm_pinned = pinned
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if norm_req != norm_pinned {
                return Err(crate::error::localize_error_message(
                    lang,
                    "Launch directory does not match verified installation target",
                ));
            }

            let exe = dir.join("locops-desktop.exe");
            crate::validation::ensure_no_reparse_points(&exe)
                .map_err(|e| crate::error::localize_error_message(lang, &e.message))?;
            if !exe.is_file() {
                return Err(crate::error::localize_error_message(
                    lang,
                    &format!("Application binary not found at '{}'", exe.display()),
                ));
            }
            {
                let mut busy = state
                    .busy
                    .lock()
                    .map_err(|_| "State lock poisoned".to_string())?;
                if *busy {
                    return Ok(());
                }
                *busy = true;
            }

            append_diag_log(&format!("launch_app dir='{}'", dir.display()));
            let launched_pid = match system::launch_locops_unelevated_with_pid(&exe, &[]) {
                Ok(pid) => pid,
                Err(err) => {
                    if let Ok(mut busy) = state.busy.lock() {
                        *busy = false;
                    }
                    return Err(crate::error::localize_error_message(lang, &err.message));
                }
            };
            let app_clone = app.clone();
            std::thread::spawn(move || {
                if let Some(pid) = launched_pid {
                    system::wait_and_activate_process_window(
                        pid,
                        std::time::Duration::from_millis(4000),
                    );
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(350));
                }
                app_clone.exit(0);
            });
            Ok(())
        }

        #[tauri::command]
        pub fn installer_show_window(app: AppHandle) -> Result<(), String> {
            if let Some(win) = app.get_webview_window("main") {
                win.show().map_err(|e| e.to_string())?;
                let _ = win.set_focus();
            }
            Ok(())
        }

        #[tauri::command]
        pub fn installer_minimize(app: AppHandle) -> Result<(), String> {
            if let Some(win) = app.get_webview_window("main") {
                win.minimize().map_err(|e| e.to_string())?;
            }
            Ok(())
        }

        #[tauri::command]
        pub fn installer_close(app: AppHandle) -> Result<(), String> {
            append_diag_log("cmd:installer_close");
            app.exit(0);
            Ok(())
        }
    }

    pub fn run_gui(mode: InstallerMode, exe_path: PathBuf) {
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            append_diag_log(&format!("panic: {info}"));
            prev_hook(info);
        }));
        append_diag_log(&format!("run_gui:start mode={mode:?}"));

        // Isolate WebView2 browser profile inside temp so uninstaller/setup never leaves folders
        // locked inside the target installation directory.
        let temp_wv2_dir = tempfile::Builder::new()
            .prefix("locops-installer-wv2-")
            .tempdir()
            .ok();
        let data_dir = temp_wv2_dir
            .as_ref()
            .map(|d| d.path().to_path_buf())
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("locops-installer-wv2-{}", uuid::Uuid::new_v4()))
            });

        let initial_uninstall_dir = resolve_authoritative_uninstall_dir(&mode, &exe_path);
        let res = tauri::Builder::default()
            .manage(InstallerAppState {
                mode,
                exe_path,
                busy: Mutex::new(false),
                installed_dir: Mutex::new(None),
                uninstall_dir: Mutex::new(initial_uninstall_dir),
            })
            .on_window_event(|win, event| {
                use tauri::Manager;
                match event {
                    tauri::WindowEvent::CloseRequested { api, .. } => {
                        let is_busy = win
                            .app_handle()
                            .try_state::<InstallerAppState>()
                            .and_then(|st| st.busy.lock().ok().map(|b| *b))
                            .unwrap_or(false);
                        append_diag_log(&format!("window:close_requested busy={is_busy}"));
                        if is_busy {
                            api.prevent_close();
                        }
                    }
                    tauri::WindowEvent::Destroyed => {
                        append_diag_log("window:destroyed");
                    }
                    _ => {}
                }
            })
            .setup(move |app| {
                let initial_lang = crate::system::detect_os_language();
                let url = format!("index.html?lang={initial_lang}");
                let win_builder = tauri::WebviewWindowBuilder::new(
                    app,
                    "main",
                    tauri::WebviewUrl::App(url.into()),
                )
                .title("LocOps Setup")
                .inner_size(720.0, 580.0)
                .resizable(false)
                .maximizable(false)
                .decorations(false)
                .transparent(true)
                .shadow(false)
                .visible(false)
                .center()
                .data_directory(data_dir);

                let _ = win_builder.build()?;
                Ok(())
            })
            .invoke_handler(tauri::generate_handler![
                commands::installer_get_context,
                commands::installer_show_window,
                commands::installer_pick_directory,
                commands::installer_validate_path,
                commands::installer_run_install,
                commands::installer_run_uninstall,
                commands::installer_launch_app,
                commands::installer_minimize,
                commands::installer_close,
            ])
            .run(tauri::generate_context!());

        if let Err(err) = res {
            eprintln!("Failed launching LocOps Installer UI: {err}");
        }
    }
}

#[cfg(feature = "gui")]
pub use gui_runtime::{run_gui, InstallerAppState};
