//! Desktop notification delivery subsystem (WinRT toast with Win32 balloon fallback).

#[cfg(not(test))]
use locops_core::domain::app_error::AppError;

#[cfg(not(test))]
#[derive(Debug, Clone)]
pub struct ActiveDesktopNotificationState {
    pub aumid: String,
    #[cfg(target_os = "windows")]
    pub icon_ico_path: Option<std::path::PathBuf>,
}

#[cfg(not(test))]
#[tauri::command]
pub async fn notification_send_desktop(
    app: tauri::AppHandle,
    state: tauri::State<'_, ActiveDesktopNotificationState>,
    title: String,
    body: Option<String>,
) -> Result<String, AppError> {
    let clean_title = title.trim().to_string();
    if clean_title.is_empty() {
        return Err(AppError::validation(
            "Desktop notification title cannot be empty",
        ));
    }
    let clean_body = body.unwrap_or_default().trim().to_string();

    #[cfg(target_os = "windows")]
    {
        let _ = app;
        let aumid = state.aumid.clone();
        let icon_ico = state.icon_ico_path.clone();
        tauri::async_runtime::spawn_blocking(move || {
            use tauri_winrt_notification::{Sound, Toast};

            let mut toast = Toast::new(&aumid)
                .title(&clean_title)
                .sound(Some(Sound::Default));
            if !clean_body.is_empty() {
                toast = toast.text1(&clean_body);
            }

            match toast.show() {
                Ok(()) => Ok("winrt".to_string()),
                Err(winrt_err) => {
                    tracing::warn!(
                        aumid = %aumid,
                        error = %winrt_err,
                        "WinRT toast notification failed; falling back to Win32 balloon"
                    );
                    locops_platform::windows::notifications::send_windows_balloon_fallback(
                        &clean_title,
                        &clean_body,
                        icon_ico.as_deref(),
                    )
                    .map(|()| "balloon".to_string())
                    .map_err(|balloon_err| {
                        AppError::platform(format!(
                            "Windows notification failed (WinRT: {winrt_err}; Balloon: {balloon_err})"
                        ))
                    })
                }
            }
        })
        .await
        .map_err(|e| AppError::internal(format!("notification task join error: {e}")))?
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = state;
        use tauri_plugin_notification::NotificationExt;
        let mut builder = app.notification().builder().title(&clean_title);
        if !clean_body.is_empty() {
            builder = builder.body(&clean_body);
        }
        builder
            .show()
            .map(|()| "plugin".to_string())
            .map_err(|e| AppError::platform(format!("Desktop notification failed: {e}")))
    }
}
