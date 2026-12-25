//! System tray integration for LocOps desktop.
//!
//! On Windows, left-clicking toggles the `main` window and right-clicking opens a
//! dedicated frameless, LocOps-themed WebView popup (`tray-menu`) positioned
//! cleanly against the OS taskbar work area. On other platforms (such as Linux),
//! a native context menu fallback is registered.

use locops_core::domain::app_error::AppError;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use tauri::{
    menu::MenuItem,
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder},
    AppHandle, Emitter, Manager, Runtime,
};

#[cfg(not(target_os = "windows"))]
use tauri::tray::TrayIconEvent;

#[cfg(target_os = "windows")]
use tauri::{
    tray::TrayIconEvent::Click, LogicalSize, PhysicalPosition, PhysicalSize, Position, Rect, Size,
    WebviewUrl, WebviewWindow, WebviewWindowBuilder,
};

#[cfg(not(target_os = "windows"))]
use tauri::menu::{Menu, PredefinedMenuItem};

/// Window label for the custom themed tray popup window on Windows.
pub const TRAY_MENU_WINDOW_LABEL: &str = "tray-menu";

#[cfg(target_os = "windows")]
const TRAY_MENU_LOGICAL_WIDTH: f64 = 292.0;
#[cfg(target_os = "windows")]
const TRAY_MENU_DEFAULT_HEIGHT: f64 = 336.0;
#[cfg(target_os = "windows")]
const TRAY_MENU_MIN_HEIGHT: f64 = 180.0;
#[cfg(target_os = "windows")]
const TRAY_MENU_MAX_HEIGHT: f64 = 520.0;
const TRAY_POPUP_MARGIN_PX: i32 = 8;

const ALLOWED_NAV_VIEWS: &[&str] = &[
    "projects", "routes", "gateway", "ports", "docker", "settings",
];

/// Cached physical monitor + tray icon geometry for re-anchoring after dynamic resize.
#[derive(Debug, Clone, Copy)]
pub struct TrayAnchor {
    pub tx: i32,
    pub ty: i32,
    pub tw: u32,
    pub th: u32,
    pub scale: f64,
    pub work_x: i32,
    pub work_y: i32,
    pub work_w: u32,
    pub work_h: u32,
}

/// Managed state for tray-related configuration and popup positioning.
#[derive(Debug)]
pub struct TrayState {
    pub minimize_to_tray: AtomicBool,
    pub last_anchor: Mutex<Option<TrayAnchor>>,
    pub logical_height: Mutex<f64>,
}

impl Default for TrayState {
    fn default() -> Self {
        Self {
            minimize_to_tray: AtomicBool::new(true),
            last_anchor: Mutex::new(None),
            logical_height: Mutex::new(336.0),
        }
    }
}

/// Managed handles to dynamic tray menu items (native fallback).
pub struct TrayMenuState<R: Runtime> {
    pub status_item: Mutex<Option<MenuItem<R>>>,
}

impl<R: Runtime> Default for TrayMenuState<R> {
    fn default() -> Self {
        Self {
            status_item: Mutex::new(None),
        }
    }
}

/// Snapshot emitted to `tray-menu` whenever the popup is opened.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayOpenedPayload {
    pub main_visible: bool,
    pub minimize_to_tray: bool,
}

/// Computes bounded physical `(x, y)` coordinates for the tray popup window
/// inside `work_area` so it never clips off-screen or overlaps the tray icon.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_tray_popup_position(
    tray_x: i32,
    tray_y: i32,
    tray_w: u32,
    tray_h: u32,
    popup_w: u32,
    popup_h: u32,
    work_x: i32,
    work_y: i32,
    work_w: u32,
    work_h: u32,
) -> (i32, i32) {
    let margin = TRAY_POPUP_MARGIN_PX;
    let pw = popup_w as i32;
    let ph = popup_h as i32;
    let tw = tray_w as i32;
    let th = tray_h as i32;
    let ww = work_w as i32;
    let wh = work_h as i32;

    let min_x = work_x + margin;
    let max_x = (work_x + ww - pw - margin).max(min_x);
    let desired_x = tray_x + (tw / 2) - (pw / 2);
    let x = desired_x.clamp(min_x, max_x);

    let min_y = work_y + margin;
    let max_y = (work_y + wh - ph - margin).max(min_y);

    // Prefer above the tray icon if placing below would push outside the work area
    // (standard bottom-edge Windows taskbar) or if the icon sits below work_area bottom.
    let space_below_fits = tray_y + th + margin + ph <= work_y + wh;
    let desired_y = if !space_below_fits || tray_y >= work_y + (wh / 2) {
        tray_y - margin - ph
    } else {
        tray_y + th + margin
    };
    let y = desired_y.clamp(min_y, max_y);

    (x, y)
}

fn is_main_window_visible<R: Runtime>(app: &AppHandle<R>) -> bool {
    let Some(window) = app.get_webview_window("main") else {
        return false;
    };
    let visible = window.is_visible().unwrap_or(false);
    let minimized = window.is_minimized().unwrap_or(false);
    visible && !minimized
}

pub fn show_main_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn toggle_main_window<R: Runtime>(app: &AppHandle<R>) -> bool {
    let Some(window) = app.get_webview_window("main") else {
        return false;
    };

    let currently_shown = is_main_window_visible(app);
    if currently_shown {
        let _ = window.hide();
        false
    } else {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        true
    }
}

pub fn hide_tray_menu_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(popup) = app.get_webview_window(TRAY_MENU_WINDOW_LABEL) {
        let _ = popup.hide();
    }
}

pub fn destroy_tray_menu_window<R: Runtime>(app: &AppHandle<R>) {
    if let Some(popup) = app.get_webview_window(TRAY_MENU_WINDOW_LABEL) {
        let _ = popup.destroy();
    }
}

#[cfg(target_os = "windows")]
fn ensure_tray_menu_window<R: Runtime>(app: &AppHandle<R>) -> Result<WebviewWindow<R>, AppError> {
    if let Some(existing) = app.get_webview_window(TRAY_MENU_WINDOW_LABEL) {
        return Ok(existing);
    }

    let initial_height = app
        .try_state::<TrayState>()
        .and_then(|s| s.logical_height.lock().ok().map(|g| *g))
        .unwrap_or(TRAY_MENU_DEFAULT_HEIGHT);

    let window = WebviewWindowBuilder::new(
        app,
        TRAY_MENU_WINDOW_LABEL,
        WebviewUrl::App("index.html?view=tray".into()),
    )
    .title("LocOps Tray")
    .inner_size(TRAY_MENU_LOGICAL_WIDTH, initial_height)
    .resizable(false)
    .maximizable(false)
    .minimizable(false)
    .decorations(false)
    .transparent(true)
    .shadow(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .visible(false)
    .focused(false)
    .build()
    .map_err(|e| AppError::internal(format!("Failed to build tray popup window: {e}")))?;

    Ok(window)
}

#[cfg(target_os = "windows")]
fn apply_anchored_popup_bounds<R: Runtime>(
    popup: &WebviewWindow<R>,
    anchor: TrayAnchor,
    logical_height: f64,
) {
    let popup_phys =
        LogicalSize::new(TRAY_MENU_LOGICAL_WIDTH, logical_height).to_physical::<u32>(anchor.scale);
    let (px, py) = compute_tray_popup_position(
        anchor.tx,
        anchor.ty,
        anchor.tw,
        anchor.th,
        popup_phys.width,
        popup_phys.height,
        anchor.work_x,
        anchor.work_y,
        anchor.work_w,
        anchor.work_h,
    );
    let _ = popup.set_position(Position::Physical(PhysicalPosition::new(px, py)));
}

#[cfg(target_os = "windows")]
fn show_or_toggle_tray_popup<R: Runtime>(
    app: &AppHandle<R>,
    click_pos: PhysicalPosition<f64>,
    icon_rect: Rect,
) {
    let popup = match ensure_tray_menu_window(app) {
        Ok(win) => win,
        Err(err) => {
            tracing::warn!(error = %err.message, "Failed to open tray popup window");
            return;
        }
    };

    if popup.is_visible().unwrap_or(false) {
        let _ = popup.hide();
        return;
    }

    let cx = click_pos.x.round() as i32;
    let cy = click_pos.y.round() as i32;

    let monitor = popup
        .available_monitors()
        .ok()
        .and_then(|monitors| {
            monitors.into_iter().find(|m| {
                let pos = m.position();
                let size = m.size();
                cx >= pos.x
                    && cx < pos.x + size.width as i32
                    && cy >= pos.y
                    && cy < pos.y + size.height as i32
            })
        })
        .or_else(|| popup.current_monitor().ok().flatten())
        .or_else(|| popup.primary_monitor().ok().flatten());

    let logical_height = app
        .try_state::<TrayState>()
        .and_then(|s| s.logical_height.lock().ok().map(|g| *g))
        .unwrap_or(TRAY_MENU_DEFAULT_HEIGHT);

    if let Some(mon) = monitor {
        let scale = mon.scale_factor();
        let wa = mon.work_area();
        let tray_pos: PhysicalPosition<i32> = icon_rect.position.to_physical(scale);
        let tray_size: PhysicalSize<u32> = icon_rect.size.to_physical(scale);
        let (tx, ty, tw, th) = if tray_size.width > 0 && tray_size.height > 0 {
            (tray_pos.x, tray_pos.y, tray_size.width, tray_size.height)
        } else {
            (cx, cy, 0, 0)
        };
        let anchor = TrayAnchor {
            tx,
            ty,
            tw,
            th,
            scale,
            work_x: wa.position.x,
            work_y: wa.position.y,
            work_w: wa.size.width,
            work_h: wa.size.height,
        };
        if let Some(state) = app.try_state::<TrayState>() {
            if let Ok(mut guard) = state.last_anchor.lock() {
                *guard = Some(anchor);
            }
        }
        apply_anchored_popup_bounds(&popup, anchor, logical_height);
    }

    let minimize_to_tray = app
        .try_state::<TrayState>()
        .is_none_or(|s| s.minimize_to_tray.load(Ordering::Relaxed));
    let payload = TrayOpenedPayload {
        main_visible: is_main_window_visible(app),
        minimize_to_tray,
    };

    let _ = popup.show();
    let _ = popup.set_focus();
    let _ = app.emit_to(TRAY_MENU_WINDOW_LABEL, "tray-menu://opened", payload);
}

/// Builds and registers the system tray icon (custom popup on Windows, native menu fallback elsewhere).
pub fn build_tray<R: Runtime>(app: &tauri::App<R>) -> Result<TrayIcon<R>, tauri::Error> {
    let icon = app
        .default_window_icon()
        .cloned()
        .ok_or_else(|| tauri::Error::AssetNotFound("default window icon".into()))?;

    #[cfg(target_os = "windows")]
    {
        app.manage(TrayMenuState::<R>::default());

        let tray = TrayIconBuilder::with_id("locops-tray")
            .tooltip("LocOps - Local Cloud Operations")
            .icon(icon)
            .show_menu_on_left_click(false)
            .on_tray_icon_event(|tray, event| {
                let app = tray.app_handle();
                if let Click {
                    button,
                    button_state: MouseButtonState::Up,
                    position,
                    rect,
                    ..
                } = event
                {
                    match button {
                        MouseButton::Left => {
                            hide_tray_menu_window(app);
                            let _ = toggle_main_window(app);
                        }
                        MouseButton::Right => {
                            show_or_toggle_tray_popup(app, position, rect);
                        }
                        _ => {}
                    }
                }
            })
            .build(app)?;

        // Pre-warm hidden tray popup shortly after startup so WebView fonts, locale, and theme
        // settle before the first right-click instead of causing a visible first-open text jump.
        let warm_handle = app.handle().clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            let handle_for_main = warm_handle.clone();
            let _ = warm_handle.run_on_main_thread(move || {
                let _ = ensure_tray_menu_window(&handle_for_main);
            });
        });

        Ok(tray)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let handle = app.handle();
        let toggle_item =
            MenuItem::with_id(handle, "toggle", "LocOps — Show / Hide", true, None::<&str>)?;
        let status_item = MenuItem::with_id(
            handle,
            "gateway_status",
            "Gateway Caddy: Idle",
            false,
            None::<&str>,
        )?;
        let sep = PredefinedMenuItem::separator(handle)?;
        let quit_item = MenuItem::with_id(handle, "quit", "Quit", true, None::<&str>)?;
        let menu = Menu::with_items(handle, &[&toggle_item, &status_item, &sep, &quit_item])?;

        app.manage(TrayMenuState {
            status_item: Mutex::new(Some(status_item)),
        });

        let tray = TrayIconBuilder::with_id("locops-tray")
            .tooltip("LocOps - Local Cloud Operations")
            .icon(icon)
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_menu_event(|app, event| match event.id.as_ref() {
                "toggle" => {
                    let _ = toggle_main_window(app);
                }
                "quit" => {
                    app.exit(0);
                }
                _ => {}
            })
            .on_tray_icon_event(|tray, event| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    let _ = toggle_main_window(tray.app_handle());
                }
            })
            .build(app)?;

        // Pre-warm hidden tray popup shortly after startup so WebView fonts, locale, and theme
        // settle before the first right-click instead of causing a visible first-open text jump.
        let warm_handle = app.handle().clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            let handle_for_main = warm_handle.clone();
            let _ = warm_handle.run_on_main_thread(move || {
                let _ = ensure_tray_menu_window(&handle_for_main);
            });
        });

        Ok(tray)
    }
}

/// Sets whether the main window should minimize to tray on close request.
#[tauri::command]
pub fn tray_set_minimize_to_tray<R: Runtime>(
    app: AppHandle<R>,
    state: tauri::State<TrayState>,
    enabled: bool,
) -> Result<(), AppError> {
    state.minimize_to_tray.store(enabled, Ordering::Relaxed);
    let _ = app.emit("locops://tray-settings-changed", enabled);
    Ok(())
}

/// Queries whether minimize to tray is enabled.
#[tauri::command]
pub fn tray_get_minimize_to_tray(state: tauri::State<TrayState>) -> Result<bool, AppError> {
    Ok(state.minimize_to_tray.load(Ordering::Relaxed))
}

/// Updates the tray tooltip and native fallback status menu item text.
#[tauri::command]
pub fn tray_update_status<R: Runtime>(
    app: AppHandle<R>,
    tooltip: Option<String>,
    status_label: Option<String>,
) -> Result<(), AppError> {
    if let Some(tray) = app.tray_by_id("locops-tray") {
        if let Some(ref tip) = tooltip {
            tray.set_tooltip(Some(tip))
                .map_err(|e| AppError::internal(format!("Failed to update tray tooltip: {e}")))?;
        }
    }

    let menu_text = status_label.or(tooltip);
    if let Some(text) = menu_text {
        if let Some(menu_state) = app.try_state::<TrayMenuState<R>>() {
            if let Ok(guard) = menu_state.status_item.lock() {
                if let Some(ref item) = *guard {
                    item.set_text(text).map_err(|e| {
                        AppError::internal(format!("Failed to update tray menu status: {e}"))
                    })?;
                }
            }
        }
    }
    Ok(())
}

/// Dynamically resizes the custom tray popup window to fit its rendered content
/// and re-anchors it against the stored monitor work area.
#[tauri::command]
pub fn tray_resize_menu<R: Runtime>(app: AppHandle<R>, height: f64) -> Result<(), AppError> {
    #[cfg(target_os = "windows")]
    {
        if !height.is_finite() {
            return Ok(());
        }
        let clamped_h = height
            .clamp(TRAY_MENU_MIN_HEIGHT, TRAY_MENU_MAX_HEIGHT)
            .ceil();
        if let Some(state) = app.try_state::<TrayState>() {
            if let Ok(mut guard) = state.logical_height.lock() {
                *guard = clamped_h;
            }
        }
        if let Some(popup) = app.get_webview_window(TRAY_MENU_WINDOW_LABEL) {
            let _ = popup.set_size(Size::Logical(LogicalSize::new(
                TRAY_MENU_LOGICAL_WIDTH,
                clamped_h,
            )));
            if let Some(anchor) = app
                .try_state::<TrayState>()
                .and_then(|s| s.last_anchor.lock().ok().and_then(|g| *g))
            {
                apply_anchored_popup_bounds(&popup, anchor, clamped_h);
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (app, height);
    }
    Ok(())
}

/// Hides the custom tray popup window.
#[tauri::command]
pub fn tray_hide_menu<R: Runtime>(app: AppHandle<R>) -> Result<(), AppError> {
    hide_tray_menu_window(&app);
    Ok(())
}

/// Queries whether the `main` window is currently visible and not minimized.
#[tauri::command]
pub fn tray_get_main_visible<R: Runtime>(app: AppHandle<R>) -> Result<bool, AppError> {
    Ok(is_main_window_visible(&app))
}

/// Toggles the `main` window visibility and hides the tray popup if open.
#[tauri::command]
pub fn tray_toggle_main_window<R: Runtime>(app: AppHandle<R>) -> Result<bool, AppError> {
    hide_tray_menu_window(&app);
    Ok(toggle_main_window(&app))
}

/// Shows the `main` window, hides the tray popup, and navigates to `view`.
#[tauri::command]
pub fn tray_show_main_and_navigate<R: Runtime>(
    app: AppHandle<R>,
    view: String,
) -> Result<(), AppError> {
    if !ALLOWED_NAV_VIEWS.contains(&view.as_str()) {
        return Err(AppError::validation(format!(
            "Unsupported tray navigation view '{view}'"
        )));
    }

    hide_tray_menu_window(&app);
    show_main_window(&app);
    app.emit_to("main", "tray://navigate", &view)
        .map_err(|e| AppError::internal(format!("Failed to emit tray navigation event: {e}")))?;
    Ok(())
}

/// Cleanly exits the desktop application from the tray popup.
#[tauri::command]
pub fn tray_quit_app<R: Runtime>(app: AppHandle<R>) -> Result<(), AppError> {
    use tauri_plugin_window_state::AppHandleExt;
    let _ = app.save_window_state(crate::window_state_flags());
    hide_tray_menu_window(&app);
    #[cfg(target_os = "windows")]
    locops_platform::windows::shutdown_elevated_session_broker();
    app.exit(0);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tray_state_default() {
        let state = TrayState::default();
        assert!(state.minimize_to_tray.load(Ordering::Relaxed));
    }

    #[test]
    fn test_tray_state_toggle() {
        let state = TrayState::default();
        assert!(state.minimize_to_tray.load(Ordering::Relaxed));
        state.minimize_to_tray.store(false, Ordering::Relaxed);
        assert!(!state.minimize_to_tray.load(Ordering::Relaxed));
        state.minimize_to_tray.store(true, Ordering::Relaxed);
        assert!(state.minimize_to_tray.load(Ordering::Relaxed));
    }

    #[test]
    fn test_compute_tray_popup_position_bottom_taskbar_and_right_clamp() {
        // 1920x1080 display, 48px bottom taskbar -> work_area height = 1032
        // Tray icon near right corner: x=1860, y=1044, w=24, h=24
        let (x, y) = compute_tray_popup_position(1860, 1044, 24, 24, 296, 388, 0, 0, 1920, 1032);
        // Should clamp against right edge (1920 - 296 - 8 = 1616) and sit above taskbar (1032 - 388 - 8 = 636)
        assert_eq!(x, 1616);
        assert_eq!(y, 636);
    }

    #[test]
    fn test_compute_tray_popup_position_top_taskbar_places_below() {
        // 48px top taskbar -> work_area starts at y=48
        let (x, y) = compute_tray_popup_position(1700, 12, 24, 24, 296, 388, 0, 48, 1920, 1032);
        // Desired below icon: 12 + 24 + 8 = 44, clamped to work_y + margin = 48 + 8 = 56
        assert_eq!(x, 1700 + 12 - 148);
        assert_eq!(y, 56);
    }

    #[test]
    fn test_compute_tray_popup_position_secondary_negative_monitor_left_clamp() {
        // Left secondary monitor spanning x = [-1920, 0)
        let (x, y) =
            compute_tray_popup_position(-1910, 1040, 20, 24, 296, 388, -1920, 0, 1920, 1040);
        assert_eq!(x, -1920 + TRAY_POPUP_MARGIN_PX);
        assert_eq!(y, 1040 - 388 - TRAY_POPUP_MARGIN_PX);
    }
}
