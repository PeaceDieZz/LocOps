//! Pre-flight Microsoft Edge WebView2 Evergreen Runtime check & bootstrapper (Windows).
//! Verifies Microsoft redirect hosts and Authenticode signature via `WinVerifyTrust`
//! before running any downloaded Evergreen Bootstrapper.

use crate::error::InstallerResult;

#[cfg(windows)]
pub fn ensure_webview2_installed(os_lang: &str) -> InstallerResult<bool> {
    if is_webview2_present() {
        return Ok(true);
    }

    let (title, body) = if os_lang == "ru" {
        (
            "LocOps Setup — требуется WebView2 Runtime",
            "Для запуска мастера установки LocOps требуется компонент Microsoft Edge WebView2 Runtime.\n\nНажмите «ОК», чтобы автоматически скачать и установить официальный компонент Microsoft (~2 МБ).",
        )
    } else {
        (
            "LocOps Setup — WebView2 Runtime Required",
            "LocOps Setup requires the Microsoft Edge WebView2 Runtime to display the installer interface.\n\nClick OK to automatically download and install the official Microsoft WebView2 Runtime (~2 MB).",
        )
    };

    if !show_confirm_dialog(title, body) {
        return Ok(false);
    }

    download_and_run_bootstrapper()?;

    if is_webview2_present() {
        Ok(true)
    } else {
        Err(crate::error::InstallerError::system(
            "WebView2 Runtime installation finished, but the runtime was still not detected.",
        ))
    }
}

#[cfg(not(windows))]
pub fn ensure_webview2_installed(_os_lang: &str) -> InstallerResult<bool> {
    Ok(true)
}

#[cfg(windows)]
fn is_webview2_present() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_SZ,
    };

    const SUBKEYS: &[(HKEY, &str)] = &[
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        ),
    ];

    for &(root, subkey) in SUBKEYS {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null("pv");
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: Reading read-only registry value with NUL-terminated UTF-16 strings.
        let rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 || hkey.is_null() {
            continue;
        }
        let mut val_type: u32 = 0;
        let mut byte_len: u32 = 0;
        // SAFETY: Querying size of `"pv"` string value.
        let rc_size = unsafe {
            RegQueryValueExW(
                hkey,
                value_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut byte_len,
            )
        };
        if rc_size == 0 && val_type == REG_SZ && (4..=1024).contains(&byte_len) {
            let mut buf = vec![0u16; (byte_len as usize / 2) + 1];
            let rc_val = unsafe {
                RegQueryValueExW(
                    hkey,
                    value_w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    buf.as_mut_ptr().cast::<u8>(),
                    &mut byte_len,
                )
            };
            unsafe { RegCloseKey(hkey) };
            if rc_val == 0 {
                let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                let version = String::from_utf16_lossy(&buf[..len]).trim().to_string();
                if !version.is_empty() && version != "0.0.0.0" {
                    return true;
                }
            }
        } else {
            // SAFETY: Matching `RegOpenKeyExW` above.
            unsafe { RegCloseKey(hkey) };
        }
    }
    false
}

#[cfg(windows)]
fn show_confirm_dialog(title: &str, text: &str) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDOK, MB_ICONINFORMATION, MB_OKCANCEL, MB_SETFOREGROUND,
    };
    let title_w = to_wide_null(title);
    let text_w = to_wide_null(text);
    // SAFETY: NUL-terminated UTF-16 strings displayed synchronously in native Win32 modal.
    let res = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text_w.as_ptr(),
            title_w.as_ptr(),
            MB_OKCANCEL | MB_ICONINFORMATION | MB_SETFOREGROUND,
        )
    };
    res == IDOK
}

#[cfg(windows)]
fn is_allowed_microsoft_redirect_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "go.microsoft.com"
        || lower == "microsoft.com"
        || lower.ends_with(".microsoft.com")
        || lower.ends_with(".msedge.net")
        || lower.ends_with(".msecnd.net")
        || lower.ends_with(".visualstudio.com")
}

#[cfg(windows)]
fn download_and_run_bootstrapper() -> InstallerResult<()> {
    use std::io::{Read, Write};
    use std::process::Command;
    use std::time::Duration;

    const WEBVIEW2_BOOTSTRAPPER_URL: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";
    const MAX_BOOTSTRAPPER_BYTES: u64 = 16 * 1024 * 1024;

    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Too many redirects downloading WebView2 Bootstrapper");
        }
        if attempt.url().scheme() != "https" {
            return attempt.error("Refusing non-HTTPS redirect for WebView2 Bootstrapper");
        }
        let host = attempt.url().host_str().unwrap_or("").to_string();
        if !is_allowed_microsoft_redirect_host(&host) {
            return attempt.error(format!(
                "Refusing redirect to non-Microsoft host '{host}' for WebView2 Bootstrapper"
            ));
        }
        attempt.follow()
    });

    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(redirect_policy)
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|e| {
            crate::error::InstallerError::system(format!("HTTP client init failed: {e}"))
        })?;

    let mut resp = client
        .get(WEBVIEW2_BOOTSTRAPPER_URL)
        .send()
        .map_err(|e| {
            crate::error::InstallerError::system(format!(
                "Failed downloading WebView2 Bootstrapper: {e}"
            ))
        })?
        .error_for_status()
        .map_err(|e| {
            crate::error::InstallerError::system(format!(
                "WebView2 Bootstrapper download returned error status: {e}"
            ))
        })?;

    if let Some(len) = resp.content_length() {
        if len > MAX_BOOTSTRAPPER_BYTES {
            return Err(crate::error::InstallerError::integrity(
                "WebView2 Bootstrapper exceeds safety size limit",
            ));
        }
    }

    let temp_dir = tempfile::Builder::new()
        .prefix("locops-wv2-boot-")
        .tempdir()
        .map_err(|e| crate::error::InstallerError::io(format!("Failed creating temp dir: {e}")))?;
    let installer_path = temp_dir.path().join("MicrosoftEdgeWebview2Setup.exe");

    {
        let mut out = std::fs::File::create(&installer_path).map_err(|e| {
            crate::error::InstallerError::io(format!("Failed creating WebView2 installer: {e}"))
        })?;
        let mut total = 0u64;
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = resp.read(&mut buf).map_err(|e| {
                crate::error::InstallerError::io(format!("Failed reading WebView2 stream: {e}"))
            })?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_BOOTSTRAPPER_BYTES {
                return Err(crate::error::InstallerError::integrity(
                    "WebView2 Bootstrapper download exceeded maximum size",
                ));
            }
            out.write_all(&buf[..n]).map_err(|e| {
                crate::error::InstallerError::io(format!("Failed writing WebView2 installer: {e}"))
            })?;
        }
        out.flush().map_err(|e| {
            crate::error::InstallerError::io(format!("Failed flushing WebView2 installer: {e}"))
        })?;
    }

    verify_authenticode_signature(&installer_path)?;

    let status = Command::new(&installer_path)
        .args(["/silent", "/install"])
        .status()
        .map_err(|e| {
            crate::error::InstallerError::system(format!(
                "Failed launching WebView2 Bootstrapper: {e}"
            ))
        })?;

    if !status.success() {
        return Err(crate::error::InstallerError::system(format!(
            "WebView2 Bootstrapper exited with status {status}"
        )));
    }

    Ok(())
}

#[cfg(windows)]
fn verify_authenticode_signature(exe_path: &std::path::Path) -> InstallerResult<()> {
    use std::ffi::c_void;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::HWND;

    const WTD_UI_NONE: u32 = 2;
    const WTD_REVOKE_WHOLECHAIN: u32 = 1;
    const WTD_CHOICE_FILE: u32 = 1;
    const WTD_STATEACTION_VERIFY: u32 = 1;
    const WTD_STATEACTION_CLOSE: u32 = 2;
    const WTD_SAFER_FLAG: u32 = 0x0100;
    const WTD_USE_DEFAULT_OSVER_CHECK: u32 = 0x0400;
    const INVALID_HANDLE_VALUE: isize = -1;

    const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut c_void,
        pg_known_subject: *mut GUID,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut c_void,
        p_sip_client_data: *mut c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WintrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut c_void,
        pwsz_url_reference: *mut u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut c_void,
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(hwnd: HWND, pg_action_id: *mut GUID, p_wvt_data: *mut c_void) -> i32;
    }

    let wide_path = to_wide_null(&exe_path.to_string_lossy());
    let mut file_info = WintrustFileInfo {
        cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
        pcwsz_file_path: wide_path.as_ptr(),
        h_file: std::ptr::null_mut(),
        pg_known_subject: std::ptr::null_mut(),
    };

    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut wvt = WintrustData {
        cb_struct: std::mem::size_of::<WintrustData>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_WHOLECHAIN,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &raw mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: std::ptr::null_mut(),
        pwsz_url_reference: std::ptr::null_mut(),
        dw_prov_flags: WTD_SAFER_FLAG | WTD_USE_DEFAULT_OSVER_CHECK,
        dw_ui_context: 0,
        p_signature_settings: std::ptr::null_mut(),
    };

    // SAFETY: Standard Win32 `WinVerifyTrust` invocation followed by `WTD_STATEACTION_CLOSE`.
    let status = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE as HWND,
            &raw mut action_guid,
            (&raw mut wvt).cast::<c_void>(),
        )
    };
    wvt.dw_state_action = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            INVALID_HANDLE_VALUE as HWND,
            &raw mut action_guid,
            (&raw mut wvt).cast::<c_void>(),
        );
    }

    if status != 0 {
        return Err(crate::error::InstallerError::integrity(format!(
            "Downloaded WebView2 Bootstrapper failed Authenticode signature verification (0x{:08X})",
            status as u32
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
