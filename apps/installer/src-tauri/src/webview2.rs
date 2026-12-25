//! Pre-flight Microsoft Edge WebView2 Evergreen Runtime check & bootstrapper (Windows).
//! Downloads exclusively over WinHTTP HTTPS with strict Microsoft redirect allowlisting into
//! an owner-restricted temporary directory, then holds a shared-read handle lock across
//! `WinVerifyTrust` + `CERT_CHAIN_POLICY_MICROSOFT_ROOT` + publisher verification and execution.

use crate::error::{InstallerError, InstallerResult};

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
        Err(InstallerError::system(
            "WebView2 Runtime installation finished, but the runtime was still not detected.",
        ))
    }
}

#[cfg(not(windows))]
pub fn ensure_webview2_installed(_os_lang: &str) -> InstallerResult<bool> {
    Ok(true)
}

#[must_use]
pub(crate) fn is_allowed_microsoft_redirect_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "go.microsoft.com"
        || lower.ends_with(".microsoft.com")
        || lower.ends_with(".msedge.net")
}

pub(crate) fn parse_https_url(raw: &str) -> InstallerResult<(String, u16, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(InstallerError::validation(
            "Invalid URL encountered while downloading WebView2 Bootstrapper",
        ));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .ok_or_else(|| {
            InstallerError::validation("Refusing non-HTTPS URL for WebView2 Bootstrapper")
        })?;
    let (authority, path_part) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let path = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, path)
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(InstallerError::validation(
            "Malformed URL authority for WebView2 Bootstrapper",
        ));
    }
    if path_part.chars().any(char::is_whitespace) {
        return Err(InstallerError::validation(
            "Malformed URL path for WebView2 Bootstrapper",
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) if !h.contains(']') => {
            let port = p_str.parse::<u16>().map_err(|_| {
                InstallerError::validation("Invalid HTTPS port in WebView2 Bootstrapper URL")
            })?;
            if port == 0 {
                return Err(InstallerError::validation(
                    "Invalid HTTPS port 0 in WebView2 Bootstrapper URL",
                ));
            }
            (h.to_string(), port)
        }
        _ => (authority.to_string(), 443u16),
    };
    if host.is_empty() {
        return Err(InstallerError::validation(
            "Missing host in WebView2 Bootstrapper URL",
        ));
    }
    Ok((host, port, path_part))
}

pub(crate) fn resolve_redirect_url(
    base_host: &str,
    base_port: u16,
    location: &str,
) -> InstallerResult<String> {
    let loc = location.trim();
    if loc.is_empty() || loc.chars().any(char::is_control) {
        return Err(InstallerError::validation(
            "Empty or malformed redirect Location header",
        ));
    }
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("https://") {
        Ok(loc.to_string())
    } else if lower.starts_with("http://") || loc.contains("://") {
        Err(InstallerError::validation(
            "Refusing non-HTTPS redirect for WebView2 Bootstrapper",
        ))
    } else if let Some(rest) = loc.strip_prefix("//") {
        Ok(format!("https://{rest}"))
    } else if loc.starts_with('/') {
        if base_port == 443 {
            Ok(format!("https://{base_host}{loc}"))
        } else {
            Ok(format!("https://{base_host}:{base_port}{loc}"))
        }
    } else {
        Err(InstallerError::validation(
            "Unsupported relative redirect for WebView2 Bootstrapper",
        ))
    }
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
            // SAFETY: `buf` is sized in u16 units covering `byte_len` bytes for `REG_SZ`.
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
            // SAFETY: Closing `hkey` opened by `RegOpenKeyExW`.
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
struct WinHttpHandle(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Handle came from WinHttpOpen / WinHttpConnect / WinHttpOpenRequest.
            unsafe {
                let _ = crate::win_dyn::winhttp::winhttp_close_handle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn query_winhttp_location(request: *mut std::ffi::c_void) -> InstallerResult<String> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::Networking::WinHttp::WINHTTP_QUERY_LOCATION;

    let mut needed = 0u32;
    // SAFETY: Probing UTF-16 byte length of the `Location` response header.
    let ok_probe = unsafe {
        crate::win_dyn::winhttp::winhttp_query_headers(
            request,
            WINHTTP_QUERY_LOCATION,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut needed,
            std::ptr::null_mut(),
        )
        .map_err(InstallerError::system)?
    };
    if ok_probe == 0 {
        // SAFETY: Querying Win32 error immediately after failed `WinHttpQueryHeaders` on same thread.
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER || needed == 0 || needed > 16 * 1024 {
            return Err(InstallerError::system(format!(
                "Redirect response missing valid Location header (Win32 error {err})"
            )));
        }
    }
    let mut buf = vec![0u16; (needed as usize / 2) + 1];
    // SAFETY: `buf` byte length exceeds `needed` bytes for receiving `Location` UTF-16 header.
    let ok = unsafe {
        crate::win_dyn::winhttp::winhttp_query_headers(
            request,
            WINHTTP_QUERY_LOCATION,
            std::ptr::null(),
            buf.as_mut_ptr().cast(),
            &mut needed,
            std::ptr::null_mut(),
        )
        .map_err(InstallerError::system)?
    };
    if ok == 0 {
        return Err(InstallerError::system(
            "Failed reading redirect Location header from WinHTTP",
        ));
    }
    let chars = (needed as usize) / std::mem::size_of::<u16>();
    let slice = &buf[..chars.min(buf.len())];
    let nul_pos = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Ok(String::from_utf16_lossy(&slice[..nul_pos]))
}

#[cfg(windows)]
fn download_with_winhttp(
    url: &str,
    dest_file: &mut std::fs::File,
    max_bytes: u64,
) -> InstallerResult<()> {
    use std::io::Write;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
        WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_FLAG_NUMBER64,
        WINHTTP_QUERY_STATUS_CODE,
    };

    let agent_w = to_wide_null("LocOps-Setup/1.0");
    // SAFETY: Opening WinHTTP session dynamically via System32 `winhttp.dll`.
    let session_raw = unsafe {
        crate::win_dyn::winhttp::winhttp_open(
            agent_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
        .map_err(InstallerError::system)?
    };
    if session_raw.is_null() {
        // SAFETY: Querying Win32 error immediately after failed `WinHttpOpen`.
        let err = unsafe { GetLastError() };
        return Err(InstallerError::system(format!(
            "WinHttpOpen failed for WebView2 Bootstrapper (code {err})"
        )));
    }
    let session = WinHttpHandle(session_raw);

    let tls_pref = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    // SAFETY: Configuring TLS 1.2/1.3 protocols on valid `session.0` WinHTTP handle.
    let ok_tls = unsafe {
        crate::win_dyn::winhttp::winhttp_set_option(
            session.0,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            (&raw const tls_pref).cast(),
            std::mem::size_of::<u32>() as u32,
        )
        .map_err(InstallerError::system)?
    };
    if ok_tls == 0 {
        // Older Windows 10 builds without TLS 1.3 flag support fall back to strict TLS 1.2.
        let tls12 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        // SAFETY: Setting TLS 1.2 protocol fallback on valid `session.0` handle.
        unsafe {
            let _ = crate::win_dyn::winhttp::winhttp_set_option(
                session.0,
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                (&raw const tls12).cast(),
                std::mem::size_of::<u32>() as u32,
            );
        }
    }
    // SAFETY: Setting bounded WinHTTP connect/send/receive timeouts on valid `session.0`.
    unsafe {
        let _ = crate::win_dyn::winhttp::winhttp_set_timeouts(
            session.0, 15_000, 15_000, 30_000, 90_000,
        );
    }

    let mut current_url = url.to_string();
    for hop in 0..=5 {
        let (host, port, path) = parse_https_url(&current_url)?;
        if !is_allowed_microsoft_redirect_host(&host) {
            return Err(InstallerError::validation(format!(
                "Refusing redirect to non-Microsoft host '{host}' for WebView2 Bootstrapper"
            )));
        }

        let host_w = to_wide_null(&host);
        // SAFETY: Opening WinHTTP connection to validated host via `session.0`.
        let connect_raw = unsafe {
            crate::win_dyn::winhttp::winhttp_connect(session.0, host_w.as_ptr(), port, 0)
                .map_err(InstallerError::system)?
        };
        if connect_raw.is_null() {
            // SAFETY: Reading Win32 error immediately after failed `WinHttpConnect`.
            let err = unsafe { GetLastError() };
            return Err(InstallerError::system(format!(
                "Failed connecting to '{host}' (WinHTTP error {err})"
            )));
        }
        let connect = WinHttpHandle(connect_raw);

        let verb_w = to_wide_null("GET");
        let path_w = to_wide_null(&path);
        // SAFETY: Opening HTTPS request handle on valid `connect.0` using NUL-terminated UTF-16 verb/path.
        let request_raw = unsafe {
            crate::win_dyn::winhttp::winhttp_open_request(
                connect.0,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
            .map_err(InstallerError::system)?
        };
        if request_raw.is_null() {
            // SAFETY: Reading Win32 error immediately after failed `WinHttpOpenRequest`.
            let err = unsafe { GetLastError() };
            return Err(InstallerError::system(format!(
                "WinHttpOpenRequest failed for '{host}' (WinHTTP error {err})"
            )));
        }
        let request = WinHttpHandle(request_raw);

        let disable_redirects = WINHTTP_DISABLE_REDIRECTS;
        // SAFETY: Disabling automatic HTTP redirects on `request.0` so each hop is validated.
        let ok_noredir = unsafe {
            crate::win_dyn::winhttp::winhttp_set_option(
                request.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&raw const disable_redirects).cast(),
                std::mem::size_of::<u32>() as u32,
            )
            .map_err(InstallerError::system)?
        };
        if ok_noredir == 0 {
            // SAFETY: Reading Win32 error immediately after failed `WinHttpSetOption`.
            let err = unsafe { GetLastError() };
            return Err(InstallerError::system(format!(
                "Failed enforcing manual WinHTTP redirect policy (code {err})"
            )));
        }

        // SAFETY: Sending HTTPS request on valid `request.0`.
        let ok_send = unsafe {
            crate::win_dyn::winhttp::winhttp_send_request(
                request.0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                0,
                0,
            )
            .map_err(InstallerError::system)?
        };
        if ok_send == 0 {
            // SAFETY: Reading Win32 error immediately after failed `WinHttpSendRequest`.
            let err = unsafe { GetLastError() };
            return Err(InstallerError::system(format!(
                "Failed sending WebView2 Bootstrapper request (WinHTTP error {err})"
            )));
        }

        // SAFETY: Receiving WinHTTP response headers on valid `request.0`.
        let ok_recv = unsafe {
            crate::win_dyn::winhttp::winhttp_receive_response(request.0, std::ptr::null_mut())
                .map_err(InstallerError::system)?
        };
        if ok_recv == 0 {
            // SAFETY: Reading Win32 error immediately after failed `WinHttpReceiveResponse`.
            let err = unsafe { GetLastError() };
            return Err(InstallerError::system(format!(
                "Failed receiving WebView2 Bootstrapper response (WinHTTP error {err})"
            )));
        }

        let mut status_code: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        // SAFETY: Reading numeric HTTP status code into stack `status_code`.
        let ok_status = unsafe {
            crate::win_dyn::winhttp::winhttp_query_headers(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                (&raw mut status_code).cast(),
                &mut status_len,
                std::ptr::null_mut(),
            )
            .map_err(InstallerError::system)?
        };
        if ok_status == 0 {
            return Err(InstallerError::system(
                "Failed reading HTTP status code for WebView2 Bootstrapper",
            ));
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            if hop >= 5 {
                return Err(InstallerError::system(
                    "Too many redirects downloading WebView2 Bootstrapper",
                ));
            }
            let location = query_winhttp_location(request.0)?;
            current_url = resolve_redirect_url(&host, port, &location)?;
            continue;
        }

        if status_code != 200 {
            return Err(InstallerError::system(format!(
                "WebView2 Bootstrapper download returned HTTP status {status_code}"
            )));
        }

        let mut content_len: u64 = 0;
        let mut cl_size = std::mem::size_of::<u64>() as u32;
        // SAFETY: Querying 64-bit `Content-Length` header into `content_len` on valid `request.0`.
        let has_cl = unsafe {
            crate::win_dyn::winhttp::winhttp_query_headers(
                request.0,
                WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER64,
                std::ptr::null(),
                (&raw mut content_len).cast(),
                &mut cl_size,
                std::ptr::null_mut(),
            )
            .unwrap_or(0)
        };
        if has_cl != 0 && content_len > max_bytes {
            return Err(InstallerError::integrity(
                "WebView2 Bootstrapper exceeds safety size limit",
            ));
        }

        let mut total = 0u64;
        let mut buf = [0u8; 32 * 1024];
        loop {
            let mut read_len = 0u32;
            // SAFETY: Reading bounded HTTP body chunk into aligned stack `buf`.
            let ok_read = unsafe {
                crate::win_dyn::winhttp::winhttp_read_data(
                    request.0,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut read_len,
                )
                .map_err(InstallerError::system)?
            };
            if ok_read == 0 {
                // SAFETY: Reading Win32 error immediately after failed `WinHttpReadData`.
                let err = unsafe { GetLastError() };
                return Err(InstallerError::io(format!(
                    "Failed reading WebView2 stream (WinHTTP error {err})"
                )));
            }
            if read_len == 0 {
                break;
            }
            total = total.saturating_add(read_len as u64);
            if total > max_bytes {
                return Err(InstallerError::integrity(
                    "WebView2 Bootstrapper download exceeded maximum size",
                ));
            }
            dest_file
                .write_all(&buf[..read_len as usize])
                .map_err(|e| {
                    InstallerError::io(format!("Failed writing WebView2 installer: {e}"))
                })?;
        }
        dest_file
            .flush()
            .map_err(|e| InstallerError::io(format!("Failed flushing WebView2 installer: {e}")))?;
        return Ok(());
    }

    Err(InstallerError::system(
        "Too many redirects downloading WebView2 Bootstrapper",
    ))
}

#[cfg(windows)]
fn create_exclusive_bootstrapper_file(path: &std::path::Path) -> InstallerResult<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GetLastError, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    crate::validation::ensure_no_reparse_points(path)?;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: Exclusive `CREATE_NEW` file creation with reparse-point bypass protection.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        // SAFETY: Reading Win32 error immediately after failed `CreateFileW`.
        let err = unsafe { GetLastError() };
        return Err(InstallerError::io(format!(
            "Failed creating WebView2 installer '{}' (Win32 error {err})",
            path.display()
        )));
    }
    // SAFETY: `handle` is an owned valid Win32 file handle.
    Ok(unsafe { std::fs::File::from_raw_handle(handle.cast()) })
}

#[cfg(windows)]
fn open_shared_read_lock(path: &std::path::Path) -> InstallerResult<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GetLastError, GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, OPEN_EXISTING,
    };

    crate::validation::ensure_no_reparse_points(path)?;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: Opens existing regular file read-only without `FILE_SHARE_WRITE` or
    // `FILE_SHARE_DELETE`, allowing `WinVerifyTrust` and `CreateProcessW` while blocking tampering.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        // SAFETY: Reading Win32 error immediately after failed `CreateFileW`.
        let err = unsafe { GetLastError() };
        return Err(InstallerError::io(format!(
            "Failed locking WebView2 installer '{}' for verification (Win32 error {err})",
            path.display()
        )));
    }
    // SAFETY: `handle` is an owned valid Win32 file handle.
    Ok(unsafe { std::fs::File::from_raw_handle(handle.cast()) })
}

#[cfg(windows)]
fn download_and_run_bootstrapper() -> InstallerResult<()> {
    use std::os::windows::io::AsRawHandle;
    use std::process::Command;

    const WEBVIEW2_BOOTSTRAPPER_URL: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";
    const MAX_BOOTSTRAPPER_BYTES: u64 = 16 * 1024 * 1024;

    let temp_dir = crate::elevation::create_restricted_temp_dir("locops-wv2-boot-")?;
    let installer_path = temp_dir.path().join("MicrosoftEdgeWebview2Setup.exe");

    {
        let mut out = create_exclusive_bootstrapper_file(&installer_path)?;
        download_with_winhttp(WEBVIEW2_BOOTSTRAPPER_URL, &mut out, MAX_BOOTSTRAPPER_BYTES)?;
    }

    // Reopen read-only with `FILE_SHARE_READ` only (no write/delete sharing) and hold across
    // both Authenticode + Microsoft Root verification and execution so the verified binary cannot
    // be replaced in place before/during `CreateProcessW`.
    let read_lock = open_shared_read_lock(&installer_path)?;
    verify_authenticode_signature(&installer_path, read_lock.as_raw_handle())?;

    let status = Command::new(&installer_path)
        .args(["/silent", "/install"])
        .status()
        .map_err(|e| {
            InstallerError::system(format!("Failed launching WebView2 Bootstrapper: {e}"))
        })?;
    drop(read_lock);

    if !status.success() {
        return Err(InstallerError::system(format!(
            "WebView2 Bootstrapper exited with status {status}"
        )));
    }

    Ok(())
}

#[cfg(windows)]
pub(crate) fn verify_authenticode_signature(
    exe_path: &std::path::Path,
    file_handle: std::os::windows::io::RawHandle,
) -> InstallerResult<()> {
    use std::ffi::c_void;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{HWND, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_WHOLECHAIN,
        WTD_SAFER_FLAG, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WTD_USE_DEFAULT_OSVER_CHECK,
    };

    const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID = GUID {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    struct WvtStateGuard {
        action_guid: GUID,
        wvt: WINTRUST_DATA,
    }

    impl Drop for WvtStateGuard {
        fn drop(&mut self) {
            self.wvt.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: Releases WinVerifyTrust state handle allocated during `WTD_STATEACTION_VERIFY`.
            unsafe {
                let _ = crate::win_dyn::wintrust::win_verify_trust(
                    INVALID_HANDLE_VALUE as HWND,
                    &raw mut self.action_guid,
                    (&raw mut self.wvt).cast::<c_void>(),
                );
            }
        }
    }

    let wide_path = to_wide_null(&exe_path.to_string_lossy());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: file_handle.cast(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut guard = WvtStateGuard {
        action_guid: WINTRUST_ACTION_GENERIC_VERIFY_V2,
        wvt: WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &raw mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            hWVTStateData: std::ptr::null_mut(),
            pwszURLReference: std::ptr::null_mut(),
            dwProvFlags: WTD_SAFER_FLAG | WTD_USE_DEFAULT_OSVER_CHECK,
            dwUIContext: 0,
            pSignatureSettings: std::ptr::null_mut(),
        },
    };

    // SAFETY: Standard Win32 `WinVerifyTrust` invoked dynamically via System32 `wintrust.dll`.
    let status = unsafe {
        crate::win_dyn::wintrust::win_verify_trust(
            INVALID_HANDLE_VALUE as HWND,
            &raw mut guard.action_guid,
            (&raw mut guard.wvt).cast::<c_void>(),
        )
        .map_err(InstallerError::system)?
    };
    if status != 0 {
        return Err(InstallerError::integrity(format!(
            "Downloaded WebView2 Bootstrapper failed Authenticode signature verification (0x{:08X})",
            status as u32
        )));
    }

    // Verify Microsoft Root chain policy and Microsoft signer identity while state handle is open.
    // SAFETY: `guard.wvt.hWVTStateData` is a valid non-null WinTrust state handle until `guard` drops.
    let prov_data = unsafe {
        crate::win_dyn::wintrust::wt_helper_prov_data_from_state_data(guard.wvt.hWVTStateData)
            .map_err(InstallerError::system)?
    };
    if prov_data.is_null() {
        return Err(InstallerError::integrity(
            "WebView2 Authenticode state data was empty",
        ));
    }
    // SAFETY: `prov_data` is non-null and owned by `guard.wvt.hWVTStateData`.
    let prov_sgnr = unsafe {
        crate::win_dyn::wintrust::wt_helper_get_prov_signer_from_chain(prov_data, 0, 0, 0)
            .map_err(InstallerError::system)?
    };
    // SAFETY: Checked `prov_sgnr.is_null()` before dereferencing `(*prov_sgnr).pChainContext`.
    if prov_sgnr.is_null() || unsafe { (*prov_sgnr).pChainContext.is_null() } {
        return Err(InstallerError::integrity(
            "WebView2 Authenticode signature is missing signer certificate chain",
        ));
    }

    let policy_para = CERT_CHAIN_POLICY_PARA {
        cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
        dwFlags: 0,
        pvExtraPolicyPara: std::ptr::null_mut(),
    };
    let mut policy_status = CERT_CHAIN_POLICY_STATUS {
        cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
        dwError: 0,
        lChainIndex: 0,
        lElementIndex: 0,
        pvExtraPolicyStatus: std::ptr::null_mut(),
    };
    // SAFETY: `(*prov_sgnr).pChainContext` and `policy_para`/`policy_status` are valid initialized structs.
    let policy_ok = unsafe {
        crate::win_dyn::crypt32::cert_verify_certificate_chain_policy(
            CERT_CHAIN_POLICY_MICROSOFT_ROOT,
            (*prov_sgnr).pChainContext,
            &raw const policy_para,
            &raw mut policy_status,
        )
        .map_err(InstallerError::system)?
    };
    if policy_ok == 0 || policy_status.dwError != 0 {
        return Err(InstallerError::integrity(format!(
            "WebView2 Bootstrapper certificate chain is not anchored to Microsoft Root (0x{:08X})",
            policy_status.dwError
        )));
    }

    // SAFETY: `prov_sgnr` is non-null and valid within `guard.wvt.hWVTStateData`.
    let prov_cert = unsafe {
        crate::win_dyn::wintrust::wt_helper_get_prov_cert_from_chain(prov_sgnr, 0)
            .map_err(InstallerError::system)?
    };
    // SAFETY: Checked `prov_cert.is_null()` before dereferencing `(*prov_cert).pCert`.
    if prov_cert.is_null() || unsafe { (*prov_cert).pCert.is_null() } {
        return Err(InstallerError::integrity(
            "WebView2 Authenticode signer certificate context was missing",
        ));
    }
    let mut signer_buf = [0u16; 256];
    // SAFETY: `(*prov_cert).pCert` is non-null; `signer_buf` receives up to 256 UTF-16 code units.
    let chars = unsafe {
        crate::win_dyn::crypt32::cert_get_name_string_w(
            (*prov_cert).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            signer_buf.as_mut_ptr(),
            signer_buf.len() as u32,
        )
    };
    if chars <= 1 {
        return Err(InstallerError::integrity(
            "Failed reading WebView2 Authenticode signer subject name",
        ));
    }
    let signer_name = String::from_utf16_lossy(&signer_buf[..(chars as usize - 1)]);
    if !signer_name.contains("Microsoft Corporation") && !signer_name.contains("Microsoft Windows")
    {
        return Err(InstallerError::integrity(format!(
            "Unexpected WebView2 Bootstrapper publisher '{signer_name}'"
        )));
    }

    Ok(())
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_host_allowlist_accepts_microsoft_cdn_and_rejects_deprecated_or_third_party() {
        assert!(is_allowed_microsoft_redirect_host("go.microsoft.com"));
        assert!(is_allowed_microsoft_redirect_host("GO.MICROSOFT.COM."));
        assert!(is_allowed_microsoft_redirect_host(
            "msedge.sf.dl.delivery.mp.microsoft.com"
        ));
        assert!(is_allowed_microsoft_redirect_host("download.msedge.net"));

        assert!(!is_allowed_microsoft_redirect_host("evil.msecnd.net"));
        assert!(!is_allowed_microsoft_redirect_host(
            "attacker.visualstudio.com"
        ));
        assert!(!is_allowed_microsoft_redirect_host(
            "microsoft.com.evil.com"
        ));
        assert!(!is_allowed_microsoft_redirect_host("evil.com"));
        assert!(!is_allowed_microsoft_redirect_host(""));
    }

    #[test]
    fn https_url_parser_and_redirect_resolver_reject_insecure_and_malformed_inputs() {
        assert_eq!(
            parse_https_url("https://go.microsoft.com/fwlink/p/?LinkId=2124703").unwrap(),
            (
                "go.microsoft.com".to_string(),
                443,
                "/fwlink/p/?LinkId=2124703".to_string()
            )
        );
        assert!(parse_https_url("http://go.microsoft.com/fwlink").is_err());
        assert!(parse_https_url("https://user:pass@go.microsoft.com/x").is_err());
        assert!(parse_https_url("https://").is_err());

        assert!(
            resolve_redirect_url("go.microsoft.com", 443, "http://go.microsoft.com/a").is_err()
        );
        assert!(resolve_redirect_url("go.microsoft.com", 443, "ftp://example.com/a").is_err());
        assert_eq!(
            resolve_redirect_url("go.microsoft.com", 443, "/fwlink/next").unwrap(),
            "https://go.microsoft.com/fwlink/next"
        );
    }

    #[cfg(windows)]
    #[test]
    fn verify_authenticode_rejects_unsigned_pe_via_dynamic_wintrust() {
        use std::io::Write;
        use std::os::windows::io::AsRawHandle;

        let dir = crate::elevation::create_restricted_temp_dir("locops-wv2-test-").unwrap();
        let dummy = dir.path().join("unsigned.exe");
        {
            let mut f = create_exclusive_bootstrapper_file(&dummy).unwrap();
            f.write_all(b"MZunsigned-dummy-executable").unwrap();
            f.flush().unwrap();
        }
        let read_lock = open_shared_read_lock(&dummy).unwrap();
        let err = verify_authenticode_signature(&dummy, read_lock.as_raw_handle()).unwrap_err();
        assert_eq!(err.code, crate::error::InstallerErrorCode::Integrity);
    }
}
