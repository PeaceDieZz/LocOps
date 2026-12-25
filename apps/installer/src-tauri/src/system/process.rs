use super::win32_shared::*;
use super::*;

pub fn stop_running_processes_in_dir(install_dir: &Path) -> InstallerResult<()> {
    let target_exe = install_dir.join("locops-desktop.exe");
    let target_helper = install_dir.join("locops-helper.exe");
    let target_caddy = install_dir.join("caddy").join("caddy.exe");
    let targets = [
        normalize_path_cmp(&target_exe),
        normalize_path_cmp(&target_helper),
        normalize_path_cmp(&target_caddy),
    ];

    // 1. Politely close top-level windows belonging to matching PIDs
    let matching_pids = find_pids_matching_paths(&targets);
    if matching_pids.is_empty() {
        return Ok(());
    }

    struct EnumCtx {
        pids: Vec<u32>,
    }
    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> windows_sys::core::BOOL {
        let ctx = &*(lparam as *const EnumCtx);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if ctx.pids.contains(&pid) {
            let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
        1
    }
    let ctx = EnumCtx {
        pids: matching_pids.clone(),
    };
    // SAFETY: Posting `WM_CLOSE` to top-level windows of target install directory processes.
    unsafe {
        let _ = EnumWindows(Some(enum_cb), (&raw const ctx) as LPARAM);
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    while std::time::Instant::now() < deadline {
        if find_pids_matching_paths(&targets).is_empty() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    // 2. Force-terminate any straggler processes verified to match `<install_dir>\...`
    for pid in find_pids_matching_paths(&targets) {
        if pid == std::process::id() {
            continue;
        }
        // SAFETY: Terminating verified child/app binary inside `install_dir` only.
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !handle.is_null() {
                let _ = TerminateProcess(handle, 0);
                CloseHandle(handle);
            }
        }
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    Ok(())
}

fn find_pids_matching_paths(normalized_targets: &[String]) -> Vec<u32> {
    let mut out = Vec::new();
    let current_pid = std::process::id();
    // SAFETY: Toolhelp process snapshot read-only enumeration.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == (-1isize as _) {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 && pid != current_pid {
                    if let Some(img_path) = query_process_image_path(pid) {
                        let norm = normalize_path_cmp(&img_path);
                        if normalized_targets.contains(&norm) {
                            out.push(pid);
                        }
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: Querying process image path with `PROCESS_QUERY_LIMITED_INFORMATION`.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok != 0 && len > 0 {
            Some(PathBuf::from(String::from_utf16_lossy(
                &buf[..len as usize],
            )))
        } else {
            None
        }
    }
}

pub fn launch_locops_unelevated(exe_path: &Path, extra_args: &[String]) -> InstallerResult<()> {
    launch_locops_unelevated_with_pid(exe_path, extra_args).map(|_| ())
}

pub fn launch_locops_unelevated_with_pid(
    exe_path: &Path,
    extra_args: &[String],
) -> InstallerResult<Option<u32>> {
    if !crate::elevation::is_process_elevated() {
        let mut cmd = std::process::Command::new(exe_path);
        if !extra_args.is_empty() {
            cmd.args(extra_args);
        }
        let child = cmd.spawn().map_err(|e| {
            crate::error::InstallerError::io(format!(
                "Failed launching '{}': {e}",
                exe_path.display()
            ))
        })?;
        let pid = child.id();
        // SAFETY: Grant foreground activation permission to the freshly spawned desktop process.
        unsafe {
            let _ = AllowSetForegroundWindow(pid);
        }
        return Ok(Some(pid));
    }

    // Process is elevated (e.g. All Users install or `/P /UPDATE /R` admin):
    // Duplicate the non-elevated Explorer shell token so LocOps Desktop runs as standard user.
    if let Ok(pid) = try_launch_via_shell_token(exe_path, extra_args) {
        return Ok(Some(pid));
    }

    // Fallback: resolve %SystemRoot%\explorer.exe dynamically
    // SAFETY: Allow any spawned desktop window via Explorer fallback to take foreground.
    unsafe {
        let _ = AllowSetForegroundWindow(ASFW_ANY);
    }
    let sys_root = known_system_root_dir();
    let explorer = sys_root.join("explorer.exe");
    std::process::Command::new(explorer)
        .arg(exe_path)
        .spawn()
        .map_err(|e| {
            crate::error::InstallerError::system(format!(
                "Failed launching '{}' via explorer fallback: {e}",
                exe_path.display()
            ))
        })?;
    Ok(None)
}

/// Waits briefly for a newly launched child PID to show its main window while this installer
/// still owns Windows foreground rights, then brings that window to the foreground.
pub fn wait_and_activate_process_window(pid: u32, max_wait: std::time::Duration) {
    if pid == 0 {
        return;
    }

    struct FindCtx {
        target_pid: u32,
        found: HWND,
    }

    unsafe extern "system" fn enum_find_cb(hwnd: HWND, lparam: LPARAM) -> windows_sys::core::BOOL {
        let ctx = &mut *(lparam as *mut FindCtx);
        let mut win_pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut win_pid);
        if win_pid == ctx.target_pid
            && IsWindowVisible(hwnd) != 0
            && GetWindow(hwnd, GW_OWNER).is_null()
        {
            ctx.found = hwnd;
            return 0;
        }
        1
    }

    let deadline = std::time::Instant::now() + max_wait;
    while std::time::Instant::now() < deadline {
        let mut ctx = FindCtx {
            target_pid: pid,
            found: std::ptr::null_mut(),
        };
        // SAFETY: Enumerating top-level windows to locate the child app's visible main HWND.
        unsafe {
            let _ = EnumWindows(Some(enum_find_cb), (&raw mut ctx) as LPARAM);
        }
        if !ctx.found.is_null() {
            // SAFETY: Grant foreground rights and raise the child window before installer exits.
            unsafe {
                let _ = AllowSetForegroundWindow(pid);
                let show_cmd = if IsIconic(ctx.found) != 0 {
                    SW_RESTORE
                } else {
                    SW_SHOWNORMAL
                };
                let _ = ShowWindow(ctx.found, show_cmd);
                let _ = BringWindowToTop(ctx.found);
                let _ = SetForegroundWindow(ctx.found);
            }
            std::thread::sleep(std::time::Duration::from_millis(80));
            return;
        }

        // Stop waiting early if the spawned process already exited.
        // SAFETY: Non-blocking liveness check on the child PID.
        let exited = unsafe {
            let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                false
            } else {
                let wait_rc = WaitForSingleObject(handle, 0);
                CloseHandle(handle);
                wait_rc == 0
            }
        };
        if exited {
            return;
        }

        std::thread::sleep(std::time::Duration::from_millis(40));
    }
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.push_str(&"\\".repeat(backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.push_str(&"\\".repeat(backslashes));
            out.push(ch);
            backslashes = 0;
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

fn try_launch_via_shell_token(exe_path: &Path, extra_args: &[String]) -> InstallerResult<u32> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ADJUST_DEFAULT,
        TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessWithTokenW, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION,
        STARTF_USESHOWWINDOW, STARTUPINFOW,
    };

    // SAFETY: Duplicating Explorer shell's medium-integrity primary token to drop admin privileges cleanly.
    unsafe {
        let shell_hwnd = GetShellWindow();
        if shell_hwnd.is_null() {
            return Err(crate::error::InstallerError::system(
                "No desktop shell window",
            ));
        }
        let mut shell_pid = 0u32;
        GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
        if shell_pid == 0 {
            return Err(crate::error::InstallerError::system("Shell PID missing"));
        }

        let shell_proc = OpenProcess(PROCESS_QUERY_INFORMATION, 0, shell_pid);
        if shell_proc.is_null() {
            return Err(crate::error::InstallerError::system(
                "OpenProcess(shell) failed",
            ));
        }

        let mut shell_token: HANDLE = std::ptr::null_mut();
        let ok_tok = OpenProcessToken(shell_proc, TOKEN_DUPLICATE, &mut shell_token);
        CloseHandle(shell_proc);
        if ok_tok == 0 || shell_token.is_null() {
            return Err(crate::error::InstallerError::system(
                "OpenProcessToken(shell) failed",
            ));
        }

        let mut primary_token: HANDLE = std::ptr::null_mut();
        let ok_dup = DuplicateTokenEx(
            shell_token,
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_token,
        );
        CloseHandle(shell_token);
        if ok_dup == 0 || primary_token.is_null() {
            return Err(crate::error::InstallerError::system(
                "DuplicateTokenEx failed",
            ));
        }

        let exe_w = to_wide_null(&exe_path.to_string_lossy());
        let mut cmd_str = quote_windows_arg(&exe_path.to_string_lossy());
        for a in extra_args {
            cmd_str.push(' ');
            cmd_str.push_str(&quote_windows_arg(a));
        }
        let mut cmd_w = to_wide_null(&cmd_str);
        let work_dir = exe_path.parent().unwrap_or(exe_path);
        let work_w = to_wide_null(&work_dir.to_string_lossy());

        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNORMAL as u16;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

        let ok_spawn = CreateProcessWithTokenW(
            primary_token,
            0,
            exe_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            0,
            std::ptr::null(),
            work_w.as_ptr(),
            &si,
            &mut pi,
        );
        CloseHandle(primary_token);
        if ok_spawn == 0 {
            return Err(crate::error::InstallerError::system(
                "CreateProcessWithTokenW failed",
            ));
        }
        let pid = pi.dwProcessId;
        let _ = AllowSetForegroundWindow(pid);
        if !pi.hThread.is_null() {
            CloseHandle(pi.hThread);
        }
        if !pi.hProcess.is_null() {
            CloseHandle(pi.hProcess);
        }
        Ok(pid)
    }
}

pub fn wait_for_pid_exit(pid: u32, max_wait: std::time::Duration) {
    if pid == 0 {
        return;
    }
    // SAFETY: Waiting for parent GUI uninstaller PID to terminate before deleting locked files/folder.
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !handle.is_null() {
            let timeout_ms = max_wait.as_millis().min(u32::MAX as u128) as u32;
            let _ = WaitForSingleObject(handle, timeout_ms);
            CloseHandle(handle);
        }
    }
}

pub fn spawn_finalize_cleanup(
    install_dir: &Path,
    _is_all_users: bool,
    wait_pid: Option<u32>,
) -> InstallerResult<()> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    let current_exe = std::env::current_exe().map_err(|e| {
        crate::error::InstallerError::system(format!("Failed resolving current exe: {e}"))
    })?;
    crate::validation::ensure_no_reparse_points(&current_exe)?;

    let cleanup_dir = if crate::elevation::is_process_elevated() {
        // Admin-only `%SystemRoot%\Temp\locops-cleanup-<uuid>` created atomically with a
        // protected Administrators/SYSTEM DACL whenever running elevated.
        let sys_temp = known_system_root_dir().join("Temp");
        crate::validation::ensure_no_reparse_points(&sys_temp)?;
        if !sys_temp.is_dir() {
            std::fs::create_dir_all(&sys_temp).map_err(|e| {
                crate::error::InstallerError::io(format!(
                    "Failed ensuring elevated Temp folder '{}': {e}",
                    sys_temp.display()
                ))
            })?;
            crate::validation::ensure_no_reparse_points(&sys_temp)?;
        }
        let dir = sys_temp.join(format!("locops-cleanup-{}", uuid::Uuid::new_v4()));
        let sddl_w = to_wide_null("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)");
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut sd_size = 0u32;
        // SAFETY: `sddl_w` is NUL-terminated UTF-16 SDDL; `sd` receives a `LocalAlloc` descriptor freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        } == 0
            || sd.is_null()
        {
            return Err(crate::error::InstallerError::system(
                "Failed constructing admin-only SDDL for cleanup directory",
            ));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let dir_w = to_wide_null(&dir.to_string_lossy());
        // SAFETY: Creating directory atomically with admin-only `SECURITY_ATTRIBUTES`.
        let ok = unsafe { CreateDirectoryW(dir_w.as_ptr(), &sa) };
        let err = if ok == 0 {
            // SAFETY: Reading Win32 error immediately after failed `CreateDirectoryW`.
            unsafe { GetLastError() }
        } else {
            0
        };
        // SAFETY: `sd` is a valid non-null descriptor allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe { LocalFree(sd as HLOCAL) };
        if ok == 0 {
            return Err(crate::error::InstallerError::io(format!(
                "Failed creating admin-restricted cleanup dir '{}' (Win32 error {err})",
                dir.display()
            )));
        }
        dir
    } else {
        let restricted = crate::elevation::create_restricted_temp_dir("locops-cleanup-")?;
        let path = restricted.path().to_path_buf();
        // Do not delete on drop — the spawned child handles cleanup on exit
        std::mem::forget(restricted);
        path
    };

    let temp_exe = cleanup_dir.join("locops-cleanup.exe");
    std::fs::copy(&current_exe, &temp_exe).map_err(|e| {
        crate::error::InstallerError::io(format!("Failed staging final cleanup binary: {e}"))
    })?;
    let mut temp_dll: Option<PathBuf> = None;
    if let Some(src_dll) = current_exe.parent().map(|p| p.join("WebView2Loader.dll")) {
        if src_dll.is_file() {
            crate::validation::ensure_no_reparse_points(&src_dll)?;
            let dst_dll = cleanup_dir.join("WebView2Loader.dll");
            std::fs::copy(&src_dll, &dst_dll).map_err(|e| {
                crate::error::InstallerError::io(format!(
                    "Failed staging WebView2Loader.dll for final cleanup: {e}"
                ))
            })?;
            temp_dll = Some(dst_dll);
        }
    }

    let mut cmd = std::process::Command::new(&temp_exe);
    cmd.arg("--finalize-cleanup")
        .arg("--install-dir")
        .arg(install_dir);
    if let Some(pid) = wait_pid.filter(|&p| p > 0) {
        cmd.arg("--wait-pid").arg(pid.to_string());
    }
    cmd.spawn().map_err(|e| {
        crate::error::InstallerError::system(format!("Failed launching final cleanup helper: {e}"))
    })?;

    schedule_file_delete_on_reboot(&temp_exe);
    if let Some(dll_path) = temp_dll {
        schedule_file_delete_on_reboot(&dll_path);
    }
    schedule_file_delete_on_reboot(&cleanup_dir);
    Ok(())
}

pub fn schedule_file_delete_on_reboot(path: &Path) {
    let path_w = to_wide_null(&path.to_string_lossy());
    // SAFETY: Valid UTF-16 file path marked for OS deletion on reboot.
    unsafe {
        let _ = MoveFileExW(
            path_w.as_ptr(),
            std::ptr::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        );
    }
}

pub fn schedule_temp_self_cleanup_on_exit() {
    if let Ok(exe) = std::env::current_exe() {
        let is_temp_cleanup = exe
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("locops-cleanup-"));
        if !is_temp_cleanup {
            return;
        }
        let exe_w = to_wide_null(&exe.to_string_lossy());
        // SAFETY: Valid UTF-16 self temp copy path marked for OS cleanup after process exit.
        unsafe {
            let _ = MoveFileExW(
                exe_w.as_ptr(),
                std::ptr::null(),
                MOVEFILE_DELAY_UNTIL_REBOOT,
            );
            if let Some(parent) = exe.parent() {
                let parent_w = to_wide_null(&parent.to_string_lossy());
                let _ = MoveFileExW(
                    parent_w.as_ptr(),
                    std::ptr::null(),
                    MOVEFILE_DELAY_UNTIL_REBOOT,
                );
            }
        }
    }
}
