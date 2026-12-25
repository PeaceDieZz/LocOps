use super::win32_shared::*;
use super::*;

#[must_use]
pub fn is_caddy_service_installed() -> bool {
    let svc_w = to_wide_null(CADDY_SERVICE_NAME);
    // SAFETY: Opening read-only SCM status handle and closing all handles.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_STATUS);
        let exists = !svc.is_null();
        if exists {
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        exists
    }
}

#[must_use]
pub fn is_caddy_service_running() -> bool {
    let svc_w = to_wide_null(CADDY_SERVICE_NAME);
    // SAFETY: Querying `locops-caddy` state cleanly.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
        }
        let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return false;
        }
        let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&raw mut ssp).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        ok != 0 && ssp.dwCurrentState != SERVICE_STOPPED
    }
}

pub fn stop_caddy_service_sync() -> InstallerResult<bool> {
    let svc_w = to_wide_null(CADDY_SERVICE_NAME);
    // SAFETY: Querying and stopping `locops-caddy` synchronously via SCM.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(crate::error::InstallerError::system(
                "Failed connecting to Windows Service Control Manager",
            ));
        }
        let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(false);
            }
            return Err(crate::error::InstallerError::system(format!(
                "Failed opening service '{CADDY_SERVICE_NAME}' (code {err})"
            )));
        }

        let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed = 0u32;
        let ok_q = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&raw mut ssp).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        if ok_q != 0 && ssp.dwCurrentState == SERVICE_STOPPED {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return Ok(false);
        }

        let mut status: SERVICE_STATUS = std::mem::zeroed();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while std::time::Instant::now() < deadline {
            let ok_poll = QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&raw mut ssp).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            );
            if ok_poll != 0 && ssp.dwCurrentState == SERVICE_STOPPED {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Ok(true);
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        Err(crate::error::InstallerError::system(
            "Timed out waiting for locops-caddy service to stop",
        ))
    }
}

pub fn install_or_update_caddy_service(
    install_dir: &Path,
    start_after: bool,
) -> InstallerResult<()> {
    ensure_admin_only_ancestors_for_service(install_dir)?;
    let caddy_exe = install_dir.join("caddy").join("caddy.exe");
    let bootstrap_json = install_dir.join("caddy").join("caddy.bootstrap.json");
    if !caddy_exe.is_file() {
        return Err(crate::error::InstallerError::io(format!(
            "Cannot register service: missing '{}'",
            caddy_exe.display()
        )));
    }

    let cmd_line = format!(
        "\"{}\" run --config \"{}\" --resume",
        caddy_exe.display(),
        bootstrap_json.display()
    );
    let svc_w = to_wide_null(CADDY_SERVICE_NAME);
    let disp_w = to_wide_null(CADDY_SERVICE_DISPLAY);
    let bin_w = to_wide_null(&cmd_line);

    // SAFETY: Creating/updating `locops-caddy` Windows service with validated quoted paths.
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT,
        );
        if scm.is_null() {
            return Err(crate::error::InstallerError::system(format!(
                "Failed opening SCM to register service (code {})",
                GetLastError()
            )));
        }

        let existing = OpenServiceW(
            scm,
            svc_w.as_ptr(),
            SERVICE_ALL_ACCESS | SERVICE_CHANGE_CONFIG,
        );
        let svc = if existing.is_null() {
            let created = CreateServiceW(
                scm,
                svc_w.as_ptr(),
                disp_w.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            );
            if created.is_null() {
                let err = GetLastError();
                CloseServiceHandle(scm);
                return Err(crate::error::InstallerError::system(format!(
                    "CreateServiceW('{CADDY_SERVICE_NAME}') failed (code {err})"
                )));
            }
            created
        } else {
            let ok_cfg = ChangeServiceConfigW(
                existing,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                bin_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                disp_w.as_ptr(),
            );
            if ok_cfg == 0 {
                let err = GetLastError();
                CloseServiceHandle(existing);
                CloseServiceHandle(scm);
                return Err(crate::error::InstallerError::system(format!(
                    "ChangeServiceConfigW('{CADDY_SERVICE_NAME}') failed (code {err})"
                )));
            }
            existing
        };

        if start_after {
            let ok_start = StartServiceW(svc, 0, std::ptr::null());
            if ok_start == 0 {
                let err = GetLastError();
                // ERROR_SERVICE_ALREADY_RUNNING = 1056
                if err != 1056 {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return Err(crate::error::InstallerError::system(format!(
                        "StartServiceW('{CADDY_SERVICE_NAME}') failed (code {err})"
                    )));
                }
            }
        }

        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}

pub fn start_caddy_service_if_present() -> InstallerResult<()> {
    let svc_w = to_wide_null(CADDY_SERVICE_NAME);
    // SAFETY: Starting `locops-caddy` if installed.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(crate::error::InstallerError::system(
                "Failed opening SCM to start locops-caddy",
            ));
        }
        let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Ok(());
        }
        let ok = StartServiceW(svc, 0, std::ptr::null());
        if ok == 0 {
            let err = GetLastError();
            if err != 1056 {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Err(crate::error::InstallerError::system(format!(
                    "Failed restarting locops-caddy service (code {err})"
                )));
            }
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    Ok(())
}

pub fn remove_caddy_service_sync() -> InstallerResult<()> {
    let _ = stop_caddy_service_sync()?;
    let svc_w = to_wide_null(CADDY_SERVICE_NAME);
    // SAFETY: Deleting `locops-caddy` service via SCM.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(crate::error::InstallerError::system(
                "Failed opening SCM to remove locops-caddy",
            ));
        }
        let svc = OpenServiceW(scm, svc_w.as_ptr(), SERVICE_ALL_ACCESS);
        if svc.is_null() {
            let err = GetLastError();
            CloseServiceHandle(scm);
            if err == ERROR_SERVICE_DOES_NOT_EXIST {
                return Ok(());
            }
            return Err(crate::error::InstallerError::system(format!(
                "Failed opening locops-caddy for deletion (code {err})"
            )));
        }
        let ok = DeleteService(svc);
        let err = if ok == 0 { GetLastError() } else { 0 };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 && err != ERROR_SERVICE_DOES_NOT_EXIST && err != ERROR_SERVICE_MARKED_FOR_DELETE
        {
            return Err(crate::error::InstallerError::system(format!(
                "DeleteService('{CADDY_SERVICE_NAME}') failed (code {err})"
            )));
        }
    }
    Ok(())
}
