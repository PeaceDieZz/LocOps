use super::win32_shared::*;
use super::*;

pub fn apply_admin_protected_program_dacl(dir: &Path) -> InstallerResult<()> {
    crate::validation::ensure_no_reparse_points(dir)?;
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| {
            crate::error::InstallerError::io(format!(
                "Failed creating protected directory '{}': {e}",
                dir.display()
            ))
        })?;
        crate::validation::ensure_no_reparse_points(dir)?;
    }
    apply_admin_protected_program_dacl_existing(dir)
}

pub fn apply_admin_protected_program_dacl_existing(path: &Path) -> InstallerResult<()> {
    crate::validation::ensure_no_reparse_points(path)?;
    // Protected DACL + Owner: Built-in Administrators owner (`S-1-5-32-544`),
    // Built-in Administrators + SYSTEM Full Control; Users & Authenticated Users Read+Execute.
    let sddl_w = to_wide_null(PROTECTED_PROGRAM_DIR_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut sd_size = 0u32;
    // SAFETY: `sddl_w` is NUL-terminated UTF-16 SDDL; `sd` receives a `LocalAlloc` buffer freed below.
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
        // SAFETY: Querying Win32 error immediately after failed SDDL conversion.
        let err_code = unsafe { GetLastError() };
        return Err(crate::error::InstallerError::system(format!(
            "Failed constructing protected program directory SDDL (code {err_code})"
        )));
    }

    let admin_sid_w = to_wide_null("S-1-5-32-544");
    let mut admin_sid: PSID = std::ptr::null_mut();
    // SAFETY: `admin_sid_w` is NUL-terminated UTF-16; `admin_sid` receives a `LocalAlloc` SID freed below.
    if unsafe { ConvertStringSidToSidW(admin_sid_w.as_ptr(), &mut admin_sid) } == 0
        || admin_sid.is_null()
    {
        // SAFETY: Querying Win32 error immediately after failed SID conversion and freeing `sd`.
        let err_code = unsafe { GetLastError() };
        // SAFETY: `sd` is non-null from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe { LocalFree(sd as HLOCAL) };
        return Err(crate::error::InstallerError::system(format!(
            "Failed resolving Administrators SID for ACL ownership (code {err_code})"
        )));
    }

    let mut dacl_present = 0i32;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = 0i32;
    // SAFETY: `sd` is an initialized security descriptor; reading its embedded DACL pointer.
    let ok_dacl =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    if ok_dacl == 0 || dacl_present == 0 || dacl.is_null() {
        // SAFETY: Both `admin_sid` and `sd` are non-null `LocalAlloc` pointers.
        unsafe {
            LocalFree(admin_sid as HLOCAL);
            LocalFree(sd as HLOCAL);
        }
        return Err(crate::error::InstallerError::system(
            "Protected program SDDL descriptor is missing DACL",
        ));
    }

    let mut path_w = to_wide_null(&path.to_string_lossy());
    // SAFETY: `path_w`, `admin_sid`, and `dacl` are valid for the synchronous `SetNamedSecurityInfoW` call.
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION
                | DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION,
            admin_sid,
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    // SAFETY: Freeing `LocalAlloc` handles allocated above.
    unsafe {
        LocalFree(admin_sid as HLOCAL);
        LocalFree(sd as HLOCAL);
    }
    if rc != 0 {
        return Err(crate::error::InstallerError::system(format!(
            "Failed applying administrator-protected ACL on '{}' (code {rc})",
            path.display()
        )));
    }
    Ok(())
}

pub fn ensure_admin_only_ancestors_for_service(install_dir: &Path) -> InstallerResult<()> {
    use std::ffi::c_void;

    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
    const FILE_DELETE_CHILD: u32 = 0x0040;
    const DELETE_MASK: u32 = 0x0001_0000;
    const WRITE_DAC_MASK: u32 = 0x0004_0000;
    const WRITE_OWNER_MASK: u32 = 0x0008_0000;
    const GENERIC_WRITE_MASK: u32 = 0x4000_0000;
    const GENERIC_ALL_MASK: u32 = 0x1000_0000;

    crate::validation::ensure_no_reparse_points(install_dir)?;

    let mut ancestor = install_dir.parent();
    while let Some(dir) = ancestor {
        if dir.as_os_str().is_empty() {
            break;
        }
        if !dir.exists() {
            ancestor = dir.parent();
            continue;
        }

        let is_drive_root = dir.parent().is_none();
        let dir_w = to_wide_null(&dir.to_string_lossy());
        let mut needed = 0u32;
        // SAFETY: Probing required security descriptor byte size for ancestor directory `dir_w`.
        unsafe {
            GetFileSecurityW(
                dir_w.as_ptr(),
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 {
            return Err(crate::error::InstallerError::system(format!(
                "Failed inspecting ancestor permissions on '{}'",
                dir.display()
            )));
        }
        let mut sd_buf = vec![0u8; needed as usize];
        // SAFETY: `sd_buf` is sized to `needed` bytes for receiving `SECURITY_DESCRIPTOR`.
        if unsafe {
            GetFileSecurityW(
                dir_w.as_ptr(),
                DACL_SECURITY_INFORMATION,
                sd_buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(crate::error::InstallerError::system(format!(
                "Failed reading ancestor ACL on '{}'",
                dir.display()
            )));
        }

        let sd = sd_buf.as_mut_ptr().cast::<c_void>() as PSECURITY_DESCRIPTOR;
        let mut dacl_present = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        // SAFETY: `sd` is an initialized self-relative descriptor; `dacl` borrows inside `sd_buf`.
        if unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        } == 0
            || dacl_present == 0
            || dacl.is_null()
        {
            return Err(crate::error::InstallerError::validation(format!(
                "Cannot install locops-caddy Windows service under '{}' because ancestor '{}' lacks an explicit DACL",
                install_dir.display(),
                dir.display()
            )));
        }

        let mut acl_info = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        // SAFETY: Reading `ACL_SIZE_INFORMATION` for valid non-null `dacl` in `sd_buf`.
        if unsafe {
            GetAclInformation(
                dacl,
                (&raw mut acl_info).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(crate::error::InstallerError::system(format!(
                "Failed inspecting ancestor ACL entries on '{}'",
                dir.display()
            )));
        }

        let mut forbidden_mask = FILE_DELETE_CHILD
            | DELETE_MASK
            | WRITE_DAC_MASK
            | WRITE_OWNER_MASK
            | GENERIC_WRITE_MASK
            | GENERIC_ALL_MASK;
        if !is_drive_root {
            forbidden_mask |= FILE_WRITE_DATA | FILE_ADD_SUBDIRECTORY;
        }

        for idx in 0..acl_info.AceCount {
            let mut ace_ptr: *mut c_void = std::ptr::null_mut();
            // SAFETY: `idx < acl_info.AceCount`; `ace_ptr` points inside `dacl` in `sd_buf`.
            if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                continue;
            }
            // SAFETY: Inspecting leading `ACE_HEADER`; `SidStart` is accessed only after verifying `AceType == 0`.
            let ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
            // Only inspect effective Allow ACEs on the ancestor itself (skip INHERIT_ONLY_ACE).
            if ace.Header.AceType != 0 || (u32::from(ace.Header.AceFlags) & INHERIT_ONLY_ACE) != 0 {
                continue;
            }
            let sid_ptr = (&raw const ace.SidStart) as PSID;
            // SAFETY: `sid_ptr` points to the trailing SID field of the allow ACE.
            let broad_non_admin = unsafe {
                IsWellKnownSid(sid_ptr, WinWorldSid) != 0
                    || IsWellKnownSid(sid_ptr, WinAuthenticatedUserSid) != 0
                    || IsWellKnownSid(sid_ptr, WinBuiltinUsersSid) != 0
            };
            if broad_non_admin && (ace.Mask & forbidden_mask) != 0 {
                return Err(crate::error::InstallerError::validation(format!(
                    "Cannot install locops-caddy Windows service under '{}': parent folder '{}' permits non-administrator write/rename/delete access. Use Program Files or another administrator-restricted folder.",
                    install_dir.display(),
                    dir.display()
                )));
            }
        }

        ancestor = dir.parent();
    }
    Ok(())
}
