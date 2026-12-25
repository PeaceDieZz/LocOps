//! Dynamic System32-only DLL loader for `version.dll`, `crypt32.dll`, `wintrust.dll`,
//! and `winhttp.dll`. Eliminates non-KnownDLL static IAT imports from elevated/setup PEs
//! so the Windows loader never resolves them prior to `SetDefaultDllDirectories`.

use std::ffi::c_void;
use std::sync::OnceLock;

use windows_sys::core::{BOOL, GUID, PCSTR, PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{GetLastError, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};

fn load_system32_dll(name: &str) -> Result<HMODULE, String> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16 and `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts
    // resolution strictly to `%SystemRoot%\System32`.
    let module = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        // SAFETY: Querying Win32 error immediately after failed `LoadLibraryExW` on the same thread.
        let err = unsafe { GetLastError() };
        return Err(format!(
            "Failed loading System32 DLL '{name}' (Win32 error {err})"
        ));
    }
    Ok(module)
}

unsafe fn resolve_proc<T: Copy>(
    module: HMODULE,
    dll_name: &str,
    proc_name: &'static [u8],
) -> Result<T, String> {
    debug_assert!(proc_name.ends_with(b"\0"));
    debug_assert_eq!(
        std::mem::size_of::<T>(),
        std::mem::size_of::<*const c_void>()
    );
    let sym = GetProcAddress(module, proc_name.as_ptr());
    let Some(func) = sym else {
        let err = GetLastError();
        let sym_str = String::from_utf8_lossy(proc_name.strip_suffix(b"\0").unwrap_or(proc_name));
        return Err(format!(
            "Failed resolving '{dll_name}!{sym_str}' (Win32 error {err})"
        ));
    };
    Ok(std::mem::transmute_copy(&func))
}

pub(crate) mod version {
    use super::*;

    type FnGetFileVersionInfoSizeW = unsafe extern "system" fn(PCWSTR, *mut u32) -> u32;
    type FnGetFileVersionInfoW = unsafe extern "system" fn(PCWSTR, u32, u32, *mut c_void) -> BOOL;
    type FnVerQueryValueW =
        unsafe extern "system" fn(*const c_void, PCWSTR, *mut *mut c_void, *mut u32) -> BOOL;

    struct Table {
        get_file_version_info_size_w: FnGetFileVersionInfoSizeW,
        get_file_version_info_w: FnGetFileVersionInfoW,
        ver_query_value_w: FnVerQueryValueW,
    }

    static TABLE: OnceLock<Result<Table, String>> = OnceLock::new();

    fn table() -> Result<&'static Table, String> {
        let res = TABLE.get_or_init(|| {
            let dll = load_system32_dll("version.dll")?;
            // SAFETY: Exact Win32 `version.dll` signatures matching `windows_sys` 0.61.
            unsafe {
                Ok(Table {
                    get_file_version_info_size_w: resolve_proc(
                        dll,
                        "version.dll",
                        b"GetFileVersionInfoSizeW\0",
                    )?,
                    get_file_version_info_w: resolve_proc(
                        dll,
                        "version.dll",
                        b"GetFileVersionInfoW\0",
                    )?,
                    ver_query_value_w: resolve_proc(dll, "version.dll", b"VerQueryValueW\0")?,
                })
            }
        });
        res.as_ref().map_err(Clone::clone)
    }

    pub unsafe fn get_file_version_info_size_w(filename: PCWSTR, handle: *mut u32) -> Option<u32> {
        let t = table().ok()?;
        Some((t.get_file_version_info_size_w)(filename, handle))
    }

    pub unsafe fn get_file_version_info_w(
        filename: PCWSTR,
        handle: u32,
        len: u32,
        data: *mut c_void,
    ) -> BOOL {
        match table() {
            Ok(t) => (t.get_file_version_info_w)(filename, handle, len, data),
            Err(_) => 0,
        }
    }

    pub unsafe fn ver_query_value_w(
        block: *const c_void,
        sub_block: PCWSTR,
        buffer: *mut *mut c_void,
        len: *mut u32,
    ) -> BOOL {
        match table() {
            Ok(t) => (t.ver_query_value_w)(block, sub_block, buffer, len),
            Err(_) => 0,
        }
    }
}

pub(crate) mod crypt32 {
    use super::*;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CHAIN_CONTEXT, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_STATUS, CERT_CONTEXT,
        CERT_OPEN_STORE_FLAGS, CERT_QUERY_ENCODING_TYPE, HCERTSTORE, HCRYPTPROV_LEGACY,
    };

    type FnCertOpenStore = unsafe extern "system" fn(
        PCSTR,
        CERT_QUERY_ENCODING_TYPE,
        HCRYPTPROV_LEGACY,
        CERT_OPEN_STORE_FLAGS,
        *const c_void,
    ) -> HCERTSTORE;
    type FnCertCloseStore = unsafe extern "system" fn(HCERTSTORE, u32) -> BOOL;
    type FnCertEnumCertificatesInStore =
        unsafe extern "system" fn(HCERTSTORE, *const CERT_CONTEXT) -> *mut CERT_CONTEXT;
    type FnCertDeleteCertificateFromStore = unsafe extern "system" fn(*const CERT_CONTEXT) -> BOOL;
    type FnCertDuplicateCertificateContext =
        unsafe extern "system" fn(*const CERT_CONTEXT) -> *mut CERT_CONTEXT;
    type FnCertFreeCertificateContext = unsafe extern "system" fn(*const CERT_CONTEXT) -> BOOL;
    type FnCertGetNameStringW =
        unsafe extern "system" fn(*const CERT_CONTEXT, u32, u32, *const c_void, PWSTR, u32) -> u32;
    type FnCertVerifyCertificateChainPolicy = unsafe extern "system" fn(
        PCSTR,
        *const CERT_CHAIN_CONTEXT,
        *const CERT_CHAIN_POLICY_PARA,
        *mut CERT_CHAIN_POLICY_STATUS,
    ) -> BOOL;

    struct Table {
        cert_open_store: FnCertOpenStore,
        cert_close_store: FnCertCloseStore,
        cert_enum_certificates_in_store: FnCertEnumCertificatesInStore,
        cert_delete_certificate_from_store: FnCertDeleteCertificateFromStore,
        cert_duplicate_certificate_context: FnCertDuplicateCertificateContext,
        cert_free_certificate_context: FnCertFreeCertificateContext,
        cert_get_name_string_w: FnCertGetNameStringW,
        cert_verify_certificate_chain_policy: FnCertVerifyCertificateChainPolicy,
    }

    static TABLE: OnceLock<Result<Table, String>> = OnceLock::new();

    fn table() -> Result<&'static Table, String> {
        let res = TABLE.get_or_init(|| {
            let dll = load_system32_dll("crypt32.dll")?;
            // SAFETY: Exact Win32 `crypt32.dll` signatures matching `windows_sys` 0.61.
            unsafe {
                Ok(Table {
                    cert_open_store: resolve_proc(dll, "crypt32.dll", b"CertOpenStore\0")?,
                    cert_close_store: resolve_proc(dll, "crypt32.dll", b"CertCloseStore\0")?,
                    cert_enum_certificates_in_store: resolve_proc(
                        dll,
                        "crypt32.dll",
                        b"CertEnumCertificatesInStore\0",
                    )?,
                    cert_delete_certificate_from_store: resolve_proc(
                        dll,
                        "crypt32.dll",
                        b"CertDeleteCertificateFromStore\0",
                    )?,
                    cert_duplicate_certificate_context: resolve_proc(
                        dll,
                        "crypt32.dll",
                        b"CertDuplicateCertificateContext\0",
                    )?,
                    cert_free_certificate_context: resolve_proc(
                        dll,
                        "crypt32.dll",
                        b"CertFreeCertificateContext\0",
                    )?,
                    cert_get_name_string_w: resolve_proc(
                        dll,
                        "crypt32.dll",
                        b"CertGetNameStringW\0",
                    )?,
                    cert_verify_certificate_chain_policy: resolve_proc(
                        dll,
                        "crypt32.dll",
                        b"CertVerifyCertificateChainPolicy\0",
                    )?,
                })
            }
        });
        res.as_ref().map_err(Clone::clone)
    }

    pub unsafe fn cert_open_store(
        provider: PCSTR,
        encoding_type: CERT_QUERY_ENCODING_TYPE,
        crypt_prov: HCRYPTPROV_LEGACY,
        flags: CERT_OPEN_STORE_FLAGS,
        para: *const c_void,
    ) -> HCERTSTORE {
        match table() {
            Ok(t) => (t.cert_open_store)(provider, encoding_type, crypt_prov, flags, para),
            Err(_) => std::ptr::null_mut(),
        }
    }

    pub unsafe fn cert_close_store(store: HCERTSTORE, flags: u32) -> BOOL {
        match table() {
            Ok(t) => (t.cert_close_store)(store, flags),
            Err(_) => 0,
        }
    }

    pub unsafe fn cert_enum_certificates_in_store(
        store: HCERTSTORE,
        prev: *const CERT_CONTEXT,
    ) -> *mut CERT_CONTEXT {
        match table() {
            Ok(t) => (t.cert_enum_certificates_in_store)(store, prev),
            Err(_) => std::ptr::null_mut(),
        }
    }

    pub unsafe fn cert_delete_certificate_from_store(cert: *const CERT_CONTEXT) -> BOOL {
        match table() {
            Ok(t) => (t.cert_delete_certificate_from_store)(cert),
            Err(_) => 0,
        }
    }

    pub unsafe fn cert_duplicate_certificate_context(
        cert: *const CERT_CONTEXT,
    ) -> *mut CERT_CONTEXT {
        match table() {
            Ok(t) => (t.cert_duplicate_certificate_context)(cert),
            Err(_) => std::ptr::null_mut(),
        }
    }

    pub unsafe fn cert_free_certificate_context(cert: *const CERT_CONTEXT) -> BOOL {
        match table() {
            Ok(t) => (t.cert_free_certificate_context)(cert),
            Err(_) => 0,
        }
    }

    pub unsafe fn cert_get_name_string_w(
        cert: *const CERT_CONTEXT,
        dw_type: u32,
        flags: u32,
        type_para: *const c_void,
        name_string: PWSTR,
        cch_name_string: u32,
    ) -> u32 {
        match table() {
            Ok(t) => (t.cert_get_name_string_w)(
                cert,
                dw_type,
                flags,
                type_para,
                name_string,
                cch_name_string,
            ),
            Err(_) => 0,
        }
    }

    pub unsafe fn cert_verify_certificate_chain_policy(
        policy_oid: PCSTR,
        chain_context: *const CERT_CHAIN_CONTEXT,
        policy_para: *const CERT_CHAIN_POLICY_PARA,
        policy_status: *mut CERT_CHAIN_POLICY_STATUS,
    ) -> Result<BOOL, String> {
        let t = table()?;
        Ok((t.cert_verify_certificate_chain_policy)(
            policy_oid,
            chain_context,
            policy_para,
            policy_status,
        ))
    }
}

pub(crate) mod wintrust {
    use super::*;
    use windows_sys::Win32::Foundation::{HANDLE, HWND};
    use windows_sys::Win32::Security::WinTrust::{
        CRYPT_PROVIDER_CERT, CRYPT_PROVIDER_DATA, CRYPT_PROVIDER_SGNR,
    };

    type FnWinVerifyTrust = unsafe extern "system" fn(HWND, *mut GUID, *mut c_void) -> i32;
    type FnWTHelperProvDataFromStateData =
        unsafe extern "system" fn(HANDLE) -> *mut CRYPT_PROVIDER_DATA;
    type FnWTHelperGetProvSignerFromChain = unsafe extern "system" fn(
        *mut CRYPT_PROVIDER_DATA,
        u32,
        BOOL,
        u32,
    )
        -> *mut CRYPT_PROVIDER_SGNR;
    type FnWTHelperGetProvCertFromChain =
        unsafe extern "system" fn(*mut CRYPT_PROVIDER_SGNR, u32) -> *mut CRYPT_PROVIDER_CERT;

    struct Table {
        win_verify_trust: FnWinVerifyTrust,
        wt_helper_prov_data_from_state_data: FnWTHelperProvDataFromStateData,
        wt_helper_get_prov_signer_from_chain: FnWTHelperGetProvSignerFromChain,
        wt_helper_get_prov_cert_from_chain: FnWTHelperGetProvCertFromChain,
    }

    static TABLE: OnceLock<Result<Table, String>> = OnceLock::new();

    fn table() -> Result<&'static Table, String> {
        let res = TABLE.get_or_init(|| {
            let dll = load_system32_dll("wintrust.dll")?;
            // SAFETY: Exact Win32 `wintrust.dll` signatures matching `windows_sys` 0.61.
            unsafe {
                Ok(Table {
                    win_verify_trust: resolve_proc(dll, "wintrust.dll", b"WinVerifyTrust\0")?,
                    wt_helper_prov_data_from_state_data: resolve_proc(
                        dll,
                        "wintrust.dll",
                        b"WTHelperProvDataFromStateData\0",
                    )?,
                    wt_helper_get_prov_signer_from_chain: resolve_proc(
                        dll,
                        "wintrust.dll",
                        b"WTHelperGetProvSignerFromChain\0",
                    )?,
                    wt_helper_get_prov_cert_from_chain: resolve_proc(
                        dll,
                        "wintrust.dll",
                        b"WTHelperGetProvCertFromChain\0",
                    )?,
                })
            }
        });
        res.as_ref().map_err(Clone::clone)
    }

    pub unsafe fn win_verify_trust(
        hwnd: HWND,
        action_id: *mut GUID,
        wvt_data: *mut c_void,
    ) -> Result<i32, String> {
        let t = table()?;
        Ok((t.win_verify_trust)(hwnd, action_id, wvt_data))
    }

    pub unsafe fn wt_helper_prov_data_from_state_data(
        state_data: HANDLE,
    ) -> Result<*mut CRYPT_PROVIDER_DATA, String> {
        let t = table()?;
        Ok((t.wt_helper_prov_data_from_state_data)(state_data))
    }

    pub unsafe fn wt_helper_get_prov_signer_from_chain(
        prov_data: *mut CRYPT_PROVIDER_DATA,
        idx_signer: u32,
        counter_signer: BOOL,
        idx_counter_signer: u32,
    ) -> Result<*mut CRYPT_PROVIDER_SGNR, String> {
        let t = table()?;
        Ok((t.wt_helper_get_prov_signer_from_chain)(
            prov_data,
            idx_signer,
            counter_signer,
            idx_counter_signer,
        ))
    }

    pub unsafe fn wt_helper_get_prov_cert_from_chain(
        sgnr: *mut CRYPT_PROVIDER_SGNR,
        idx_cert: u32,
    ) -> Result<*mut CRYPT_PROVIDER_CERT, String> {
        let t = table()?;
        Ok((t.wt_helper_get_prov_cert_from_chain)(sgnr, idx_cert))
    }
}

pub(crate) mod winhttp {
    use super::*;
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE, WINHTTP_OPEN_REQUEST_FLAGS,
    };

    type FnWinHttpOpen =
        unsafe extern "system" fn(PCWSTR, WINHTTP_ACCESS_TYPE, PCWSTR, PCWSTR, u32) -> *mut c_void;
    type FnWinHttpCloseHandle = unsafe extern "system" fn(*mut c_void) -> BOOL;
    type FnWinHttpConnect = unsafe extern "system" fn(*mut c_void, PCWSTR, u16, u32) -> *mut c_void;
    type FnWinHttpOpenRequest = unsafe extern "system" fn(
        *mut c_void,
        PCWSTR,
        PCWSTR,
        PCWSTR,
        PCWSTR,
        *const PCWSTR,
        WINHTTP_OPEN_REQUEST_FLAGS,
    ) -> *mut c_void;
    type FnWinHttpSetOption =
        unsafe extern "system" fn(*const c_void, u32, *const c_void, u32) -> BOOL;
    type FnWinHttpSetTimeouts = unsafe extern "system" fn(*mut c_void, i32, i32, i32, i32) -> BOOL;
    type FnWinHttpSendRequest =
        unsafe extern "system" fn(*mut c_void, PCWSTR, u32, *const c_void, u32, u32, usize) -> BOOL;
    type FnWinHttpReceiveResponse = unsafe extern "system" fn(*mut c_void, *mut c_void) -> BOOL;
    type FnWinHttpQueryHeaders = unsafe extern "system" fn(
        *mut c_void,
        u32,
        PCWSTR,
        *mut c_void,
        *mut u32,
        *mut u32,
    ) -> BOOL;
    type FnWinHttpReadData =
        unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32) -> BOOL;

    struct Table {
        open: FnWinHttpOpen,
        close_handle: FnWinHttpCloseHandle,
        connect: FnWinHttpConnect,
        open_request: FnWinHttpOpenRequest,
        set_option: FnWinHttpSetOption,
        set_timeouts: FnWinHttpSetTimeouts,
        send_request: FnWinHttpSendRequest,
        receive_response: FnWinHttpReceiveResponse,
        query_headers: FnWinHttpQueryHeaders,
        read_data: FnWinHttpReadData,
    }

    static TABLE: OnceLock<Result<Table, String>> = OnceLock::new();

    fn table() -> Result<&'static Table, String> {
        let res = TABLE.get_or_init(|| {
            let dll = load_system32_dll("winhttp.dll")?;
            // SAFETY: Exact Win32 `winhttp.dll` signatures matching `windows_sys` 0.61.
            unsafe {
                Ok(Table {
                    open: resolve_proc(dll, "winhttp.dll", b"WinHttpOpen\0")?,
                    close_handle: resolve_proc(dll, "winhttp.dll", b"WinHttpCloseHandle\0")?,
                    connect: resolve_proc(dll, "winhttp.dll", b"WinHttpConnect\0")?,
                    open_request: resolve_proc(dll, "winhttp.dll", b"WinHttpOpenRequest\0")?,
                    set_option: resolve_proc(dll, "winhttp.dll", b"WinHttpSetOption\0")?,
                    set_timeouts: resolve_proc(dll, "winhttp.dll", b"WinHttpSetTimeouts\0")?,
                    send_request: resolve_proc(dll, "winhttp.dll", b"WinHttpSendRequest\0")?,
                    receive_response: resolve_proc(
                        dll,
                        "winhttp.dll",
                        b"WinHttpReceiveResponse\0",
                    )?,
                    query_headers: resolve_proc(dll, "winhttp.dll", b"WinHttpQueryHeaders\0")?,
                    read_data: resolve_proc(dll, "winhttp.dll", b"WinHttpReadData\0")?,
                })
            }
        });
        res.as_ref().map_err(Clone::clone)
    }

    pub unsafe fn winhttp_open(
        agent: PCWSTR,
        access_type: WINHTTP_ACCESS_TYPE,
        proxy: PCWSTR,
        proxy_bypass: PCWSTR,
        flags: u32,
    ) -> Result<*mut c_void, String> {
        let t = table()?;
        Ok((t.open)(agent, access_type, proxy, proxy_bypass, flags))
    }

    pub unsafe fn winhttp_close_handle(handle: *mut c_void) -> BOOL {
        match table() {
            Ok(t) => (t.close_handle)(handle),
            Err(_) => 0,
        }
    }

    pub unsafe fn winhttp_connect(
        session: *mut c_void,
        server_name: PCWSTR,
        port: u16,
        reserved: u32,
    ) -> Result<*mut c_void, String> {
        let t = table()?;
        Ok((t.connect)(session, server_name, port, reserved))
    }

    pub unsafe fn winhttp_open_request(
        connect: *mut c_void,
        verb: PCWSTR,
        object_name: PCWSTR,
        version: PCWSTR,
        referrer: PCWSTR,
        accept_types: *const PCWSTR,
        flags: WINHTTP_OPEN_REQUEST_FLAGS,
    ) -> Result<*mut c_void, String> {
        let t = table()?;
        Ok((t.open_request)(
            connect,
            verb,
            object_name,
            version,
            referrer,
            accept_types,
            flags,
        ))
    }

    pub unsafe fn winhttp_set_option(
        handle: *const c_void,
        option: u32,
        buffer: *const c_void,
        buffer_len: u32,
    ) -> Result<BOOL, String> {
        let t = table()?;
        Ok((t.set_option)(handle, option, buffer, buffer_len))
    }

    pub unsafe fn winhttp_set_timeouts(
        handle: *mut c_void,
        resolve_ms: i32,
        connect_ms: i32,
        send_ms: i32,
        receive_ms: i32,
    ) -> Result<BOOL, String> {
        let t = table()?;
        Ok((t.set_timeouts)(
            handle, resolve_ms, connect_ms, send_ms, receive_ms,
        ))
    }

    pub unsafe fn winhttp_send_request(
        request: *mut c_void,
        headers: PCWSTR,
        headers_len: u32,
        optional: *const c_void,
        optional_len: u32,
        total_len: u32,
        context: usize,
    ) -> Result<BOOL, String> {
        let t = table()?;
        Ok((t.send_request)(
            request,
            headers,
            headers_len,
            optional,
            optional_len,
            total_len,
            context,
        ))
    }

    pub unsafe fn winhttp_receive_response(
        request: *mut c_void,
        reserved: *mut c_void,
    ) -> Result<BOOL, String> {
        let t = table()?;
        Ok((t.receive_response)(request, reserved))
    }

    pub unsafe fn winhttp_query_headers(
        request: *mut c_void,
        info_level: u32,
        name: PCWSTR,
        buffer: *mut c_void,
        buffer_len: *mut u32,
        index: *mut u32,
    ) -> Result<BOOL, String> {
        let t = table()?;
        Ok((t.query_headers)(
            request, info_level, name, buffer, buffer_len, index,
        ))
    }

    pub unsafe fn winhttp_read_data(
        request: *mut c_void,
        buffer: *mut c_void,
        bytes_to_read: u32,
        bytes_read: *mut u32,
    ) -> Result<BOOL, String> {
        let t = table()?;
        Ok((t.read_data)(request, buffer, bytes_to_read, bytes_read))
    }
}
