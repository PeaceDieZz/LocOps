struct TauriBuildLock(std::path::PathBuf);

impl Drop for TauriBuildLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Serializes concurrent `tauri_build::try_build` calls across workspace Tauri crates so
/// shared profile outputs (`WebView2Loader.dll`) do not trigger sharing violations or duplicate
/// `cargo:rustc-link-arg-bins=.../libresource.a` emissions on retry.
fn acquire_tauri_build_lock() -> Option<TauriBuildLock> {
    let out_dir = std::env::var_os("OUT_DIR").map(std::path::PathBuf::from)?;
    let profile_dir = out_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap_or(&out_dir);
    let lock_path = profile_dir.join(".locops-tauri-build.lock");

    for _ in 0..300 {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(_) => return Some(TauriBuildLock(lock_path)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = std::fs::metadata(&lock_path) {
                    let is_stale = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > std::time::Duration::from_secs(60));
                    if is_stale {
                        let _ = std::fs::remove_file(&lock_path);
                        continue;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(_) => return None,
        }
    }

    None
}

fn main() {
    if std::env::var_os("CARGO_FEATURE_GUI").is_some() {
        build_tauri_gui();
    } else {
        build_standalone_stub_resources();
    }
}

fn make_tauri_attrs() -> tauri_build::Attributes {
    #[cfg(windows)]
    {
        let mut attrs = tauri_build::Attributes::new();
        let current_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        let local_icon = current_dir.join("icons").join("icon.ico");
        let out_dir = std::env::var_os("OUT_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let temp_icon = out_dir.join("locops_installer_icon.ico");
        if local_icon.exists() {
            let _ = std::fs::copy(&local_icon, &temp_icon);
            if let Some(temp_str) = temp_icon.to_str() {
                attrs = attrs.windows_attributes(
                    tauri_build::WindowsAttributes::new().window_icon_path(temp_str),
                );
            }
        }
        attrs
    }

    #[cfg(not(windows))]
    {
        tauri_build::Attributes::new()
    }
}

fn build_tauri_gui() {
    println!("cargo:rerun-if-env-changed=LOCOPS_REQUIRE_EMBEDDED_UI");
    for rel in [
        "icons/icon.ico",
        "icons/icon.png",
        "icons/32x32.png",
        "icons/128x128.png",
        "icons/128x128@2x.png",
    ] {
        println!("cargo:rerun-if-changed={rel}");
    }

    // Two Tauri crates in the same workspace (`locops-desktop` & `locops-installer`) run
    // `tauri_build::try_build` in parallel and both copy `WebView2Loader.dll`. Serialize them
    // with a profile-level lock so retries never duplicate `cargo:rustc-link-arg-bins`.
    {
        let _tauri_build_lock = acquire_tauri_build_lock();
        if let Err(err) = tauri_build::try_build(make_tauri_attrs()) {
            panic!("failed to run tauri-build for locops-installer: {err}");
        }
    }

    if std::env::var("LOCOPS_REQUIRE_EMBEDDED_UI").as_deref() == Ok("1") && tauri_build::is_dev() {
        panic!(
            "LOCOPS_REQUIRE_EMBEDDED_UI=1 requires `custom-protocol` feature so frontend assets are embedded"
        );
    }

    // Ensure `--lib` unit test executables also receive the Common Controls v6 manifest
    // required by `rfd` / `TaskDialogIndirect` when `gui` feature is enabled.
    #[cfg(windows)]
    {
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
        }
        if let Ok(out_dir) = std::env::var("OUT_DIR") {
            let resource_path = std::path::Path::new(&out_dir).join("libresource.a");
            if resource_path.exists() {
                println!("cargo:rustc-link-arg={}", resource_path.display());
            }
        }
    }
}

fn build_standalone_stub_resources() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=icons/icon.ico");
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
            return;
        }

        let out_dir = std::path::PathBuf::from(
            std::env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"),
        );
        let current_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        let local_icon = current_dir.join("icons").join("icon.ico");
        let temp_icon = out_dir.join("locops_setup_icon.ico");
        let has_icon = local_icon.exists() && std::fs::copy(&local_icon, &temp_icon).is_ok();

        let manifest_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="com.locops.setup" type="win32"/>
  <description>LocOps Setup</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/PM</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
"#;
        std::fs::write(out_dir.join("locops_setup.manifest"), manifest_xml)
            .expect("failed writing locops_setup.manifest");

        let pkg_ver = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
        let mut nums = pkg_ver
            .split(['.', '-', '+'])
            .filter_map(|p| p.parse::<u16>().ok());
        let major = nums.next().unwrap_or(0);
        let minor = nums.next().unwrap_or(0);
        let patch = nums.next().unwrap_or(0);

        let mut rc = String::new();
        if has_icon {
            rc.push_str("1 ICON \"locops_setup_icon.ico\"\n");
        }
        rc.push_str("1 24 \"locops_setup.manifest\"\n");
        rc.push_str(&format!(
            r#"1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "LocOps\0"
      VALUE "FileDescription", "LocOps Setup\0"
      VALUE "FileVersion", "{pkg_ver}\0"
      VALUE "InternalName", "locops-setup\0"
      VALUE "OriginalFilename", "LocOps-Setup.exe\0"
      VALUE "ProductName", "LocOps\0"
      VALUE "ProductVersion", "{pkg_ver}\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1200
  END
END
"#
        ));
        std::fs::write(out_dir.join("locops_setup.rc"), rc)
            .expect("failed writing locops_setup.rc");

        let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
        if target_env == "gnu" {
            let res_obj = out_dir.join("locops_setup_res.o");
            let status = std::process::Command::new("windres")
                .current_dir(&out_dir)
                .args(["-O", "coff", "locops_setup.rc", "locops_setup_res.o"])
                .status()
                .expect("failed invoking MinGW windres for locops-setup resources");
            assert!(
                status.success(),
                "windres failed compiling locops_setup.rc with {status}"
            );
            println!(
                "cargo:rustc-link-arg-bin=locops-setup={}",
                res_obj.display()
            );
        } else if target_env == "msvc" {
            let res_file = out_dir.join("locops_setup_res.res");
            let status = std::process::Command::new("rc.exe")
                .current_dir(&out_dir)
                .args(["/nologo", "/fo", "locops_setup_res.res", "locops_setup.rc"])
                .status()
                .expect("failed invoking MSVC rc.exe for locops-setup resources");
            assert!(
                status.success(),
                "rc.exe failed compiling locops_setup.rc with {status}"
            );
            println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
            println!(
                "cargo:rustc-link-arg-bin=locops-setup={}",
                res_file.display()
            );
        }
    }
}
