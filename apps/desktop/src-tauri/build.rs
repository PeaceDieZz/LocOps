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

fn make_tauri_attrs() -> tauri_build::Attributes {
    #[cfg(windows)]
    {
        let mut attrs = tauri_build::Attributes::new();
        let current_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        let local_icon = current_dir.join("icons").join("icon.ico");
        let out_dir = std::env::var_os("OUT_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let temp_icon = out_dir.join("locops_icon.ico");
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

fn main() {
    for rel in [
        "icons/icon.ico",
        "icons/icon.png",
        "icons/32x32.png",
        "icons/128x128.png",
        "icons/128x128@2x.png",
    ] {
        println!("cargo:rerun-if-changed={rel}");
    }

    {
        let _tauri_build_lock = acquire_tauri_build_lock();
        if let Err(err) = tauri_build::try_build(make_tauri_attrs()) {
            panic!("failed to run tauri-build: {err}");
        }
    }

    // `tauri_build` only emits `cargo:rustc-link-arg-bins=<OUT_DIR>/libresource.a`, leaving
    // `--lib` unit-test executables (`cargo test -p locops-desktop`) without the Common Controls v6
    // manifest required by `TaskDialogIndirect` (pulled in by `rfd`). Keep `rustc-link-arg` so
    // library test binaries also receive the v6 manifest and do not crash with `0xc0000139`.
    #[cfg(windows)]
    {
        if let Ok(out_dir) = std::env::var("OUT_DIR") {
            let resource_path = std::path::Path::new(&out_dir).join("libresource.a");
            if resource_path.exists() {
                println!("cargo:rustc-link-arg={}", resource_path.display());
            }
        }
    }
}
