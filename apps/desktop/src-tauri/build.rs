fn make_tauri_attrs() -> tauri_build::Attributes {
    #[cfg(windows)]
    {
        let mut attrs = tauri_build::Attributes::new();
        let current_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        let local_icon = current_dir.join("icons").join("icon.ico");
        let temp_icon = std::env::temp_dir().join("locops_icon.ico");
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

    for attempt in 0..10 {
        let attrs = make_tauri_attrs();
        match tauri_build::try_build(attrs) {
            Ok(()) => break,
            Err(err)
                if cfg!(windows)
                    && attempt < 9
                    && (err.to_string().contains("os error 32")
                        || err.to_string().contains("PermissionDenied")) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            Err(err) => panic!("failed to run tauri-build: {err}"),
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
