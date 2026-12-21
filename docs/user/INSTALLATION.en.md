# Installing, Upgrading, and Uninstalling LocOps

[Русский](INSTALLATION.md) · **English**

This guide explains how to safely verify, install, upgrade, and uninstall **LocOps** on Windows 10/11 (x64) without losing your projects, settings, themes, or certificates.

---

## 1. Verify File Integrity (`SHA256SUMS.txt`)

Before running the installer or portable archive, you can verify its SHA-256 checksum against `SHA256SUMS.txt`:

```powershell
Get-FileHash .\LocOps-<version>-windows-x64-setup.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

---

## 2. Installation Options (Windows 10 22H2+ / Windows 11 x64)

### Option A: Desktop Installer (`LocOps-<version>-windows-x64-setup.exe`)

1. Run `LocOps-<version>-windows-x64-setup.exe`.
   - **Windows SmartScreen notice:** while builds do not carry a publisher code-signing certificate yet, Windows may show *"Windows protected your PC"*. Verify the SHA-256 checksum against `SHA256SUMS.txt`, then click **More info → Run anyway**.
   - **WebView2 check:** if Microsoft Edge WebView2 Runtime is missing on your PC, the installer offers to download and install it automatically before setup begins.
2. **If LocOps is already installed:** the wizard goes directly to **Update / Reinstall** or **Uninstall** and warns you before installing an older version over a newer one.
3. You can switch between **EN / RU** anytime directly in the installer header.
4. **Select installation scope:**
   - **All Users (Recommended)** — installs into `C:\Program Files\LocOps` (or a custom directory) with a single UAC prompt, admin-protected folder permissions, and optional registration of the `locops-caddy` Windows service.
   - **Current User only** — installs into `%LOCALAPPDATA%\LocOps` (or a custom folder) without administrator prompts or background service registration.
5. **Select components & shortcuts:**
   - **LocOps Desktop & Helper** *(required)* — core app binaries (`locops-desktop.exe`, `locops-helper.exe`).
   - **Bundled Caddy Reverse Proxy** *(checked by default)* — extracts verified `caddy.exe` into `caddy\`. If skipped, you can still download Caddy later inside the app.
   - **Register & Start `locops-caddy` Windows Service** *(checked by default for All Users)* — registers and starts the background service; during upgrades the installer cleanly stops, updates, and restarts it.
   - **Start Menu & Desktop shortcuts**.

### Option B: Portable Archive (`LocOps-<version>-windows-x64-portable.zip`)

1. Extract the archive into any permanent folder (avoid `%TEMP%` or `Downloads`), keeping `locops-desktop.exe`, `locops-helper.exe`, `WebView2Loader.dll`, and the `caddy\` folder together.
2. Portable runs register a separate `LocOps (Portable)` notification shortcut so they never conflict with an installed copy, while still persisting projects and settings safely in standard Windows user directories.

---

## 3. Upgrading & Uninstalling Safely

LocOps stores all mutable user data **strictly outside the installation directory**:
- Database, backups & certificates: `%LOCALAPPDATA%\com.locops.desktop\`
- Settings, themes & locale packs: `%APPDATA%\com.locops.desktop\`
- Logs: `%LOCALAPPDATA%\com.locops.desktop\logs\`

### Upgrading
- **In-App Updates:** open **Settings → System → Application Updates** to check for and install a new release without losing projects or settings (LocOps automatically creates a database backup snapshot before updating). Portable archives do not auto-update — simply extract the newer ZIP over your portable folder.
- **Via Installer:** run the newer `LocOps-<version>-windows-x64-setup.exe` and choose **Update / Reinstall** — all projects, routes, settings, themes, and certificates remain intact.

### Uninstalling
Start uninstall from **Windows Settings → Apps** or via the **Start** screen of `setup.exe`.

By default, only program binaries, shortcuts, and registry entries are removed, while **all user data is preserved**. Optional checkboxes let you explicitly choose to:
- stop and remove the `locops-caddy` Windows service;
- delete bundled Caddy files;
- remove LocOps Windows Firewall rules (`LocOps: *`);
- revoke Windows root CA trust for Caddy's local certificate;
- permanently delete `%APPDATA%` / `%LOCALAPPDATA%` app data (requires secondary confirmation).
