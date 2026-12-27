# Changelog

**English** · [Русский](CHANGELOG.ru.md)

All user-facing changes starting from the initial public release are documented here.

## [0.8.7]

### Features & Improvements
- **Real WebSocket proxy control:** disabling the **WebSocket Support** toggle on a route now actively blocks `Connection: Upgrade` / `Upgrade: websocket` handshake requests with HTTP `403` at the Caddy layer (replacing the previous passive toggle state).
- **Optional automatic `hosts` entries for local TLDs:** creating/editing a route or inspecting DNS for local domains (`.local`, `.test`, `.internal`, `.lan`, `.home.arpa`) now offers optional 1-click insertion and removal inside an isolated LocOps marker block (`hosts`) while preserving all external lines, NTFS ACLs, and conflicting non-loopback entries. Deleting a route or uninstalling LocOps also offers automatic cleanup of LocOps-managed `hosts` entries.
- **Localization & UI polish:** localized remaining interface units and accessibility labels (`EN / RU`) across the desktop app and installer, and made English (`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`) the default repository documentation alongside `.ru.md` translations.

## [0.8.6]

### Security & Reliability
- **Hardened privileged operations & secret handling:** stricter validation inside the Windows privileged helper, safer secret isolation during backup/restore, and hardened firewall rule handling.
- **Fixed Portable first-launch crash on Windows:** resolved a memory corruption issue when registering the desktop notification Start Menu shortcut on initial launch.

### Improvements & Fixes
- **Accurate TLS certificate discovery & validity:** live Caddy leaf certificates are now discovered reliably in both Windows Service and Portable modes, and short-lived 12-hour local certificates display remaining hours cleanly (e.g. `11h` or `< 1h`) instead of showing "Expired".
- **Faster startup & lower memory usage:** secondary screens load on demand and large Caddy log files are tailed efficiently without loading entire files into memory.
- **Smooth system tray popup opening:** pre-warming the tray menu and waiting for local fonts eliminates the first-open text jump.
- **Localized backup import preview:** merge conflicts and warning severity badges now respect the active UI language.
- **More reliable Windows auto-updates:** fixed elevation target validation for updater-downloaded installer executables and added logging and error reporting for unattended updates.

## [0.8.5]

### Improvements & Fixes
- **DNS diagnostics under VPN TUN Fake-IP:** when the OS or UDP resolver returns a virtual Fake-IP (`198.18.0.0/15`), LocOps automatically verifies the domain's real public A/AAAA/CNAME records over encrypted DNS-over-HTTPS (DoH) and notes the TUN interception cleanly.
- **Accurate status for public domains:** healthy public FQDNs now report green/healthy status in the Routes list and DNS Diagnostics modal without misleading `hosts` file warnings.
- **Automatic background DNS checks in Routes:** active routes are checked automatically in the background when opening Routes or saving a route, alongside a manual **Check DNS** refresh button.
- **Clearer Network Diagnostics HTTP stage summary:** when TLS handshake fails, the skipped HTTP stage now accurately reports that it was skipped due to the TLS handshake failure rather than claiming the gateway listener is unreachable.

## [0.8.4]

Initial public release of **LocOps** for Windows 10/11 (x64).

### Highlights
- **Projects & Caddy Reverse Proxy:** organize services into projects, bind domains to local ports with pre-apply reachability checks, configure WebSocket and custom HTTP headers, import and convert `Caddyfile ↔ JSON`, and roll back changes anytime using configuration history with visual diffs.
- **HTTPS & Certificates:** automatic local HTTPS with 1-click Windows Root CA trust/untrust, Let's Encrypt ACME support for public domains, and custom PEM certificate import.
- **Ports & Windows Firewall:** manage ports `80`/`443` and custom inbound rules with instant Allow/Block switching, Windows network profile selection, and IP/CIDR allowlists.
- **Docker Discovery (Read-Only):** discover running containers with published ports and create matching routes in 1 click.
- **Network Diagnostics:** step-by-step checks from DNS through to the local backend, with redacted diagnostic report export.
- **Backup & Restore:** export and import configurations with diff preview, optional passphrase encryption for secrets, and automatic rollback on failure.
- **Installer & Customization:** Windows desktop installer and portable edition that preserve user data across updates and support selective uninstall, bundled Caddy (`v2.11.9`) with Windows service support, 21 built-in themes (`LocOps Dark` by default), `EN / RU` UI, and system tray integration.
