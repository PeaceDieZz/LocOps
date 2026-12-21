# Changelog

[Русский](CHANGELOG.md) · **English**

All user-facing changes starting from the initial public release are documented here.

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
