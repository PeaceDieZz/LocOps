<div align="center">

<img src="apps/desktop/src/assets/locops-logo.png" alt="LocOps" width="96" />

# LocOps

**Desktop manager for local & public domains, Caddy HTTPS routing, and Windows Firewall ports**

**English** · [Русский](README.ru.md) · [Website](https://locops.webdevs.fun/en/)

[![Website](https://img.shields.io/badge/Website-locops.webdevs.fun-D6296F?style=flat-square)](https://locops.webdevs.fun/en/)
![Windows 10/11 x64](https://img.shields.io/badge/Windows-10%20%2F%2011%20x64-0078D4?style=flat-square&logo=windows)
![Gateway](https://img.shields.io/badge/Gateway-Caddy-16A34A?style=flat-square)
![Interface](https://img.shields.io/badge/UI-RU%20%2F%20EN-475569?style=flat-square)
![License](https://img.shields.io/badge/License-Elastic--2.0-F59E0B?style=flat-square)

[Features](#-features) · [Interface](#-interface-gallery) · [Installation & Quick Start](#-installation--quick-start) · [Internet Access (Router & DDNS)](#-exposing-services-online-router-external-ip-and-ddns) · [Shortcuts](#-keyboard-shortcuts) · [License](#-license)

</div>

<p align="center">
  <img src="docs/assets/screenshots/gateway-overview.jpg" alt="LocOps — Caddy Gateway overview" width="880" />
</p>

---

**LocOps** lets you run local domains, HTTPS, and reverse-proxy routes without hand-editing server configs, wrestling with terminals, or fighting browser certificate warnings. Open local services via clean URLs like `https://app.localhost`, share your local work with clients over a real domain, check upstream health before applying changes, and manage Windows Firewall ports from one calm control room.

---

## ✨ Features

| Area | What it does for you |
|---|---|
| **Projects & Routes** | Group services by project, map domains to local ports (`127.0.0.1:3000`, etc.), toggle WebSocket support, add custom request/response headers, and probe backend reachability before applying changes. |
| **Zero-CLI Caddy Gateway** | Bundled Caddy with 1-click Windows service setup. Start/stop/restart the gateway, import existing `Caddyfile` or `JSON` configs, edit with syntax highlighting, inspect visual version diffs, and roll back in 1 click. |
| **HTTPS & Certificates** | Automatic local HTTPS with 1-click Local CA trust installation/revocation, Let's Encrypt ACME certificates for public domains, and custom PEM certificate import. |
| **Ports & Windows Firewall** | Toggle inbound ports `80`/`443` and custom ports between Allow and Block, select Windows network profiles, and restrict access using IP / CIDR allowlists. |
| **Docker Discovery (Read-Only)** | Discovers running containers with published ports, tests live port reachability, creates a ready-to-use route in 1 click, and shows copyable `docker run` / `docker-compose.yml` port snippets if a container port is unpublished. |
| **Network Diagnostics** | Step-by-step check across the full path (`DNS → Gateway → Firewall → TCP → TLS → HTTP → Backend`) with clear root-cause hints and redacted report export (all tokens/passwords scrubbed). |
| **Backups, Themes & Localization** | Export/import projects, routes, and settings with pre-apply diff preview and optional passphrase-encrypted secrets. **21 built-in themes** (`LocOps Dark` by default), custom JSON themes, `EN / RU` UI + external locale packs, and system tray support. |

---

## 🖼️ Interface Gallery

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/routes-view.jpg" alt="Routes and DNS status view" />
      <br />
      <sub><b>Projects & Routes</b> — domains, HTTPS modes, and DNS health</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/ports-view.jpg" alt="Ports and Windows Firewall view" />
      <br />
      <sub><b>Ports & Firewall</b> — Windows Firewall rules, network profiles, and IP lists</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/docker-view.jpg" alt="Docker read-only container discovery" />
      <br />
      <sub><b>Docker</b> — live published port probes and 1-click route creation</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/settings-themes.jpg" alt="Theme gallery in Settings" />
      <br />
      <sub><b>Appearance</b> — 21 built-in themes and custom JSON theme packs</sub>
    </td>
  </tr>
</table>

---

## 🚀 Installation & Quick Start

### Requirements

- **OS:** Windows 10 (22H2+) or Windows 11 (x64)
- **Runtime:** Microsoft Edge WebView2 (preinstalled on modern Windows 10/11; if missing, the setup wizard offers to download and install it automatically)

### Choose Your Package

1. **Full Installer (Recommended):** download `LocOps-<version>-windows-x64-setup.exe` from [Releases](https://github.com/PeaceDieZz/LocOps/releases/latest) and choose an installation scope:
   - **All Users** — installs LocOps, bundled Caddy, and the `locops-caddy` Windows service so your routes keep running in the background even when the desktop window is closed.
   - **Current User** — user-scoped install without registering the background Windows service.
2. **Portable Edition:** extract `LocOps-<version>-windows-x64-portable.zip` to any permanent folder and run `locops-desktop.exe`. Your projects and settings are still safely persisted in your standard Windows user data directories.

> [!NOTE]
> **Clean, explicit uninstall:** the uninstaller lets you independently choose whether to keep or remove **LocOps app data & settings**, **bundled Caddy files**, the **Windows service**, **LocOps firewall rules**, and the **local root CA certificate**. User data is preserved by default.

### First Working Route in 4 Steps

1. **Start the Gateway:** open the **Gateway** tab and make sure Caddy is running (click **Start** if needed). For trusted local `https://*.localhost`, click **Install to Trusted Root** in the Certificates card.
2. **Create a Project:** open **Projects** and add a project (e.g., `Shop Platform`).
3. **Add a Route:** go to **Routes → Add Route**, enter your domain (e.g. `shop.localhost`) and your local backend target (e.g. `127.0.0.1:3000`).
4. **Open in Browser:** visit `https://shop.localhost` — Caddy routes traffic directly to your local server.

---

## 🌐 Exposing Services Online: Router, External IP, and DDNS

To make your routes reachable from the **internet** (for client demos, webhook testing, or real custom domains like `app.example.com`), running LocOps locally is only half the setup — incoming traffic must also reach your PC from outside your local network.

```mermaid
flowchart LR
    Internet["Browser / External User"] -->|"Domain → External IP (or DDNS)"| Router["Home / Office Router"]
    Router -->|"Port Forwarding (80, 443 & custom ports) → Local PC IP"| Firewall["Windows Firewall (LocOps Ports Tab)"]
    Firewall --> Caddy["LocOps / Caddy (HTTPS & Routing)"]
    Caddy -->|"Loopback Only (127.0.0.1)"| App["Local App or Docker Container"]
```

> [!IMPORTANT]
> **Required steps for external access:**
> 1. **Forward ports in your router (Port Forwarding / Virtual Server):**
>    - For Caddy, forward **port 80 (TCP)** and **port 443 (TCP)** in your router settings to your Windows PC's local LAN IP address.
>    - If you expose **custom inbound ports** in the LocOps **Ports** tab, forward those custom ports on your router as well.
>    - *Important:* the **Ports** tab in LocOps configures **Windows Firewall**, not your router.
> 2. **Point your domain to your external IP address:**
>    - In your domain's DNS panel, create an `A` record (or `AAAA` for IPv6) pointing to the **public/external IP address** of your machine/network.
>    - Note: if your ISP uses CGNAT ("carrier-grade / shared IP"), direct incoming connections will not reach your router unless your ISP provides a dedicated public IP.
> 3. **Using a dynamic IP? Configure DDNS:**
>    - If your ISP assigns a changing (dynamic) IP address, use **DDNS (Dynamic DNS)** — via your router's built-in DDNS client or services such as DuckDNS, No-IP, Cloudflare DDNS, etc. — so your domain DNS automatically stays up to date.

> [!TIP]
> - **Local development (`*.localhost`)** works offline and locally out of the box — no router port forwarding, public IP, or DDNS needed.
> - **Keep backend ports private:** never forward internal app ports (`3000`, `5173`, `8080`) on your router or Windows Firewall. Only Caddy's public listener ports (`80`/`443` and any intentional custom inbound ports) should face the network.

---

## ⌨️ Keyboard Shortcuts

| Shortcut | View |
|---|---|
| `Alt + 1` | Projects |
| `Alt + 2` | Routes |
| `Alt + 3` | Gateway (Caddy & Certificates) |
| `Alt + 4` | Ports & Firewall |
| `Alt + 5` | Docker |
| `Alt + 6` | Settings |

---

## 📚 Documentation & Reference

- [User Guide](docs/user/USER_GUIDE.en.md) ([Русский](docs/user/USER_GUIDE.md))
- [Installation, Upgrade & Uninstall Guide](docs/user/INSTALLATION.en.md) ([Русский](docs/user/INSTALLATION.md))
- [Known Limitations](docs/user/KNOWN_LIMITATIONS.en.md) ([Русский](docs/user/KNOWN_LIMITATIONS.md))
- [Changelog](CHANGELOG.en.md) ([Русский](CHANGELOG.md))
- [Security Policy](SECURITY.en.md) ([Русский](SECURITY.md))

<details>
<summary><strong>Where LocOps stores data (preserved across upgrades)</strong></summary>

LocOps uses the locked application identifier `com.locops.desktop`:

- **Database, automatic backups & certificates:** `%LOCALAPPDATA%\com.locops.desktop\` (`locops.db`, `backups/`, `certs/`)
- **Settings, user themes & external locale packs:** `%APPDATA%\com.locops.desktop\` (`settings.json`, `themes/`, `locales/`)
- **Logs (automatically scrubbed of secrets):** `%LOCALAPPDATA%\com.locops.desktop\logs\`
- **Secrets (credentials, headers, TLS private keys):** stored in Windows Credential Manager (with encrypted fallback vault) — never written in plaintext to SQLite or log files.

</details>

<details>
<summary><strong>Building from source (Windows developers)</strong></summary>

**Tech stack:** `Tauri 2` · `Rust` · `Svelte 5` · `TypeScript` · `Tailwind CSS` · `SQLite` · `Caddy v2`

Prerequisites: **Rust stable** (`1.99+`), **Node.js 22 LTS**, **pnpm 10+**, MinGW-w64 or MSVC build tools.

```powershell
# Install workspace dependencies
pnpm install

# Run desktop app in development mode
pnpm --filter @locops/desktop tauri dev

# Run full local verification gates (formatting, lint, typecheck, Rust/Vitest tests)
powershell -ExecutionPolicy Bypass -File tools/scripts/check-all.ps1

# Build custom installer & portable ZIP into dist-release/v<version>/
powershell -ExecutionPolicy Bypass -File tools/scripts/package-windows.ps1
```

Contributor guide: [`CONTRIBUTING.en.md`](CONTRIBUTING.en.md) ([Русский](CONTRIBUTING.md)).

</details>

---

## 📄 License

Licensed under the **Elastic License 2.0 (ELv2)** — see [`LICENSE`](LICENSE).

- Free for **personal and commercial use** (including internal team workflows and client project demos).
- Paid redistribution, hosted/managed resale of LocOps itself, and circumventing license restrictions are prohibited.
