# LocOps User Guide

[Русский](USER_GUIDE.md) · **English**

**LocOps** is a desktop application for Windows 10/11 (x64) that simplifies working with local and public domains, Caddy reverse-proxy routes, HTTPS certificates, Windows Firewall rules, read-only Docker container discovery, network diagnostics, and backups.

---

## 1. System Requirements

- **Operating System:** Windows 10 (22H2 or later) or Windows 11 (`x64`)
- **Runtime:** Microsoft Edge WebView2 (preinstalled on modern Windows 10/11; if missing, the installer offers to download and install it automatically)
- **Caddy Gateway:** bundled with the installer (or downloadable directly inside the LocOps UI)

See also the [Installation Guide](INSTALLATION.en.md) and [Known Limitations](KNOWN_LIMITATIONS.en.md).

---

## 2. Where Your Data Is Stored

All user data lives in standard Windows user directories outside the installation folder, so updates never touch your projects or settings:

- **Database, automatic snapshots & certificates (`%LOCALAPPDATA%\com.locops.desktop\`):**
  - `locops.db` — projects, routes, domains, certificates, saved configs, and configuration history;
  - `backups/` — automatic backups created before migrations/restores (keeps `3..100` snapshots, default `20`);
  - `certs/` — public PEM certificates.
- **Settings, themes & locale packs (`%APPDATA%\com.locops.desktop\`):**
  - `settings.json` — application preferences;
  - `themes/` — custom user JSON themes;
  - `locales/` — external JSON translation packs.
- **Logs (`%LOCALAPPDATA%\com.locops.desktop\logs\`):** daily rolling logs with automatic redaction of tokens and passwords.
- **Secrets:** custom TLS private keys and sensitive header values are stored in **Windows Credential Manager** (or encrypted fallback vault), never in plain SQLite tables.

> If LocOps detects database corruption at startup, it opens an explicit **Database Recovery** screen so you can restore from the newest verified intact snapshot instead of starting with an empty database.

---

## 3. Core Workflows

### Projects & Routes (`Alt+1`, `Alt+2`)

- **Projects** organize related domains and routes, support drag-and-drop ordering, and allow toggling routes together.
- **Routes** connect a domain (such as `shop.localhost` or `demo.example.com`) to a local service (`127.0.0.1:3000`, etc.) with options for:
  - **Local HTTPS:** recommended for `.localhost`, `.local`, `.test`, and `.internal` using Caddy's local Root CA.
  - **Auto HTTPS (Let's Encrypt):** for publicly resolvable domains pointing to your external IP.
  - **Custom Certificate:** import your own PEM certificate and private key cleanly into Windows secret storage.
  - **HTTP**, **WebSocket**, **custom request/response headers**, and **pre-apply backend reachability checks**.
- Sensitive header values (`Authorization`, `Cookie`, `X-Api-Key`, etc.) are masked as `[REDACTED]` in inspections, history previews, and diagnostic exports without overwriting your stored secrets.

### Caddy Gateway (`Alt+3`)

- Automatically finds bundled or system `caddy.exe` (or lets you pick a custom binary path) and manages the `locops-caddy` Windows service (**Start**, **Stop**, **Restart**, **Remove Service**).
- If Caddy is missing or was removed, click **Download & Install Caddy** directly on the **Gateway** tab.
- Supports **`Caddyfile ↔ JSON`** conversion and import, pre-apply config validation, **Saved Configurations**, manual checkpoints in **Configuration History**, visual **Diff** comparison, and 1-click **Rollback**.
- Existing external Caddy directives are preserved cleanly when updating managed routes.

### HTTPS & Local Root Certificate (`Alt+3`)

- Under **HTTPS & Certificates**, click **Install to Trusted Root** once so browsers on Windows trust local `https://*.localhost` sites without certificate warnings (you can revoke trust at any time).
- You can also export `root.crt` or import custom PEM certificates.

### Ports & Windows Firewall (`Alt+4`)

- Open or block Caddy's public ports **80 (HTTP)** and **443 (HTTPS)** in 1 click.
- Create custom inbound port rules (`TCP`/`UDP`), choose Windows Firewall network profiles (**Private**, **Public**, **Domain**, **Any**), and configure IP / CIDR allowlists.
- Switching an IP-restricted rule to **Block** closes the port while keeping your saved IP allowlist ready for when you switch back to **Allow**.

> [!IMPORTANT]
> **Internet Access (Router, External IP & DDNS):**
> 1. The **Ports** tab configures **Windows Firewall**, not your router. To reach your routes from the internet, forward **port 80 (TCP)** and **port 443 (TCP)** (plus any **custom inbound ports** you use) on your router to your Windows PC's local IP.
> 2. Point your domain's DNS (`A`/`AAAA`) record to your **external (public) IP address**.
> 3. If your ISP assigns a **dynamic IP**, configure **DDNS** (in your router or via DuckDNS, No-IP, Cloudflare DDNS, etc.) so your domain keeps tracking IP changes automatically.
> 4. Never forward internal app ports (`127.0.0.1:3000`) on your router or Windows Firewall.

### Docker — Read-Only Discovery (`Alt+5`)

- Click **Refresh** to list running containers and their ports.
- For host-published ports, probe reachability live and click **Create Route** to pre-fill a route (`<service>.localhost`).
- For unpublished ports, **Why unavailable?** displays ready-to-copy `docker run` and `docker-compose.yml` port examples.
- LocOps never mutates containers or reads container environment variables (`Env`).

### Network Diagnostics (`Alt+6 → Diagnostics`)

- Runs a 7-stage check (`DNS → Gateway → Firewall → TCP → TLS → HTTP → Backend`) and explains the likely root cause.
- Exports a JSON diagnostic report with credentials, tokens, and sensitive headers automatically redacted.

### Backups, Themes & Localization (`Alt+6`)

- **Backups (Settings → Storage):** export projects, routes, domains, saved configs, certificates, and port rules into `.locops-backup.json` (optionally encrypting secrets with a 12+ character passphrase). Imports show a full diff preview (**Merge** or **Replace**) and roll back automatically on failure.
- **Appearance:** **21 built-in themes** (`LocOps Dark` by default), **Comfortable / Compact** density, template export, and custom JSON theme loading.
- **Language & Tray:** instant **English / Русский** switching, external JSON locale packs, minimize-to-tray, and notifications.
