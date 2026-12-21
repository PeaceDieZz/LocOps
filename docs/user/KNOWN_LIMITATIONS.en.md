# LocOps Known Limitations

[Русский](KNOWN_LIMITATIONS.md) · **English**

This page outlines current platform boundaries and functional limitations of **LocOps**.

---

## 1. Supported Platforms
- Officially supported and tested on **Windows 10 (22H2+)** and **Windows 11 (`x64`)**.
- Note that Microsoft ended mainstream support for Windows 10 in October 2025; Microsoft Edge WebView2 continues receiving independent runtime updates while supported by Microsoft.

## 2. Functional Scope
- **Single Primary Gateway (`Caddy`):** manages one primary Caddy instance on the host. Support for Nginx and Traefik is planned for future releases.
- **No Publisher Code Signature (Authenticode):** releases include `SHA256SUMS.txt` checksums for integrity verification, but executables do not yet carry a commercial Windows Authenticode certificate, so Windows SmartScreen may ask for confirmation before running a downloaded installer.
- **Read-Only Docker Discovery:** the **Docker** view discovers running containers and published host ports only — it cannot start/stop containers or read container environment variables (`Env`).
- **Router & External Networking:** LocOps configures **Windows Firewall**, not your home or office router. Exposing sites to the internet requires manual port forwarding on your router (`80/TCP`, `443/TCP`, and any custom inbound ports), pointing your domain DNS to your external IP, and setting up DDNS if your IP is dynamic.
- **UAC Elevation for Host Mutations:** managing the `locops-caddy` Windows service and modifying Windows Firewall rules require confirming standard Windows UAC prompts.
